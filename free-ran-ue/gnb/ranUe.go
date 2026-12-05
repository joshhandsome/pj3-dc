package gnb

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/nas/ie"
)

type RanUeNgapIdGenerator struct {
	usedRanUeIds sync.Map
	mtx          sync.Mutex
}

func NewRanUeNgapIdGenerator() *RanUeNgapIdGenerator {
	return &RanUeNgapIdGenerator{
		usedRanUeIds: sync.Map{},
		mtx:          sync.Mutex{},
	}
}

func (g *RanUeNgapIdGenerator) AllocateRanUeId() int64 {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	for i := 1; i <= 65535; i++ {
		if _, exists := g.usedRanUeIds.Load(int64(i)); !exists {
			g.usedRanUeIds.Store(int64(i), true)
			return int64(i)
		}
	}

	return -1
}

func (g *RanUeNgapIdGenerator) ReleaseRanUeId(ranUeId int64) {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	g.usedRanUeIds.Delete(ranUeId)
}

type RanUe struct {
	amfUeNgapId int64
	ranUeNgapId int64

	mobileIdentity5GS *ie.MobileId5GS

	// The session map is initialized once; each session owns its tunnel state.
	pduSessions map[uint8]*ranPduSession
	n1Conn      net.Conn
	done        chan struct{}
	stopOnce    sync.Once
	procedureMu sync.Mutex

	ueContextReleaseCompleteChan chan struct{}

	nrdcIndicator    bool
	nrdcIndicatorMtx sync.Mutex
}

type ranPduSession struct {
	mu               sync.RWMutex
	ulTeid           []byte
	dlTeid           []byte
	dataPlaneAddress *net.UDPAddr
	dataPlaneServer  *net.UDPConn
	established      bool
	secondary        bool
	setupResult      chan error
	setupStarted     bool
	setupClaimed     bool
	setupFinished    bool
	released         bool
}

func newRanPduSession() *ranPduSession {
	return &ranPduSession{setupResult: make(chan error, 1)}
}

func (s *ranPduSession) GetUlTeid() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ulTeid
}

func (s *ranPduSession) SetUlTeid(teid []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ulTeid = append([]byte(nil), teid...)
}

func (s *ranPduSession) GetDlTeid() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dlTeid
}

func (s *ranPduSession) SetDlTeid(teid []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dlTeid = append([]byte(nil), teid...)
}

func (s *ranPduSession) GetDataPlaneAddress() *net.UDPAddr {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dataPlaneAddress
}

func (s *ranPduSession) SetDataPlaneAddress(address *net.UDPAddr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dataPlaneAddress = address
}

func (s *ranPduSession) GetDataPlaneServer() *net.UDPConn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dataPlaneServer
}

func (s *ranPduSession) isSecondary() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.secondary
}

func (s *ranPduSession) setSecondary(secondary bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secondary = secondary
}

func (s *ranPduSession) SetDataPlaneServer(server *net.UDPConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dataPlaneServer = server
}

func (s *ranPduSession) completeSetup(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setupFinished || s.released {
		return
	}
	s.setupFinished = true
	s.established = err == nil
	// A repeated response must not block the NGAP dispatcher.
	select {
	case s.setupResult <- err:
	default:
	}
}

func (s *ranPduSession) beginSetup() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setupStarted = true
}

func (s *ranPduSession) claimSetup() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.setupStarted || s.setupClaimed || s.setupFinished || s.released {
		return false
	}
	s.setupClaimed = true
	return true
}

func (r *RanUe) cancel() {
	r.stopOnce.Do(func() { close(r.done) })
}

func (r *RanUe) GetPduSession(sessionID uint8) *ranPduSession {
	return r.pduSessions[sessionID]
}

func (s *ranPduSession) isEstablished() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.established
}

func (r *RanUe) GetEstablishedPduSessionIDs() []int64 {
	var ids []int64
	for sessionID, session := range r.pduSessions {
		if session.isEstablished() {
			ids = append(ids, int64(sessionID))
		}
	}
	slices.Sort(ids)
	return ids
}

func NewRanUe(n1Conn net.Conn, ranUeNgapIdGenerator *RanUeNgapIdGenerator) *RanUe {
	ranUeId := ranUeNgapIdGenerator.AllocateRanUeId()
	if ranUeId == -1 {
		panic("Failed to allocate ranUeId")
	}

	return &RanUe{
		amfUeNgapId: -1,
		ranUeNgapId: ranUeId,

		mobileIdentity5GS: &ie.MobileId5GS{},

		n1Conn: n1Conn,
		done:   make(chan struct{}),
		pduSessions: map[uint8]*ranPduSession{
			constant.PDU_SESSION_ID:  newRanPduSession(),
			constant.PDU_SESSION_ID2: newRanPduSession(),
		},

		ueContextReleaseCompleteChan: make(chan struct{}, 1),

		nrdcIndicator:    false,
		nrdcIndicatorMtx: sync.Mutex{},
	}
}

func (r *RanUe) Release(ranUeNgapIdGenerator *RanUeNgapIdGenerator, teidGenerator *TeidGenerator) {
	ranUeNgapIdGenerator.ReleaseRanUeId(r.ranUeNgapId)
	for _, session := range r.pduSessions {
		if !session.isSecondary() {
			teidGenerator.ReleaseTeid(session.GetDlTeid())
		}
	}
	// Dispatchers can still finish after cancellation; never close their channels.
}

func (r *RanUe) GetAmfUeId() int64 {
	return r.amfUeNgapId
}

func (r *RanUe) GetRanUeId() int64 {
	return r.ranUeNgapId
}

func (r *RanUe) GetMobileIdentityIMSI() string {
	suci := r.mobileIdentity5GS.IdStr()
	parts := strings.Split(suci, "-")
	if len(parts) < 8 {
		return constant.UE_IMSI_PREFIX
	}

	// suci-0-mcc-mnc-routingInd-protectionScheme-homeNetworkPKI-schemeOutput
	return fmt.Sprintf("%s%s%s%s", constant.UE_IMSI_PREFIX, parts[2], parts[3], parts[7])
}

// GetUlTeid returns the first session's UL TEID for legacy callers. Session-aware control
// procedures must select a context with GetPduSession instead.
func (r *RanUe) GetUlTeid() []byte {
	return r.pduSessions[constant.PDU_SESSION_ID].GetUlTeid()
}

func (r *RanUe) GetDlTeid() []byte {
	return r.pduSessions[constant.PDU_SESSION_ID].GetDlTeid()
}

func (r *RanUe) GetN1Conn() net.Conn {
	return r.n1Conn
}

func (r *RanUe) GetDataPlaneAddress() *net.UDPAddr {
	return r.pduSessions[constant.PDU_SESSION_ID].GetDataPlaneAddress()
}

func (r *RanUe) SetAmfUeId(amfUeId int64) {
	r.amfUeNgapId = amfUeId
}

func (r *RanUe) SetRanUeId(ranUeId int64) {
	r.ranUeNgapId = ranUeId
}

func (r *RanUe) SetMobileIdentity5GS(mobileIdentity5GS *ie.MobileId5GS) {
	r.mobileIdentity5GS = mobileIdentity5GS
}

func (r *RanUe) SetUlTeid(ulTeid []byte) {
	r.pduSessions[constant.PDU_SESSION_ID].SetUlTeid(ulTeid)
}

func (r *RanUe) SetDlTeid(dlTeid []byte) {
	r.pduSessions[constant.PDU_SESSION_ID].SetDlTeid(dlTeid)
}

func (r *RanUe) SetDataPlaneAddress(dataPlaneAddress *net.UDPAddr) {
	r.pduSessions[constant.PDU_SESSION_ID].SetDataPlaneAddress(dataPlaneAddress)
}

func (r *RanUe) GetUeContextReleaseCompleteChan() chan struct{} {
	return r.ueContextReleaseCompleteChan
}

func (r *RanUe) IsNrdcActivated() bool {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	return r.nrdcIndicator
}

func (r *RanUe) ActivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = true
}

func (r *RanUe) DeactivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = false
}
