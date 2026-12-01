package gnb

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

type XnPdu struct {
	ImsiLength uint16
	Imsi       string
	Data       []byte
}

func NewXnPdu(imsi string, data []byte) *XnPdu {
	return &XnPdu{
		ImsiLength: 0,
		Imsi:       imsi,
		Data:       data,
	}
}

func (x *XnPdu) Marshal() ([]byte, error) {
	imsiBytes := []byte(x.Imsi)

	buffer := make([]byte, 2)
	binary.BigEndian.PutUint16(buffer, uint16(len(imsiBytes)))

	buffer = append(buffer, imsiBytes...)
	buffer = append(buffer, x.Data...)

	return buffer, nil
}

func (x *XnPdu) Unmarshal(data []byte) error {
	if len(data) < 2 {
		return fmt.Errorf("data too short")
	}

	x.ImsiLength = binary.BigEndian.Uint16(data[:2])
	data = data[2:]

	if len(data) < int(x.ImsiLength) {
		return fmt.Errorf("data too short")
	}

	x.Imsi = string(data[:x.ImsiLength])
	data = data[x.ImsiLength:]

	x.Data = data

	return nil
}

func xnInterfaceProcessor(conn net.Conn, g *Gnb) {
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	pdu, err := readXnPdu(conn)
	if err != nil {
		g.XnLog.Warnf("Read Xn request: %v", err)
		return
	}
	if g.handleXnRelease(conn, pdu) {
		return
	}
	parsed, err := message.Parse(pdu.Data)
	if err != nil {
		g.XnLog.Warnf("Decode Xn request: %v", err)
		return
	}
	if request, ok := parsed.(*message.PDUSessionResourceSetupRequest); ok {
		xnPduSessionResourceSetupProcessor(g, conn, pdu.Imsi, request)
	} else {
		g.XnLog.Warnf("Unsupported Xn message: %T", parsed)
	}
}

func buildDCQosFlowPerTNLInformationItem(dlTeid []byte, ranN3Ip string) ie.QosFlowPerTNLInformationItem {
	return ie.QosFlowPerTNLInformationItem{
		QosFlowPerTNLInformation: &ie.QosFlowPerTNLInformation{
			UPTransportLayerInformation: &ie.UPTransportLayerInformation{
				Choice: &ie.GTPTunnel{
					GTPTEID: &ie.GTPTEID{
						Value: dlTeid,
					},
					TransportLayerAddress: &ie.TransportLayerAddress{
						Value: ngapConvertIPAddressToNgap(ranN3Ip),
					},
				},
			},
			AssociatedQosFlowList: &ie.AssociatedQosFlowList{
				List: []ie.AssociatedQosFlowItem{
					{
						QosFlowIdentifier: &ie.QosFlowIdentifier{
							Value: 1,
						},
					},
				},
			},
		},
	}
}

func xnPduSessionResourceSetupProcessor(g *Gnb, conn net.Conn, imsi string, msg *message.PDUSessionResourceSetupRequest) {
	if err := setupXnSession(g, conn, imsi, msg); err != nil {
		g.XnLog.Errorf("Set up secondary session: %v", err)
	}
}

func setupXnSession(g *Gnb, conn net.Conn, imsi string, msg *message.PDUSessionResourceSetupRequest) error {
	if msg.PDUSessionResourceSetupListSUReq == nil || len(msg.PDUSessionResourceSetupListSUReq.List) != 1 {
		return fmt.Errorf("expected one delegated PDU session")
	}
	item := msg.PDUSessionResourceSetupListSUReq.List[0]
	if item.PDUSessionID == nil || item.PDUSessionID.Value != constant.PDU_SESSION_ID2 || item.PDUSessionResourceSetupRequestTransfer == nil {
		return fmt.Errorf("expected setup transfer for PDU session %d", constant.PDU_SESSION_ID2)
	}
	var transfer ie.PDUSessionResourceSetupRequestTransfer
	if err := ie.UnmarshalBinary(*item.PDUSessionResourceSetupRequestTransfer, &transfer); err != nil {
		return err
	}
	var ulTeid []byte
	if transfer.ProtocolIEs != nil {
		for _, entry := range transfer.ProtocolIEs.List {
			if entry.ULNGUUPTNLInformation == nil {
				continue
			}
			if tunnel, ok := entry.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && tunnel != nil && tunnel.GTPTEID != nil {
				ulTeid = tunnel.GTPTEID.Value
			}
		}
	}
	if len(ulTeid) != 4 {
		return fmt.Errorf("missing ordinary UL TEID for delegated session")
	}
	dlTeid := g.teidGenerator.AllocateTeid()
	if len(dlTeid) != 4 {
		return fmt.Errorf("no DL TEID available")
	}
	xnUe := NewXnUe(imsi, dlTeid, nil)
	xnUe.sessionID = uint8(item.PDUSessionID.Value)
	xnUe.SetUlTeid(ulTeid)
	xnUe.SetDataPlaneServer(g.ranDataPlaneServer)
	key := sessionKey{imsi, xnUe.sessionID}
	if _, loaded := g.dataPlaneSessions.LoadOrStore(key, xnUe.ranPduSession); loaded {
		xnUe.Release(g.teidGenerator)
		return fmt.Errorf("PDU session %d already exists for %s", key.id, key.imsi)
	}
	g.xnUeConns.Store(xnUe, struct{}{})
	g.dlTeidToUe.Store(hex.EncodeToString(dlTeid), xnUe.ranPduSession)
	success := false
	defer func() {
		if !success {
			g.removeDataPlaneSession(key, xnUe.ranPduSession)
			g.xnUeConns.Delete(xnUe)
			xnUe.Release(g.teidGenerator)
		}
	}()

	// The secondary's normal DL tunnel becomes session 5's primary DL tunnel.
	info := buildDCQosFlowPerTNLInformationItem(dlTeid, g.ranN3Ip)
	raw, err := ie.MarshalBinary(&info)
	if err != nil {
		return err
	}
	if err := writeXnPdu(conn, NewXnPdu(imsi, raw)); err != nil {
		return err
	}
	xnUe.completeSetup(nil)
	success = true
	g.XnLog.Infof("Delegated session %d for %s: UL TEID %x, DL TEID %x", key.id, key.imsi, ulTeid, dlTeid)
	return nil
}
