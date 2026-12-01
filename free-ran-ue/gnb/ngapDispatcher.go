package gnb

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

type ngapDispatcher struct{}

func (d *ngapDispatcher) start(g *Gnb) {
	g.NgapLog.Infoln("NGAP dispatcher started")
	ngapBuffer := make([]byte, 1024)
	for {
		n, err := g.n2Conn.Read(ngapBuffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || strings.Contains(err.Error(), "bad file descriptor") {
				g.NgapLog.Debugln("NGAP connection closed")
				return
			}
			g.NgapLog.Errorf("Error reading NGAP buffer: %v", err)
			continue
		}
		g.NgapLog.Tracef("Received %d bytes of NGAP packet: %+v", n, ngapBuffer[:n])
		g.NgapLog.Debugln("Receive NGAP packet")

		tmp := make([]byte, n)
		copy(tmp, ngapBuffer[:n])
		go d.dispatch(g, tmp)
	}
}

func (d *ngapDispatcher) dispatch(g *Gnb, ngapRaw []byte) {
	ngapMsg, err := message.Parse(ngapRaw)
	if err != nil {
		g.NgapLog.Errorf("Error decoding NGAP PDU: %v", err)
		return
	}

	switch msg := ngapMsg.(type) {
	case *message.DownlinkNASTransport:
		g.NgapLog.Debugln("Processing NGAP Downlink NAS Transport")
		d.downLinkNASTransportProcessor(g, msg)
	case *message.InitialContextSetupRequest:
		g.NgapLog.Debugln("Processing NGAP Initial Context Setup")
		d.initialContextSetupProcessor(g, msg)
	case *message.PDUSessionResourceSetupRequest:
		g.NgapLog.Debugln("Processing NGAP PDU Session Resource Setup")
		d.pduSessionResourceSetupProcessor(g, msg)
	case *message.UEContextReleaseCommand:
		g.NgapLog.Debugln("Processing NGAP UE Context Release")
		d.ueContextReleaseProcessor(g, msg)
	case *message.PDUSessionResourceModifyConfirm:
		g.NgapLog.Debugln("Processing NGAP PDU Session Resource Modify Indication")
		d.pduSessionResourceModifyIndicationProcessor(g, msg, ngapRaw)
	default:
		g.NgapLog.Warnf("Unknown NGAP PDU message: %T", ngapMsg)
	}
}

func (d *ngapDispatcher) downLinkNASTransportProcessor(g *Gnb, msg *message.DownlinkNASTransport) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.NASPDU == nil {
		g.NgapLog.Errorf("Error downlink NAS transport: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	downLinkNASTransportMessage := make([]byte, len(msg.NASPDU.Value))
	copy(downLinkNASTransportMessage, msg.NASPDU.Value)
	g.NgapLog.Tracef("Get downlink NAS transport message: %+v", downLinkNASTransportMessage)

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error downlink NAS transport: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() == -1 {
		ranUe.SetAmfUeId(amfUeNgapId)
	}

	n, err := ranUe.GetN1Conn().Write(downLinkNASTransportMessage)
	if err != nil {
		g.NgapLog.Errorf("Error send downlink NAS transport message to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of downlink NAS transport message to UE", n)
	g.NgapLog.Debugf("Send downlink NAS transport message to UE %s", ranUe.GetMobileIdentityIMSI())
}

func (d *ngapDispatcher) initialContextSetupProcessor(g *Gnb, msg *message.InitialContextSetupRequest) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.NASPDU == nil {
		g.NgapLog.Errorf("Error initial context setup: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	nasPdu := make([]byte, len(msg.NASPDU.Value))
	copy(nasPdu, msg.NASPDU.Value)
	g.NgapLog.Tracef("Get initial context setup NASPDU: %+v", nasPdu)

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error initial context setup: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error initial context setup: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	initialContextSetupResponse, err := getNgapInitialContextSetupResponse(amfUeNgapId, ranUeNgapId)
	if err != nil {
		g.NgapLog.Errorf("Error get initial context setup response: %v", err)
		return
	}
	g.NgapLog.Tracef("Get initial context setup response: %+v", initialContextSetupResponse)

	n, err := g.n2Conn.Write(initialContextSetupResponse)
	if err != nil {
		g.NgapLog.Errorf("Error send initial context setup response to AMF: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of initial context setup response to AMF", n)
	g.NgapLog.Debugln("Send initial context setup response to AMF")

	n, err = ranUe.GetN1Conn().Write(nasPdu)
	if err != nil {
		g.NgapLog.Errorf("Error send initial context setup NASPDU to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of initial context setup NASPDU to UE", n)
	g.NgapLog.Debugln("Send initial context setup NASPDU to UE %s", ranUe.GetMobileIdentityIMSI())
}

func (d *ngapDispatcher) pduSessionResourceSetupProcessor(g *Gnb, msg *message.PDUSessionResourceSetupRequest) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.PDUSessionResourceSetupListSUReq == nil {
		g.NgapLog.Errorf("Error pdu session resource setup: missing mandatory IE")
		return
	}
	ueValue, exist := g.ranUeConns.Load(msg.RANUENGAPID.Value)
	if !exist {
		g.NgapLog.Errorf("Error pdu session resource setup: RAN UE %d not found", msg.RANUENGAPID.Value)
		return
	}
	ranUe := ueValue.(*RanUe)
	if ranUe.GetAmfUeId() != msg.AMFUENGAPID.Value {
		g.NgapLog.Errorf("Error pdu session resource setup: AMF UE ID mismatch")
		return
	}
	if err := d.setupPduSessionResources(g, ranUe, msg); err != nil {
		g.NgapLog.Errorf("Error pdu session resource setup: %v", err)
	}
}

func (d *ngapDispatcher) setupPduSessionResources(g *Gnb, ranUe *RanUe, msg *message.PDUSessionResourceSetupRequest) (err error) {
	items := msg.PDUSessionResourceSetupListSUReq.List
	if len(items) == 0 {
		return errors.New("empty PDU session resource setup list")
	}

	// Signal the matching waiters on both success and failure. A session's
	// response must never complete another session's setup exchange.
	sessions := make([]*ranPduSession, 0, len(items))
	defer func() {
		for _, session := range sessions {
			session.completeSetup(err)
		}
	}()
	seen := make(map[uint8]bool, len(items))
	for _, item := range items {
		if item.PDUSessionID == nil || item.PDUSessionID.Value < 1 || item.PDUSessionID.Value > 15 {
			return errors.New("missing or invalid PDU session ID")
		}
		sessionID := uint8(item.PDUSessionID.Value)
		if seen[sessionID] {
			return fmt.Errorf("duplicate PDU session ID %d", sessionID)
		}
		seen[sessionID] = true
		session := ranUe.GetPduSession(sessionID)
		if session == nil || (!session.isSecondary() && len(session.GetDlTeid()) != 4) || session.isEstablished() {
			return fmt.Errorf("PDU session %d is not pending", sessionID)
		}
		sessions = append(sessions, session)
	}

	responses := make([]ie.PDUSessionResourceSetupItemSURes, 0, len(items))
	for i, item := range items {
		sessionID := item.PDUSessionID.Value
		session := sessions[i]
		if item.PDUSessionResourceSetupRequestTransfer == nil {
			return fmt.Errorf("PDU session %d is missing its setup transfer", sessionID)
		}
		// Decode each item into fresh state; never reuse the previous session's TEID.
		var transfer ie.PDUSessionResourceSetupRequestTransfer
		if err := ie.UnmarshalBinary(*item.PDUSessionResourceSetupRequestTransfer, &transfer); err != nil {
			return fmt.Errorf("decode PDU session %d setup transfer: %w", sessionID, err)
		}
		var ulTeid []byte
		if transfer.ProtocolIEs != nil {
			for _, transferIE := range transfer.ProtocolIEs.List {
				if transferIE.ULNGUUPTNLInformation == nil {
					continue
				}
				if tunnel, ok := transferIE.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && tunnel.GTPTEID != nil {
					ulTeid = tunnel.GTPTEID.Value
				}
			}
		}
		if len(ulTeid) != 4 {
			return fmt.Errorf("PDU session %d is missing a valid UL GTP TEID", sessionID)
		}
		session.SetUlTeid(ulTeid)

		var responseTransfer []byte
		if session.isSecondary() {
			// Session 5's ordinary N3 tunnel lives on the secondary RAN. Do not
			// advertise it as an additional tunnel of session 4.
			xnRequest := *msg
			xnRequest.NASPDU = nil
			xnRequest.PDUSessionResourceSetupListSUReq = &ie.PDUSessionResourceSetupListSUReq{
				List: []ie.PDUSessionResourceSetupItemSUReq{item},
			}
			xnRaw, err := xnRequest.MarshalBinary()
			if err != nil {
				return fmt.Errorf("encode Xn setup: %w", err)
			}
			dcTunnel, err := g.xnPduSessionResourceSetupRequestTransfer(ranUe.GetMobileIdentityIMSI(), xnRaw)
			if err != nil {
				return fmt.Errorf("Xn setup for PDU session %d: %w", sessionID, err)
			}
			info := dcTunnel.QosFlowPerTNLInformation
			if info == nil || info.UPTransportLayerInformation == nil {
				return errors.New("secondary RAN returned no downlink tunnel")
			}
			tunnel, ok := info.UPTransportLayerInformation.Choice.(*ie.GTPTunnel)
			if !ok || tunnel == nil || tunnel.GTPTEID == nil || len(tunnel.GTPTEID.Value) != 4 || tunnel.TransportLayerAddress == nil {
				return errors.New("secondary RAN returned an invalid downlink tunnel")
			}
			session.SetDlTeid(tunnel.GTPTEID.Value)
			responseTransfer, err = ie.MarshalBinary(&ie.PDUSessionResourceSetupResponseTransfer{
				DLQosFlowPerTNLInformation: info,
			})
			if err != nil {
				return fmt.Errorf("encode secondary setup response: %w", err)
			}
		} else {
			responseTransfer, err = getPduSessionResourceSetupResponseTransfer(session.GetDlTeid(), g.ranN3Ip, 1, false, ie.QosFlowPerTNLInformationItem{})
			if err != nil {
				return fmt.Errorf("encode PDU session %d setup response: %w", sessionID, err)
			}
		}
		encodedTransfer := aper.OctetString(responseTransfer)
		responses = append(responses, ie.PDUSessionResourceSetupItemSURes{
			PDUSessionID:                            &ie.PDUSessionID{Value: sessionID},
			PDUSessionResourceSetupResponseTransfer: &encodedTransfer,
		})
		g.NgapLog.Debugf("UE %s PDU session %d UL TEID %x, DL TEID %x", ranUe.GetMobileIdentityIMSI(), sessionID, ulTeid, session.GetDlTeid())
	}

	response, err := buildPduSessionResourceSetupResponseItems(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), responses).MarshalBinary()
	if err != nil {
		return fmt.Errorf("encode PDU session resource setup response: %w", err)
	}
	if _, err := g.n2Conn.Write(response); err != nil {
		return fmt.Errorf("send PDU session resource setup response to AMF: %w", err)
	}

	if msg.NASPDU != nil {
		if _, err := ranUe.GetN1Conn().Write(msg.NASPDU.Value); err != nil {
			return fmt.Errorf("send setup NAS PDU to UE: %w", err)
		}
	}
	for _, item := range items {
		if item.PDUSessionNASPDU != nil {
			if _, err := ranUe.GetN1Conn().Write(item.PDUSessionNASPDU.Value); err != nil {
				return fmt.Errorf("send PDU session %d NAS PDU to UE: %w", item.PDUSessionID.Value, err)
			}
		}
	}
	return nil
}

func (d *ngapDispatcher) ueContextReleaseProcessor(g *Gnb, msg *message.UEContextReleaseCommand) {
	if msg.UENGAPIDs == nil {
		g.NgapLog.Errorf("Error ue context release: missing mandatory IE")
		return
	}

	uePair, ok := msg.UENGAPIDs.Choice.(*ie.UENGAPIDPair)
	if !ok || uePair.AMFUENGAPID == nil || uePair.RANUENGAPID == nil {
		g.NgapLog.Errorf("Error ue context release: unexpected UENGAPIDs choice")
		return
	}
	amfUeNgapId, ranUeNgapId := uePair.AMFUENGAPID.Value, uePair.RANUENGAPID.Value

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error ue context release: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error ue context release: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	ngapUeContextReleaseCompleteMessage, err := getNgapUeContextReleaseCompleteMessage(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), ranUe.GetEstablishedPduSessionIDs(), g.plmnId, g.tai, g.gnbId)
	if err != nil {
		g.NgapLog.Errorf("Error get ngap ue context release complete message: %v", err)
		return
	}
	g.NgapLog.Tracef("Get ngap ue context release complete message: %+v", ngapUeContextReleaseCompleteMessage)

	n, err := g.n2Conn.Write(ngapUeContextReleaseCompleteMessage)
	if err != nil {
		g.NgapLog.Errorf("Error send ngap ue context release complete message to AMF: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of ngap ue context release complete message to AMF", n)
	g.NgapLog.Debugln("Send ngap ue context release complete message to AMF")

	ranUe.GetUeContextReleaseCompleteChan() <- struct{}{}
}

func (d *ngapDispatcher) pduSessionResourceModifyIndicationProcessor(g *Gnb, msg *message.PDUSessionResourceModifyConfirm, ngapRaw []byte) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil {
		g.NgapLog.Errorf("Error pdu session resource modify indication: missing mandatory IE")
		return
	}

	amfUeNgapId := msg.AMFUENGAPID.Value
	ranUeNgapId := msg.RANUENGAPID.Value

	if msg.PDUSessionResourceFailedToModifyListModCfm != nil {
		g.NgapLog.Errorf("ran ue with ranUeNgapId %d pdu session resource modify indication failed", ranUeNgapId)
		return
	}
	if msg.PDUSessionResourceModifyListModCfm != nil {
		g.NgapLog.Infof("ran ue with ranUeNgapId %d pdu session resource modify indication successful", ranUeNgapId)
	}

	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		g.NgapLog.Errorf("Error pdu session resource modify indication: Ran UE with ranUeNgapId %d not found", ranUeNgapId)
		return
	}
	ranUe := ueValue.(*RanUe)

	if ranUe.GetAmfUeId() != amfUeNgapId {
		g.NgapLog.Errorf("Error pdu session resource modify indication: Ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
		return
	}

	// send confirm to Xm for update xnUE ULTEID
	if !ranUe.IsNrdcActivated() {
		if _, err := g.xnPduSessionResourceModifyConfirm(ranUe.GetMobileIdentityIMSI(), ngapRaw); err != nil {
			g.XnLog.Errorf("Error xn pdu session resource modify confirm: %v", err)
			return
		}
		g.XnLog.Debugln("XN PDU Session Resource Modify Confirm sent")
	}

	// send modify message to UE
	modifyMessage := []byte(constant.UE_TUNNEL_UPDATE)

	n, err := ranUe.GetN1Conn().Write(modifyMessage)
	if err != nil {
		g.NgapLog.Errorf("Error send modify message to UE: %v", err)
		return
	}
	g.NgapLog.Tracef("Sent %d bytes of modify message to UE", n)
	g.NgapLog.Debugln("Send Modify Message to UE")

	// update ranUe NRDC status
	if ranUe.IsNrdcActivated() {
		ranUe.DeactivateNrdc()
		g.NgapLog.Infof("UE %s NRDC deactivated", ranUe.GetMobileIdentityIMSI())
	} else {
		ranUe.ActivateNrdc()
		g.NgapLog.Infof("UE %s NRDC activated", ranUe.GetMobileIdentityIMSI())
	}

	ranUe.GetPduSessionModifyIndicationCompleteChan() <- struct{}{}
}
