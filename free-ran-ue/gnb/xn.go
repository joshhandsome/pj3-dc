package gnb

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/ngap/aper"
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
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	if err != nil {
		g.XnLog.Warnf("Error reading XN packet: %v", err)
		return
	}
	g.XnLog.Tracef("Received %d bytes of XN packet: %+v", n, buffer[:n])
	g.XnLog.Debugln("Receive XN packet")

	xnPdu := XnPdu{}
	if err := xnPdu.Unmarshal(buffer[:n]); err != nil {
		g.XnLog.Errorf("Error unmarshal xn pdu: %v", err)
		return
	}
	g.XnLog.Tracef("Received XN PDU: %+v", xnPdu)
	g.XnLog.Debugln("Receive XN PDU")

	ngapMsg, err := message.Parse(xnPdu.Data)
	if err != nil {
		g.XnLog.Warnf("Error decoding NGAP PDU: %v", err)
		return
	}

	switch msg := ngapMsg.(type) {
	case *message.PDUSessionResourceSetupRequest:
		g.XnLog.Infoln("Processing NGAP PDU Session Resource Setup Request")
		xnPduSessionResourceSetupProcessor(g, conn, xnPdu.Imsi, msg)
	case *message.PDUSessionResourceModifyIndication:
		g.XnLog.Infoln("Processing NGAP PDU Session Resource Modify Indication")
		xnPduSessionResourceModifyIndicationProcessor(g, conn, xnPdu.Imsi, msg, xnPdu.Data)
	case *message.PDUSessionResourceModifyConfirm:
		g.XnLog.Infoln("Processing NGAP PDU Session Resource Modify Confirm")
		xnPduSessionResourceModifyConfirmProcessor(g, conn, xnPdu.Imsi, msg)
	default:
		g.XnLog.Warnf("Unknown NGAP PDU message: %T", ngapMsg)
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
	response, err := NewXnPdu(imsi, raw).Marshal()
	if err != nil {
		return err
	}
	if _, err := conn.Write(response); err != nil {
		return err
	}
	xnUe.completeSetup(nil)
	success = true
	g.XnLog.Infof("Delegated session %d for %s: UL TEID %x, DL TEID %x", key.id, key.imsi, ulTeid, dlTeid)
	return nil
}
func xnPduSessionResourceModifyIndicationProcessor(g *Gnb, conn net.Conn, imsi string, msg *message.PDUSessionResourceModifyIndication, ngapRaw []byte) {
	if xnReleaseUeProcessor(g, conn, imsi) {
		g.XnLog.Infof("XnUe released for imsi: %s", imsi)

		xnPdu := NewXnPdu(imsi, ngapRaw)
		xnPduBytes, err := xnPdu.Marshal()
		if err != nil {
			g.XnLog.Warnf("Error marshal xn pdu: %v", err)
			return
		}

		n, err := conn.Write(xnPduBytes)
		if err != nil {
			g.XnLog.Warnf("Error write ngap pdu: %v", err)
			return
		}
		g.XnLog.Tracef("Sent %d bytes of NGAP PDU Session Resource Modify Indication to XN", n)
		g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Indication to XN")

		return
	}

	if msg.PDUSessionResourceModifyListModInd == nil {
		g.XnLog.Warnf("Error pdu session resource modify indication: missing mandatory IE")
		return
	}

	itemIndex := -1
	for i, item := range msg.PDUSessionResourceModifyListModInd.List {
		if item.PDUSessionID != nil && item.PDUSessionID.Value == constant.PDU_SESSION_ID {
			itemIndex = i
			break
		}
	}
	if itemIndex == -1 || msg.PDUSessionResourceModifyListModInd.List[itemIndex].PDUSessionResourceModifyIndicationTransfer == nil {
		g.XnLog.Warnf("Error pdu session resource modify indication: pdu session %d not found", constant.PDU_SESSION_ID)
		return
	}

	var pduSessionResourceModifyIndicationTransfer ie.PDUSessionResourceModifyIndicationTransfer
	if err := ie.UnmarshalBinary(*msg.PDUSessionResourceModifyListModInd.List[itemIndex].PDUSessionResourceModifyIndicationTransfer, &pduSessionResourceModifyIndicationTransfer); err != nil {
		g.XnLog.Warnf("Error unmarshal pdu session resource modify indication transfer: %v", err)
		return
	}
	g.XnLog.Tracef("Get PDUSessionResourceModifyIndicationTransfer: %+v", pduSessionResourceModifyIndicationTransfer)

	xnUe := NewXnUe(imsi, g.teidGenerator.AllocateTeid(), nil)
	g.xnUeConns.Store(xnUe, struct{}{})
	g.XnLog.Debugf("Allocated DLTEID for XnUe: %s", hex.EncodeToString(xnUe.GetDlTeid()))

	// DC QoS Flow per TNL Information
	dcQosFlowPerTNLInformationItem := buildDCQosFlowPerTNLInformationItem(xnUe.GetDlTeid(), g.ranN3Ip)

	// Additional DL QoS Flow per TNL Information
	pduSessionResourceModifyIndicationTransfer.AdditionalDLQosFlowPerTNLInformation = &ie.QosFlowPerTNLInformationList{
		List: []ie.QosFlowPerTNLInformationItem{dcQosFlowPerTNLInformationItem},
	}

	pduSessionResourceModifyIndicationTransferMarshal, err := ie.MarshalBinary(&pduSessionResourceModifyIndicationTransfer)
	if err != nil {
		g.XnLog.Warnf("Error marshal pdu session resource modify indication transfer: %v", err)
		return
	}

	transfer := aper.OctetString(pduSessionResourceModifyIndicationTransferMarshal)
	msg.PDUSessionResourceModifyListModInd.List[itemIndex].PDUSessionResourceModifyIndicationTransfer = &transfer
	g.XnLog.Tracef("Get PDUSessionResourceModifyIndicationTransfer: %+v", pduSessionResourceModifyIndicationTransfer)

	ngapPdu, err := msg.MarshalBinary()
	if err != nil {
		g.XnLog.Warnf("Error encode ngap pdu: %v", err)
		return
	}

	xnPdu := NewXnPdu(imsi, ngapPdu)
	xnPduBytes, err := xnPdu.Marshal()
	if err != nil {
		g.XnLog.Warnf("Error marshal xn pdu: %v", err)
		return
	}

	n, err := conn.Write(xnPduBytes)
	if err != nil {
		g.XnLog.Warnf("Error write ngap pdu: %v", err)
		return
	}
	g.XnLog.Tracef("Sent %d bytes of NGAP PDU Session Resource Modify Indication to XN", n)
	g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Indication to XN")
}

func xnPduSessionResourceModifyConfirmProcessor(g *Gnb, conn net.Conn, imsi string, msg *message.PDUSessionResourceModifyConfirm) {
	if msg.PDUSessionResourceModifyListModCfm == nil {
		g.XnLog.Warnf("Error pdu session resource modify confirm: missing mandatory IE")
		return
	}

	var pduSessionResourceModifyConfirmTransferRaw *aper.OctetString
	for _, pduSessionResourceModifyItem := range msg.PDUSessionResourceModifyListModCfm.List {
		if pduSessionResourceModifyItem.PDUSessionID != nil && pduSessionResourceModifyItem.PDUSessionID.Value == constant.PDU_SESSION_ID {
			pduSessionResourceModifyConfirmTransferRaw = pduSessionResourceModifyItem.PDUSessionResourceModifyConfirmTransfer
		}
	}
	if pduSessionResourceModifyConfirmTransferRaw == nil {
		g.XnLog.Warnf("Error pdu session resource modify confirm: pdu session %d not found", constant.PDU_SESSION_ID)
		return
	}

	pduSessionResourceModifyConfirmTransfer := ie.PDUSessionResourceModifyConfirmTransfer{}
	if err := ie.UnmarshalBinary(*pduSessionResourceModifyConfirmTransferRaw, &pduSessionResourceModifyConfirmTransfer); err != nil {
		g.XnLog.Warnf("Error unmarshal pdu session resource modify confirm transfer: %v", err)
		return
	}
	g.XnLog.Tracef("Get PDUSessionResourceModifyConfirmTransfer: %+v", pduSessionResourceModifyConfirmTransfer)

	var xnUe *XnUe

	g.xnUeConns.Range(func(key, value interface{}) bool {
		if key.(*XnUe).GetIMSI() == imsi {
			xnUe = key.(*XnUe)
			return false
		}
		return true
	})

	if xnUe == nil {
		g.XnLog.Warnf("XnUe not found for imsi: %s", imsi)
		return
	}

	if pduSessionResourceModifyConfirmTransfer.ULNGUUPTNLInformation != nil {
		if gtpTunnel, ok := pduSessionResourceModifyConfirmTransfer.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && gtpTunnel.GTPTEID != nil {
			xnUe.SetUlTeid(gtpTunnel.GTPTEID.Value)
		}
	}

	xnPdu := NewXnPdu(imsi, []byte{})
	xnPduBytes, err := xnPdu.Marshal()
	if err != nil {
		g.XnLog.Warnf("Error marshal xn pdu: %v", err)
		return
	}

	n, err := conn.Write(xnPduBytes)
	if err != nil {
		g.XnLog.Warnf("Error write ngap pdu: %v", err)
		return
	}
	g.XnLog.Tracef("Sent %d bytes of NGAP PDU Session Resource Modify Confirm to XN", n)
	g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Confirm to XN")

	g.dlTeidToUe.Store(hex.EncodeToString(xnUe.GetDlTeid()), xnUe)
	g.XnLog.Debugf("Stored XN UE %s with DL TEID %s to dlTeidToUe", xnUe.GetIMSI(), hex.EncodeToString(xnUe.GetDlTeid()))

	g.imsiTodlTeidAndUeType.Store(imsi, dlTeidAndUeType{
		dlTeid: xnUe.GetDlTeid(),
		ueType: constant.UE_TYPE_XN,
	})
	g.XnLog.Debugf("Sent DL TEID %s to imsiTodlTeidAndUeType", hex.EncodeToString(xnUe.GetDlTeid()))
}

func xnReleaseUeProcessor(g *Gnb, conn net.Conn, imsi string) bool {
	var xnUe *XnUe

	g.xnUeConns.Range(func(key, value interface{}) bool {
		if key.(*XnUe).GetIMSI() == imsi {
			xnUe = key.(*XnUe)
			return false
		}
		return true
	})

	if xnUe == nil {
		return false
	}

	g.dlTeidToUe.Delete(hex.EncodeToString(xnUe.GetDlTeid()))
	g.XnLog.Debugf("Deleted XN UE %s with DL TEID %s from dlTeidToUe", xnUe.GetIMSI(), hex.EncodeToString(xnUe.GetDlTeid()))

	g.addressToUe.Delete(xnUe.GetDataPlaneAddress().String())
	g.XnLog.Debugf("Deleted XN UE %s with data plane address %s from addressToUe", xnUe.GetIMSI(), xnUe.GetDataPlaneAddress().String())

	xnUe.Release(g.teidGenerator)
	g.XnLog.Debugf("Released XN UE %s with DL TEID %s", xnUe.GetIMSI(), hex.EncodeToString(xnUe.GetDlTeid()))

	g.xnUeConns.Delete(xnUe)
	g.XnLog.Debugf("Deleted XN UE %s from xnUeConns", xnUe.GetIMSI())

	return true
}
