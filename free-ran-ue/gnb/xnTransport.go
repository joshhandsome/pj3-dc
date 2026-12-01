package gnb

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/free5gc/ngap/ie"
)

// Xn is a project-local protocol, not XnAP. Frame it because a TCP Read can
// contain only part of a message, even when the sender used a single Write.
func writeXnPdu(conn net.Conn, pdu *XnPdu) error {
	raw, err := pdu.Marshal()
	if err != nil {
		return err
	}
	if len(raw) > 65535 {
		return fmt.Errorf("Xn message too large")
	}
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(raw)))
	frame := append(header, raw...)
	for len(frame) > 0 {
		n, err := conn.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func readXnPdu(conn net.Conn) (*XnPdu, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header)
	if size < 2 || size > 65535 {
		return nil, fmt.Errorf("invalid Xn frame size %d", size)
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, err
	}
	pdu := &XnPdu{}
	if err := pdu.Unmarshal(raw); err != nil {
		return nil, err
	}
	return pdu, nil
}

func (g *Gnb) exchangeXn(imsi string, data []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(g.xnDialIp, strconv.Itoa(g.xnDialPort)), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if err := writeXnPdu(conn, NewXnPdu(imsi, data)); err != nil {
		return nil, err
	}
	pdu, err := readXnPdu(conn)
	if err != nil {
		return nil, err
	}
	if pdu.Imsi != imsi {
		return nil, fmt.Errorf("Xn response IMSI mismatch")
	}
	return pdu.Data, nil
}

func (g *Gnb) xnPduSessionResourceSetupRequestTransfer(imsi string, raw []byte) (ie.QosFlowPerTNLInformationItem, error) {
	var info ie.QosFlowPerTNLInformationItem
	response, err := g.exchangeXn(imsi, raw)
	if err != nil {
		return info, err
	}
	err = ie.UnmarshalBinary(response, &info)
	return info, err
}

func (g *Gnb) releaseSecondarySession(imsi string, id uint8) error {
	request := fmt.Sprintf("release-session:%d", id)
	response, err := g.exchangeXn(imsi, []byte(request))
	if err != nil {
		return err
	}
	if string(response) != "released-"+request {
		return fmt.Errorf("invalid Xn release acknowledgement")
	}
	return nil
}

func (g *Gnb) handleXnRelease(conn net.Conn, pdu *XnPdu) bool {
	request := string(pdu.Data)
	if !strings.HasPrefix(request, "release-session:") {
		return false
	}
	id, err := strconv.ParseUint(strings.TrimPrefix(request, "release-session:"), 10, 8)
	if err != nil || id < 1 || id > 15 {
		return true
	}
	g.xnUeConns.Range(func(key, _ any) bool {
		xnUe := key.(*XnUe)
		if xnUe.imsi == pdu.Imsi && xnUe.sessionID == uint8(id) {
			if _, loaded := g.xnUeConns.LoadAndDelete(xnUe); loaded {
				g.removeDataPlaneSession(sessionKey{xnUe.imsi, xnUe.sessionID}, xnUe.ranPduSession)
				xnUe.Release(g.teidGenerator)
			}
		}
		return true
	})
	if err := writeXnPdu(conn, NewXnPdu(pdu.Imsi, []byte("released-"+request))); err != nil {
		g.XnLog.Warnf("Acknowledge Xn release: %v", err)
	}
	return true
}
