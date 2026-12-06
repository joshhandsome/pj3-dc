package gnb

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

type sessionKey struct {
	imsi string
	id   uint8
}

// Include the listener: the same remote address can use two RAN ports.
type dataPlanePeer struct {
	local  string
	remote string
}

func (g *Gnb) registerDataPlaneSession(key sessionKey, session *ranPduSession, server *net.UDPConn) error {
	session.SetDataPlaneServer(server)
	if _, loaded := g.dataPlaneSessions.LoadOrStore(key, session); loaded {
		return fmt.Errorf("data-plane session %d already exists for %s", key.id, key.imsi)
	}
	g.dlTeidToUe.Store(hex.EncodeToString(session.GetDlTeid()), session)
	return nil
}

func (g *Gnb) removeDataPlaneSession(key sessionKey, session *ranPduSession) {
	session.mu.Lock()
	defer session.mu.Unlock()
	session.released = true
	g.dataPlaneSessions.CompareAndDelete(key, session)
	g.dlTeidToUe.CompareAndDelete(hex.EncodeToString(session.dlTeid), session)
	if address := session.dataPlaneAddress; address != nil {
		if server := session.dataPlaneServer; server != nil {
			g.addressToUe.CompareAndDelete(dataPlanePeer{server.LocalAddr().String(), address.String()}, session)
		}
	}
}

func (g *Gnb) startDataPlaneProcessor(ctx context.Context, server *net.UDPConn) {
	buffer := make([]byte, 65535)
	for {
		n, address, err := server.ReadFromUDP(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			g.RanLog.Warnf("Read RAN data plane: %v", err)
			continue
		}
		packet := append([]byte(nil), buffer[:n]...)
		prefix := constant.UE_DATA_PLANE_INITIAL_PACKET + " "
		if strings.HasPrefix(string(packet), prefix) {
			// Bind synchronously, before processing the following data datagram.
			g.bindDataPlaneSession(server, address, string(packet[len(prefix):]))
			continue
		}
		value, ok := g.addressToUe.Load(dataPlanePeer{server.LocalAddr().String(), address.String()})
		if !ok {
			continue
		}
		session := value.(*ranPduSession)
		if len(session.GetUlTeid()) != 4 {
			continue
		}
		select {
		case g.gtpChannel <- formatGtpPacket(session.GetUlTeid(), packet):
		case <-ctx.Done():
			return
		}
	}
}

func (g *Gnb) bindDataPlaneSession(server *net.UDPConn, address *net.UDPAddr, identity string) {
	fields := strings.Fields(identity)
	if len(fields) != 2 {
		return
	}
	id, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return
	}
	value, ok := g.dataPlaneSessions.Load(sessionKey{fields[0], uint8(id)})
	if !ok {
		return
	}
	session := value.(*ranPduSession)
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.released || session.dataPlaneServer != server || len(session.ulTeid) != 4 {
		return
	}
	if old := session.dataPlaneAddress; old != nil {
		g.addressToUe.CompareAndDelete(dataPlanePeer{server.LocalAddr().String(), old.String()}, session)
	}
	session.dataPlaneAddress = address
	g.addressToUe.Store(dataPlanePeer{server.LocalAddr().String(), address.String()}, session)
	if _, err := server.WriteToUDP([]byte("SESSION_READY "+identity), address); err != nil {
		g.RanLog.Warnf("Acknowledge session binding: %v", err)
	}
	g.RanLog.Infof("Bound %s PDU session %d to %s via %s", fields[0], id, address, server.LocalAddr())
}
