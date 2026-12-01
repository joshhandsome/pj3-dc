package gnb

import (
	"encoding/hex"
	"errors"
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

func (g *Gnb) registerDataPlaneSession(key sessionKey, session *ranPduSession, server *net.UDPConn) {
	session.SetDataPlaneServer(server)
	g.dlTeidToUe.Store(hex.EncodeToString(session.GetDlTeid()), session)
	g.dataPlaneSessions.Store(key, session)
}

func (g *Gnb) removeDataPlaneSession(key sessionKey, session *ranPduSession) {
	g.dataPlaneSessions.CompareAndDelete(key, session)
	g.dlTeidToUe.CompareAndDelete(hex.EncodeToString(session.GetDlTeid()), session)
	if address := session.GetDataPlaneAddress(); address != nil {
		if server := session.GetDataPlaneServer(); server != nil {
			g.addressToUe.CompareAndDelete(dataPlanePeer{server.LocalAddr().String(), address.String()}, session)
		}
	}
}

func (g *Gnb) startDataPlaneProcessor(server *net.UDPConn) {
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
		go formatGtpPacketAndWriteToGtpChannel(session.GetUlTeid(), packet, g.gtpChannel, g.GnbLogger)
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
	if session.GetDataPlaneServer() != server {
		return
	}
	if old := session.GetDataPlaneAddress(); old != nil {
		g.addressToUe.CompareAndDelete(dataPlanePeer{server.LocalAddr().String(), old.String()}, session)
	}
	session.SetDataPlaneAddress(address)
	g.addressToUe.Store(dataPlanePeer{server.LocalAddr().String(), address.String()}, session)
	g.RanLog.Infof("Bound %s PDU session %d to %s via %s", fields[0], id, address, server.LocalAddr())
}
