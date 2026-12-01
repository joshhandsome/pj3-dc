package ue

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/util"
)

func nextTunnelName(name string) string {
	i := len(name)
	for i > 0 && name[i-1] >= '0' && name[i-1] <= '9' {
		i--
	}
	index, err := strconv.Atoi(name[i:])
	if err != nil {
		return name + "1"
	}
	return name[:i] + strconv.Itoa(index+1)
}

func (u *Ue) connectToRanDataPlane() error {
	for _, id := range []uint8{constant.PDU_SESSION_ID, constant.PDU_SESSION_ID2} {
		session := u.pduSessions[id]
		ip, port, localIP := u.ranDataPlaneIp, u.ranDataPlanePort, u.localDataPlaneIp
		if id == constant.PDU_SESSION_ID2 {
			port = u.ranDataPlanePort2
			if u.isNrdcEnabled() {
				ip, port, localIP = u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port, u.nrdc.dcLocalDataPlaneIp
			}
		}
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid data-plane port %d for PDU session %d", port, id)
		}
		conn, err := util.UdpDialWithOptionalLocalAddress(ip, port, localIP)
		if err != nil {
			return fmt.Errorf("connect PDU session %d data plane: %w", id, err)
		}
		session.ranDataPlaneConn = conn
		// The identity includes the session: IMSI alone cannot distinguish two TUNs.
		hello := fmt.Sprintf("%s %s%s %d", constant.UE_DATA_PLANE_INITIAL_PACKET, constant.UE_IMSI_PREFIX, u.supi, id)
		if _, err := conn.Write([]byte(hello)); err != nil {
			return fmt.Errorf("initialize PDU session %d data plane: %w", id, err)
		}
		u.RanLog.Infof("PDU session %d data plane connected to %s:%d", id, ip, port)
	}
	return nil
}

func (u *Ue) setupTunnelDevice() error {
	if u.ignoreSetupTunnel {
		return nil
	}
	for _, id := range []uint8{constant.PDU_SESSION_ID, constant.PDU_SESSION_ID2} {
		session := u.pduSessions[id]
		if net.ParseIP(session.ueIp).To4() == nil {
			return fmt.Errorf("PDU session %d has no valid IPv4 address", id)
		}
		tun, err := bringUpUeTunnelDevice(session.ueTunnelDeviceName, session.ueIp)
		if err != nil {
			return fmt.Errorf("set up PDU session %d TUN: %w", id, err)
		}
		session.ueTunnelDevice = tun
		session.readFromTun = make(chan []byte)
		session.readFromRan = make(chan []byte)
		u.TunLog.Infof("PDU session %d: %s, IP %s", id, session.ueTunnelDeviceName, session.ueIp)
	}
	return nil
}

// Socket and TUN pointers are fixed before workers start. Closing them unblocks
// Read; channels are left open because a reader may still be delivering a packet.
func (u *Ue) closeDataPlane() {
	u.closeDataPlaneOnce.Do(func() {
		for _, session := range u.pduSessions {
			if session.ranDataPlaneConn != nil {
				if err := session.ranDataPlaneConn.Close(); err != nil {
					u.RanLog.Debugf("Close data-plane socket: %v", err)
				}
			}
			if session.ueTunnelDevice != nil {
				if err := session.ueTunnelDevice.Close(); err != nil {
					u.TunLog.Debugf("Close TUN: %v", err)
				}
			}
		}
	})
}

func (u *Ue) startDataPlane(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-ctx.Done()
		u.closeDataPlane()
	}()
	if u.ignoreSetupTunnel {
		return
	}
	for _, session := range u.pduSessions {
		wg.Add(3)
		go u.readSessionPackets(ctx, wg, session.ueTunnelDevice, session.readFromTun, true)
		go u.readSessionPackets(ctx, wg, session.ranDataPlaneConn, session.readFromRan, false)
		go u.handleSessionDataPlane(ctx, wg, session)
	}
}

func (u *Ue) readSessionPackets(ctx context.Context, wg *sync.WaitGroup, source io.Reader, packets chan<- []byte, fromTun bool) {
	defer wg.Done()
	buffer := make([]byte, 65535)
	for {
		n, err := source.Read(buffer)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				u.RanLog.Warnf("Read session data plane: %v", err)
			}
			return
		}
		if n == 0 || (fromTun && buffer[0]>>4 != 4) {
			continue
		}
		packet := append([]byte(nil), buffer[:n]...)
		select {
		case packets <- packet:
		case <-ctx.Done():
			return
		}
	}
}

func (u *Ue) handleSessionDataPlane(ctx context.Context, wg *sync.WaitGroup, session *pduSessionContext) {
	defer wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-session.readFromTun:
			if _, err := session.ranDataPlaneConn.Write(packet); err != nil {
				u.RanLog.Debugf("Write session data plane: %v", err)
				return
			}
		case packet := <-session.readFromRan:
			if _, err := session.ueTunnelDevice.Write(packet); err != nil {
				u.TunLog.Debugf("Write session TUN: %v", err)
				return
			}
		}
	}
}
