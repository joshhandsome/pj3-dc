package gnb

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
)

type TeidGenerator struct {
	teids sync.Map
	mtx   sync.Mutex
}

func NewTeidGenerator() *TeidGenerator {
	return &TeidGenerator{
		teids: sync.Map{},
		mtx:   sync.Mutex{},
	}
}

func (t *TeidGenerator) AllocateTeid() []byte {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	for i := 1; i <= 65535; i++ {
		if _, exists := t.teids.Load(int64(i)); !exists {
			t.teids.Store(int64(i), true)

			teid, err := hex.DecodeString(t.formatAsString(int64(i)))
			if err != nil {
				panic(fmt.Errorf("error decode teid: %v", err))
			}

			return []byte(teid)
		}
	}

	return []byte{}
}

func (t *TeidGenerator) ReleaseTeid(teid []byte) {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	if len(teid) == 0 {
		return
	}
	value := t.deFormatFromString(hex.EncodeToString(teid))

	if _, exists := t.teids.Load(value); exists {
		t.teids.Delete(value)
	} else {
		panic(fmt.Errorf("attempting to release teid %s that is not allocated", hex.EncodeToString(teid)))
	}
}

func (t *TeidGenerator) formatAsString(teid int64) string {
	return fmt.Sprintf("%08x", teid)
}

func (t *TeidGenerator) deFormatFromString(teid string) int64 {
	teidInt, err := strconv.ParseInt(teid, 16, 64)
	if err != nil {
		panic(fmt.Errorf("error deformat teid: %v", err))
	}
	return teidInt
}

// get packet with GTP header from gtpChannel and forward to N3 connection
func forwardGtpPacketToN3Conn(ctx context.Context, n3Conn *net.UDPConn, gtpChannel chan []byte, gnbLogger *logger.GnbLogger) {
	for {
		select {
		case <-ctx.Done():
			gnbLogger.GtpLog.Debugln("Forward GTP packet to N3 connection stopped")
			return
		case packet := <-gtpChannel:
			n, err := n3Conn.Write(packet)
			if err != nil {
				gnbLogger.GtpLog.Errorf("Error writing GTP packet to N3 connection: %v", err)
				return
			}
			gnbLogger.GtpLog.Tracef("Forwarded %d bytes of GTP packet to N3 connection", n)
			gnbLogger.GtpLog.Debugln("Forwarded GTP packet to N3 connection")
		}
	}
}

// receive GTP packet from N3 connection and forward to UE according to the GTP header's TEID
func receiveGtpPacketFromN3Conn(ctx context.Context, n3Conn *net.UDPConn, ranDataPlaneServer *net.UDPConn, gnbLogger *logger.GnbLogger, dlTeidToUe *sync.Map) {
	buffer := make([]byte, 4096)
	for {
		n, err := n3Conn.Read(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// e.g. an ICMP port-unreachable surfaced on the connected
			// socket; there is no packet to process.
			gnbLogger.GtpLog.Warnf("Error reading GTP packet from N3 connection: %v", err)
			continue
		}
		if n < 8 {
			gnbLogger.GtpLog.Warnf("Short GTP packet (%d bytes) from N3 connection, dropping", n)
			continue
		}
		gnbLogger.GtpLog.Tracef("Received %d bytes of GTP packet from N3 connection: %+v", n, buffer[:n])
		gnbLogger.GtpLog.Tracef("Received %d bytes of GTP packet from N3 connection", n)

		tmp := make([]byte, n)
		copy(tmp, buffer[:n])
		forwardPacketToUe(tmp, ranDataPlaneServer, dlTeidToUe, gnbLogger)
	}
}

// format GTP packet and write to gtpChannel
func formatGtpPacket(teid []byte, packet []byte) []byte {
	gtpHeader := make([]byte, 12)

	gtpHeader[0] = 0x32
	gtpHeader[1] = 0xff
	binary.BigEndian.PutUint16(gtpHeader[2:], uint16(len(packet)+4))
	copy(gtpHeader[4:], teid)
	gtpHeader[8], gtpHeader[9], gtpHeader[10], gtpHeader[11] = 0x00, 0x00, 0x00, 0x00

	return append(gtpHeader, packet...)
}

// forward packet to UE according to the GTP header's TEID
func forwardPacketToUe(gtpPacket []byte, ranDataPlaneServer *net.UDPConn, dlTeidToUe *sync.Map, gnbLogger *logger.GnbLogger) {
	teid, payload, err := parseGtpPacket(gtpPacket)
	if err != nil {
		gnbLogger.GtpLog.Warnf("Error parsing GTP packet: %v", err)
		return
	}
	gnbLogger.GtpLog.Tracef("Parsed GTP packet: TEID: %s, Payload: %+v", teid, payload)

	ue, exists := dlTeidToUe.Load(teid)
	if !exists {
		gnbLogger.GtpLog.Warnf("No UE found for DL TEID: %s", teid)
		return
	}

	session, ok := ue.(*ranPduSession)
	if !ok {
		return
	}
	session.mu.RLock()
	defer session.mu.RUnlock()
	if session.released || session.dataPlaneAddress == nil || session.dataPlaneServer == nil {
		return
	}
	if _, err := session.dataPlaneServer.WriteToUDP(payload, session.dataPlaneAddress); err != nil {
		gnbLogger.GtpLog.Warnf("Write GTP payload to session: %v", err)
	}
}

// parse GTP packet, will return the TEID and payload
func parseGtpPacket(packet []byte) (string, []byte, error) {
	if len(packet) < 8 {
		return "", nil, fmt.Errorf("short GTP header")
	}
	if packet[0]>>5 != 1 || packet[1] != 0xff {
		return "", nil, fmt.Errorf("not a GTPv1 user-data packet")
	}
	end := 8 + int(binary.BigEndian.Uint16(packet[2:4]))
	if end > len(packet) {
		return "", nil, fmt.Errorf("truncated GTP payload")
	}
	offset := 8
	if packet[0]&0x07 != 0 {
		// E, S or PN implies all four optional header bytes, including next type.
		if end < 12 {
			return "", nil, fmt.Errorf("short optional GTP header")
		}
		offset = 12
		if packet[0]&constant.IS_NEXT_EXTENSION_HEADER != 0 {
			nextType := packet[11]
			for nextType != 0 {
				if offset >= end {
					return "", nil, fmt.Errorf("missing GTP extension header")
				}
				size := int(packet[offset]) * 4
				if size < 4 || offset+size > end {
					return "", nil, fmt.Errorf("invalid GTP extension length")
				}
				nextType = packet[offset+size-1]
				offset += size
			}
		}
	}
	return hex.EncodeToString(packet[4:8]), packet[offset:end], nil
}
