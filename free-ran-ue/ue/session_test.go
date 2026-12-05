package ue

import (
	"net"
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
)

func TestNewUeSessionStateIsolation(t *testing.T) {
	config := &model.UeConfig{Ue: model.UeIE{
		RanDataPlanePort:  31414,
		RanDataPlanePort2: 31416,
		UeTunnelDevice:    "ueTun0",
		PduSession:        model.PduSessionIE{Snssai: model.SnssaiIE{Sst: "1", Sd: "010203"}},
	}}
	u := NewUe(config, nil)
	first := u.pduSessions[constant.PDU_SESSION_ID]
	second := u.pduSessions[constant.PDU_SESSION_ID2]
	if first == nil || second == nil || first == second {
		t.Fatal("sessions must have distinct, initialized state")
	}
	if u.ranDataPlanePort != 31414 || u.ranDataPlanePort2 != 31416 {
		t.Fatal("data-plane ports were not retained")
	}
	if first.ueTunnelDeviceName != "ueTun0" {
		t.Fatal("existing tunnel name must be preserved")
	}
	if second.ranDataPlaneConn != nil || second.ueTunnelDevice != nil {
		t.Fatal("reserving the second context must not open data-plane resources")
	}

	first.ueIp = "10.60.0.1"
	second.ueIp = "10.60.0.2"
	first.qosRule = []byte{1}
	second.qosRule = []byte{2}
	second.qosRule[0] = 3
	conn, peer := net.Pipe()
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close connection: %v", err)
		}
	}()
	defer func() {
		if err := peer.Close(); err != nil {
			t.Errorf("close peer: %v", err)
		}
	}()
	second.ranDataPlaneConn = conn
	second.readFromTun = make(chan []byte, 1)
	second.readFromTun <- []byte{42}
	if u.GetUeIp() != "10.60.0.1" || first.qosRule[0] != 1 || u.GetRanDataPlaneConn() != nil || first.readFromTun != nil {
		t.Fatal("changing session 2 affected the existing session 1 path")
	}
	other := NewUe(config, nil)
	if other.pduSessions[constant.PDU_SESSION_ID].ueIp != "" || other.pduSessions[constant.PDU_SESSION_ID2] == second {
		t.Fatal("session state must not be shared between UE instances")
	}
}
