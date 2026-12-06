package gnb

import (
	"net"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
)

// XnUe owns a single session delegated to this RAN by its master.
type XnUe struct {
	imsi      string
	sessionID uint8
	*ranPduSession
}

func NewXnUe(imsi string, dlTeid []byte, address *net.UDPAddr) *XnUe {
	session := newRanPduSession()
	session.SetDlTeid(dlTeid)
	session.SetDataPlaneAddress(address)
	return &XnUe{imsi: imsi, sessionID: constant.PDU_SESSION_ID, ranPduSession: session}
}

func (x *XnUe) Release(generator *TeidGenerator) {
	generator.ReleaseTeid(x.GetDlTeid())
}

func (x *XnUe) GetIMSI() string { return x.imsi }
