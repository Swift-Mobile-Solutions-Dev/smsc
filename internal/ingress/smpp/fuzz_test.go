package smpp

import (
	"bytes"
	"testing"
)

// FuzzReadPDU feeds arbitrary bytes to the PDU framer and the body parsers. It
// must never panic; accepted PDUs must survive a marshal/read round trip.
func FuzzReadPDU(f *testing.F) {
	bind := Bind{SystemID: "esme1", Password: "pw", InterfaceVersion: 0x34}
	sm := &SM{SrcAddr: "15550100", DstAddr: "15550101", ShortMessage: []byte("hi"), ESMClass: 0x40}
	for _, p := range []*PDU{
		{Command: CmdBindTransceive, Sequence: 1, Body: bind.marshal()},
		{Command: CmdSubmitSM, Sequence: 2, Body: sm.marshal()},
		{Command: CmdEnquireLink, Sequence: 3},
		{Command: CmdUnbind, Sequence: 4},
	} {
		f.Add(p.Marshal())
	}
	f.Add([]byte{0, 0, 0, 16, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ReadPDU(bytes.NewReader(data))
		if err != nil || p == nil {
			return
		}
		_, _ = parseBind(p.Body)
		_, _ = parseSM(p.Body)
		again, err := ReadPDU(bytes.NewReader(p.Marshal()))
		if err != nil || again.Command != p.Command || again.Sequence != p.Sequence || !bytes.Equal(again.Body, p.Body) {
			t.Fatalf("round trip mismatch: %+v vs %+v (%v)", p, again, err)
		}
	})
}
