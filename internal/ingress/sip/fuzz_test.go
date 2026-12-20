package sip

import "testing"

// FuzzParseSIPMessage fuzzes the SIP MESSAGE request parser and, for every
// request it accepts, the 3GPP RP-DATA parser on its body.
func FuzzParseSIPMessage(f *testing.F) {
	f.Add([]byte("MESSAGE tel:+15550101 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1\r\nFrom: <sip:a@example.test>;tag=1\r\nTo: <tel:+15550101>\r\nCall-ID: c1\r\nCSeq: 1 MESSAGE\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"))
	f.Add([]byte("MESSAGE tel:+15550101 SIP/2.0\r\nv: x\r\nl: 4\r\nc: application/vnd.3gpp.sms\r\n\r\n" + string(MarshalRPData(1, nil, []byte{0x91, 0x51}, []byte{0x01, 0x00}))))
	f.Add([]byte("MESSAGE x SIP/2.0\r\nContent-Length: -1\r\n\r\n"))
	f.Add([]byte("\r\n\r\nINVITE"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRequest(b)
		if err == nil {
			_ = r.Response(200, "OK", "Retry-After: 1")
			_, _ = ParseRP(r.Body)
		}
	})
}

// FuzzParseRP fuzzes the RP-DATA / RP-ACK / RP-ERROR parser directly.
func FuzzParseRP(f *testing.F) {
	f.Add(MarshalRPData(7, nil, []byte{0x91, 0x44, 0x77}, []byte{0x01, 0x00, 0x0B, 0x91}))
	f.Add([]byte{0x02, 0x01})
	f.Add([]byte{0x04, 0x01, 0x02, 0x01, 0x16})
	f.Add([]byte{0x00, 0x00, 0xFF})
	f.Fuzz(func(t *testing.T, b []byte) {
		if rp, err := ParseRP(b); err == nil {
			_ = rp.KindName()
		}
	})
}
