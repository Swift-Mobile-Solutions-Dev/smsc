package mapin

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
)

func fuzzServer(t testing.TB) *Server {
	s, err := NewServer(Config{
		Sponsor: "bridge",
		Sink:    ingress.SinkFunc(func(context.Context, *ingress.Message) error { return nil }),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// FuzzMAPForwardSM fuzzes the MAP bridge frame handler (MO-ForwardSM invoke
// payload with hex SM-RP-DA/OA/UI). It must always return a well-formed JSON
// response and never panic.
func FuzzMAPForwardSM(f *testing.F) {
	valid := Request{InvokeID: 1, Version: 3, SMRPDA: "91447700900000", SMRPOA: "91551000F1",
		SMRPUI: "01000B915155100001F100000" + "2C834", IMSI: "001010000000001"}
	b, _ := json.Marshal(valid)
	f.Add(b)
	f.Add([]byte(`{"invoke_id":2,"version":2,"sm_rp_da":"zz","sm_rp_ui":"00"}`))
	f.Add([]byte(`{"invoke_id":3,"version":3,"msisdn":"+15550100","sm_rp_da":"91","sm_rp_ui":""}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{`))
	s := fuzzServer(f)
	f.Fuzz(func(t *testing.T, frame []byte) {
		out := s.process(frame)
		var r Response
		if err := json.Unmarshal(out, &r); err != nil {
			t.Fatalf("response is not valid JSON: %q", out)
		}
		if r.Result != "ok" && r.Result != "error" {
			t.Fatalf("bad result %q", r.Result)
		}
	})
}

// FuzzMAPAddressString fuzzes the MAP AddressString (TOA + BCD) decoder used for
// SM-RP-DA / SM-RP-OA and the SRI-for-SM style address fields.
func FuzzMAPAddressString(f *testing.F) {
	f.Add([]byte{0x91, 0x44, 0x77, 0x00, 0x09, 0xF0})
	f.Add([]byte{0x81, 0x21})
	f.Add([]byte{0x00})
	f.Add([]byte{0x91, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, d, err := ParseAddressString(b)
		if err == nil && len(d) > 2*len(b) {
			t.Fatalf("digits %q longer than input", d)
		}
	})
}
