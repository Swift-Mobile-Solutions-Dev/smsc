package mapout

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/lcr"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

type fakeRelay struct {
	err            error
	sc, orig, imsi string
	tpdu           []byte
	calls          int
}

func (f *fakeRelay) MOForwardSM(_ context.Context, sc, orig, imsi string, tpdu []byte) error {
	f.calls++
	f.sc, f.orig, f.imsi, f.tpdu = sc, orig, imsi, append([]byte(nil), tpdu...)
	return f.err
}

func relayDelivery() *egress.Delivery {
	return &egress.Delivery{ID: "m1", Originator: "15550142", IMSI: "001010000000001", MORelay: true, TPDU: []byte{0x41, 0x00, 0x03, 0xDE, 0xAD}}
}

func TestMORelayHappyPath(t *testing.T) {
	f := &fakeRelay{}
	res, err := (&MORelaySender{Client: f, ServiceCentre: "15550199"}).Send(context.Background(), relayDelivery())
	if err != nil || !res.Delivered {
		t.Fatal(res, err)
	}
	if f.sc != "15550199" || f.orig != "15550142" || f.imsi != "001010000000001" || !bytes.Equal(f.tpdu, relayDelivery().TPDU) {
		t.Fatalf("relay args %+v", f)
	}
}

func TestMORelayValidation(t *testing.T) {
	noTPDU, noOrig := relayDelivery(), relayDelivery()
	noTPDU.TPDU, noOrig.Originator = nil, ""
	tests := []struct {
		name string
		sc   string
		d    *egress.Delivery
	}{
		{"missing tpdu", "15550199", noTPDU},
		{"missing originator", "15550199", noOrig},
		{"missing target gt", "", relayDelivery()},
	}
	for _, tc := range tests {
		f := &fakeRelay{}
		if _, err := (&MORelaySender{Client: f, ServiceCentre: tc.sc}).Send(context.Background(), tc.d); !egress.IsPermanent(err) || f.calls != 0 {
			t.Errorf("%s: err=%v calls=%d", tc.name, err, f.calls)
		}
	}
}

func TestMORelayErrorClassification(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		permanent bool
	}{
		{"system failure", &Error{Code: ErrSystemFailure}, false},
		{"congestion", &Error{Code: ErrSMDeliveryFailure, Cause: CauseSCCongestion}, false},
		{"protocol error", &Error{Code: ErrSMDeliveryFailure, Cause: CauseEquipmentProtocolError}, false},
		{"transport", errors.New("bridge down"), false},
		{"invalid sme", &Error{Code: ErrSMDeliveryFailure, Cause: CauseInvalidSMEAddress}, true},
		{"unknown subscriber", &Error{Code: ErrUnknownSubscriber}, true},
		{"unexpected data", &Error{Code: ErrUnexpectedDataValue}, true},
	}
	for _, tc := range tests {
		_, err := (&MORelaySender{Client: &fakeRelay{err: tc.err}, ServiceCentre: "15550199"}).Send(context.Background(), relayDelivery())
		if err == nil || egress.IsPermanent(err) != tc.permanent {
			t.Errorf("%s: err=%v", tc.name, err)
		}
	}
}

// The dispatcher's CLI policy runs before the relay: a rewritten CLI becomes
// RP-OA and a rejected one never reaches the sponsor SMSC.
func TestMORelayCLIPolicy(t *testing.T) {
	p, err := policy.Parse([]byte(`
sponsors:
  - {name: strict, ingress: map, cli_policy: sponsor_dids_only, dids: ["+15550100"]}
  - {name: rewrite, ingress: map, cli_policy: sponsor_dids_only, dids: ["+15550101"], on_cli_mismatch: rewrite, fallback_did: "+15550101"}
`))
	if err != nil {
		t.Fatal(err)
	}
	tb, err := lcr.Compile([]lcr.Rule{{Name: "r", Prefix: "1555", Tiers: []lcr.Tier{{Priority: 1, Members: []lcr.Member{{Peer: "relay"}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	h := &lcr.Holder{}
	h.Store(tb)
	f := &fakeRelay{}
	disp := &egress.Dispatcher{
		Router:  h,
		Peers:   map[string]egress.Sender{"relay": &MORelaySender{Client: f, ServiceCentre: "15550199"}},
		Rand:    func() float64 { return 0 },
		Sponsor: func(n string) (policy.Sponsor, bool) { return p.Sponsor(n) },
	}
	d := relayDelivery()
	d.Destination, d.Sponsor = "15550123", "rewrite"
	if _, err := disp.Dispatch(context.Background(), d); err != nil || f.orig != "15550101" {
		t.Fatalf("rewrite: orig=%q err=%v", f.orig, err)
	}
	f.calls = 0
	d = relayDelivery()
	d.Destination, d.Sponsor = "15550123", "strict"
	if _, err := disp.Dispatch(context.Background(), d); err == nil || f.calls != 0 {
		t.Fatalf("reject: err=%v calls=%d", err, f.calls)
	}
}
