package egress

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/lcr"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

func table(t *testing.T) *lcr.Holder {
	t.Helper()
	tb, err := lcr.Compile([]lcr.Rule{{Name: "r", Prefix: "1555", Tiers: []lcr.Tier{
		{Priority: 1, Members: []lcr.Member{{Peer: "p1"}, {Peer: "p2"}}},
		{Priority: 2, Members: []lcr.Member{{Peer: "p3"}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	h := &lcr.Holder{}
	h.Store(tb)
	return h
}

func succeed() Sender {
	return SenderFunc(func(context.Context, *Delivery) (Result, error) { return Result{RemoteID: "x"}, nil })
}

func failWith(err error, n *atomic.Int32) Sender {
	return SenderFunc(func(context.Context, *Delivery) (Result, error) { n.Add(1); return Result{}, err })
}

func TestFailoverTransientThenSuccess(t *testing.T) {
	var n1, n2 atomic.Int32
	d := &Dispatcher{Sponsor: anySponsor, Router: table(t), Rand: func() float64 { return 0 }, Peers: map[string]Sender{
		"p1": failWith(Transientf(nil, "timeout"), &n1),
		"p2": failWith(errors.New("plain error"), &n2), // unclassified = transient
		"p3": succeed(),
	}}
	res, err := d.Dispatch(context.Background(), &Delivery{Destination: "15550100"})
	if err != nil || res.Peer != "p3" || n1.Load() != 1 || n2.Load() != 1 {
		t.Fatalf("res=%+v err=%v n1=%d n2=%d", res, err, n1.Load(), n2.Load())
	}
}

func TestPermanentStopsFailover(t *testing.T) {
	var n1, n3 atomic.Int32
	d := &Dispatcher{Sponsor: anySponsor, Router: table(t), Rand: func() float64 { return 0 }, Peers: map[string]Sender{
		"p1": failWith(Permanentf(nil, "bad dest"), &n1), "p2": succeed(), "p3": failWith(nil, &n3),
	}}
	_, err := d.Dispatch(context.Background(), &Delivery{Destination: "15550100"})
	if !IsPermanent(err) || n1.Load() != 1 || n3.Load() != 0 {
		t.Fatalf("err=%v", err)
	}
}

func TestAllTransientIsTransient(t *testing.T) {
	var n atomic.Int32
	f := failWith(Transientf(nil, "down"), &n)
	d := &Dispatcher{Sponsor: anySponsor, Router: table(t), Peers: map[string]Sender{"p1": f, "p2": f}} // p3 missing
	_, err := d.Dispatch(context.Background(), &Delivery{Destination: "15550100"})
	if err == nil || IsPermanent(err) || n.Load() != 2 {
		t.Fatalf("err=%v n=%d", err, n.Load())
	}
}

func TestNoRouteIsPermanent(t *testing.T) {
	d := &Dispatcher{Sponsor: anySponsor, Router: table(t)}
	if _, err := d.Dispatch(context.Background(), &Delivery{Destination: "99990000"}); !IsPermanent(err) {
		t.Fatalf("err=%v", err)
	}
}

func TestForkPolicy(t *testing.T) {
	var simN, appN atomic.Int32
	var forked atomic.Bool
	app := SenderFunc(func(_ context.Context, d *Delivery) (Result, error) {
		appN.Add(1)
		forked.Store(d.Forked)
		return Result{}, nil
	})
	sim := SenderFunc(func(context.Context, *Delivery) (Result, error) { simN.Add(1); return Result{}, nil })
	mk := func() *Dispatcher {
		simN.Store(0)
		appN.Store(0)
		return &Dispatcher{Sponsor: anySponsor, Router: table(t), Peers: map[string]Sender{"p1": sim, "p2": sim, "p3": sim}, App: app}
	}
	tests := []struct {
		mode     Mode
		sim, app int32
	}{{"", 1, 0}, {ModeSIM, 1, 0}, {ModeApp, 0, 1}, {ModeBoth, 1, 1}}
	for _, tc := range tests {
		if _, err := mk().Dispatch(context.Background(), &Delivery{Destination: "15550100", Mode: tc.mode}); err != nil {
			t.Fatal(err)
		}
		if simN.Load() != tc.sim || appN.Load() != tc.app {
			t.Errorf("mode %q: sim=%d app=%d", tc.mode, simN.Load(), appN.Load())
		}
	}
	if !forked.Load() {
		t.Error("fork copy not flagged")
	}
}

func TestForkAppFailureDoesNotFailSIM(t *testing.T) {
	var n atomic.Int32
	d := &Dispatcher{Sponsor: anySponsor, Router: table(t), Peers: map[string]Sender{"p1": succeed(), "p2": succeed()},
		App: failWith(Transientf(nil, "app down"), &n)}
	if _, err := d.Dispatch(context.Background(), &Delivery{Destination: "15550100", Mode: ModeBoth}); err != nil {
		t.Fatal(err)
	}
	// ...but an app-only delivery with no app is a permanent error.
	d.App = nil
	if _, err := d.Dispatch(context.Background(), &Delivery{Destination: "15550100", Mode: ModeApp}); !IsPermanent(err) {
		t.Fatal("want permanent")
	}
}

func anySponsor(string) (policy.Sponsor, bool) {
	return policy.Sponsor{Name: "s", CLIPolicy: policy.AnyCLI}, true
}

// The dispatcher enforces CLI policy before any protocol sender (MAP, SIP,
// HTTP, SMPP, app) sees the delivery.
func TestCLIPolicyEnforcedBeforeAnySender(t *testing.T) {
	dids := policy.Sponsor{Name: "s", CLIPolicy: policy.SponsorDIDsOnly, DIDs: []string{"+15550101"}}
	rw := policy.Sponsor{Name: "r", CLIPolicy: policy.SponsorDIDsOnly, DIDs: []string{"+15550101"},
		OnCLIMismatch: policy.MismatchRewrite, FallbackDID: "+15550101"}
	resolve := func(n string) (policy.Sponsor, bool) {
		switch n {
		case "s":
			return dids, true
		case "r":
			return rw, true
		}
		return policy.Sponsor{}, false
	}
	var got *Delivery
	rec := SenderFunc(func(_ context.Context, d *Delivery) (Result, error) { got = d; return Result{}, nil })
	mk := func() *Dispatcher {
		got = nil
		return &Dispatcher{Sponsor: resolve, Router: table(t), App: rec,
			Peers: map[string]Sender{"p1": rec, "p2": rec, "p3": rec}}
	}
	for _, mode := range []Mode{ModeSIM, ModeApp} {
		for _, sp := range []string{"unknown", "s"} {
			_, err := mk().Dispatch(context.Background(), &Delivery{Destination: "15550100", Sponsor: sp, Originator: "15550999", Mode: mode})
			if !IsPermanent(err) || got != nil {
				t.Fatalf("mode %q sponsor %q: err=%v sent=%v", mode, sp, err, got != nil)
			}
		}
		orig := &Delivery{Destination: "15550100", Sponsor: "r", Originator: "15550999", Mode: mode}
		if _, err := mk().Dispatch(context.Background(), orig); err != nil {
			t.Fatal(err)
		}
		if got.Originator != "15550101" || got.OrigTON != 1 || got.OrigNPI != 1 || orig.Originator != "15550999" {
			t.Fatalf("rewrite: got=%+v orig=%+v", got, orig)
		}
	}
	nr := &Dispatcher{Router: table(t), Peers: map[string]Sender{"p1": rec}}
	if _, err := nr.Dispatch(context.Background(), &Delivery{Destination: "15550100"}); !IsPermanent(err) {
		t.Fatal("nil resolver must fail closed")
	}
}
