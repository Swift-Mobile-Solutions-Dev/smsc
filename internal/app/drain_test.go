package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

func testMsg(t *testing.T, from string) *ingress.Message {
	t.Helper()
	tp, err := ingress.BuildSubmit(ingress.SubmitParams{Dest: sms.Address{TON: 1, NPI: 1, Digits: "15550101"}, DCS: 0xF6, Payload: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	return &ingress.Message{Sponsor: "open", Protocol: "smpp", Originator: from, Destination: "15550101", TPDU: tp}
}

func TestGracefulDrain(t *testing.T) {
	a, _, _ := setup(t, func(o *Options) { o.DrainTimeout = 2 * time.Second; o.MaxInFlight = 4 })
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx := context.Background()
	if err := a.Sink().Accept(ctx, testMsg(t, "15550100")); err != nil {
		t.Fatal(err)
	}

	var order []string
	a.OnDrain(func(context.Context) error { order = append(order, "smpp-unbind"); return nil })
	a.OnDrain(func(context.Context) error { order = append(order, "runner"); return errors.New("boom") })
	err := a.Drain(ctx)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("hook error must surface: %v", err)
	}
	if strings.Join(order, ",") != "smpp-unbind,runner" {
		t.Fatalf("order %v", order)
	}
	// Ingress now answers with clean backpressure rather than accepting.
	if err := a.Sink().Accept(ctx, testMsg(t, "15550100")); !errors.Is(err, ingress.ErrDraining) || !errors.Is(err, ingress.ErrBackpressure) {
		t.Fatalf("got %v", err)
	}
	// The message accepted before the drain is still safely queued.
	c, err := a.Queue().Store().CountByState(ctx)
	if err != nil || c[queue.StateQueued] != 1 {
		t.Fatalf("queue %v %v", c, err)
	}
	if err := a.Drain(ctx); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatal("Drain must be repeatable")
	}
}

func TestRateLimitHotReloadAndMetrics(t *testing.T) {
	a, _, _ := setup(t, func(o *Options) { o.SponsorRate = 1; o.RateBurst = 1 })
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx := context.Background()
	if err := a.Sink().Accept(ctx, testMsg(t, "15550100")); err != nil {
		t.Fatal(err)
	}
	if err := a.Sink().Accept(ctx, testMsg(t, "15550100")); !errors.Is(err, ingress.ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
	a.SetRateLimits(0, 0, 0) // hot reload: unlimited
	if err := a.Sink().Accept(ctx, testMsg(t, "15550100")); err != nil {
		t.Fatalf("after reload: %v", err)
	}

	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{
		`smsc_ingress_messages_total{protocol="smpp",result="accepted"} 2`,
		`smsc_ingress_messages_total{protocol="smpp",result="rate_limited"} 1`,
		`smsc_ingress_drops_total{protocol="smpp",reason="rate_limited"} 1`,
		`smsc_cli_policy_decisions_total{decision="pass",policy="any_cli",sponsor="open"} 3`,
		`smsc_draining 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	if strings.Contains(body, "15550100") {
		t.Error("metrics must not leak numbers")
	}
}

func TestParseFlagsHardening(t *testing.T) {
	_, err := ParseFlags([]string{"-config", "c", "-policy", "p", "-rate-sponsor", "-1"}, nil)
	if err == nil {
		t.Fatal("negative rate must fail")
	}
}
