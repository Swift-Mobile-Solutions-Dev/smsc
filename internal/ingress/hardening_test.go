package ingress

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/guard"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

func TestOverloadErrorsMatchNativeThrottles(t *testing.T) {
	if !errors.Is(ErrOverloaded, ErrBackpressure) || !errors.Is(ErrOverloaded, ErrRateLimited) {
		t.Fatal("ErrOverloaded must match both so HTTP/SIP answer 429 and SMPP RTHROTTLED")
	}
	if !errors.Is(ErrDraining, ErrBackpressure) || errors.Is(ErrDraining, ErrRateLimited) {
		t.Fatal("ErrDraining must answer 503-style unavailable, not 429")
	}
}

func TestOriginatorRateLimit(t *testing.T) {
	now := time.Unix(5000, 0)
	lim := guard.NewLimiter(guard.Limits{Rate: 1, Burst: 1}, 0, func() time.Time { return now })
	s, _ := testSink(t, QueueSinkOptions{OriginatorRate: lim})
	ctx := context.Background()
	if err := s.Accept(ctx, msg(t, "open", "smpp", "15550111")); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, msg(t, "open", "smpp", "15550111")); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("same originator: %v", err)
	}
	if err := s.Accept(ctx, msg(t, "open", "smpp", "15550112")); err != nil {
		t.Fatalf("other originator must not be throttled: %v", err)
	}
	if s.opt.Drops.Count("smpp", "originator_rate_limited") != 1 {
		t.Fatalf("drops %v", s.opt.Drops.Reasons())
	}
	lim.SetLimits(guard.Limits{}) // hot reload: disable
	if err := s.Accept(ctx, msg(t, "open", "smpp", "15550111")); err != nil {
		t.Fatalf("after reload: %v", err)
	}
}

func TestCLIAuditPassRewriteReject(t *testing.T) {
	pol := &policy.Policy{Sponsors: []policy.Sponsor{
		{Name: "rw", Ingress: "sip", CLIPolicy: policy.SponsorDIDsOnly, DIDs: []string{"+15550100"},
			OnCLIMismatch: policy.MismatchRewrite, FallbackDID: "+15550100"},
		{Name: "rj", Ingress: "sip", CLIPolicy: policy.SponsorDIDsOnly, DIDs: []string{"+15550101"}},
	}}
	q := queue.New(queue.NewMemory(), queue.Options{})
	s := NewQueueSink(q, QueueSinkOptions{Policy: func() *policy.Policy { return pol }})
	ctx := context.Background()

	if err := s.Accept(ctx, msg(t, "rw", "sip", "15550100")); err != nil {
		t.Fatal(err)
	}
	m := msg(t, "rw", "sip", "15550177")
	if err := s.Accept(ctx, m); err != nil {
		t.Fatal(err)
	}
	if m.Originator != "15550100" || m.OriginatorTON != 1 || m.OriginatorNPI != 1 {
		t.Fatalf("not rewritten: %q", m.Originator)
	}
	if err := s.Accept(ctx, msg(t, "rj", "sip", "15550177")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("got %v", err)
	}
	a := s.Audit()
	for _, c := range []struct {
		sponsor, decision string
	}{{"rw", guard.DecisionPass}, {"rw", guard.DecisionRewrite}, {"rj", guard.DecisionReject}} {
		if a.Count(c.sponsor, policy.SponsorDIDsOnly, c.decision) != 1 {
			t.Errorf("%s/%s not counted: %+v", c.sponsor, c.decision, a.Snapshot())
		}
	}
}

func TestSinkGateOverloadAndDrain(t *testing.T) {
	g := guard.NewGate(1)
	s, _ := testSink(t, QueueSinkOptions{Gate: g})
	ctx := context.Background()

	hold, err := g.Enter() // simulate one in-flight request
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, msg(t, "open", "smpp", "1")); !errors.Is(err, ErrOverloaded) {
		t.Fatalf("got %v", err)
	}
	hold()
	if err := s.Accept(ctx, msg(t, "open", "smpp", "1")); err != nil {
		t.Fatal(err)
	}
	g.Drain()
	err = s.Accept(ctx, msg(t, "open", "smpp", "1"))
	if !errors.Is(err, ErrDraining) || errors.Is(err, ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
	if s.opt.Drops.Count("smpp", "overloaded") != 1 || s.opt.Drops.Count("smpp", "draining") != 1 {
		t.Fatalf("drops %v", s.opt.Drops.Reasons())
	}
}

func TestQueueDepthIsOverloaded(t *testing.T) {
	s, _ := testSink(t, QueueSinkOptions{MaxPending: 1})
	ctx := context.Background()
	if err := s.Accept(ctx, msg(t, "open", "smpp", "1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, msg(t, "open", "smpp", "1")); !errors.Is(err, ErrOverloaded) {
		t.Fatalf("got %v", err)
	}
}
