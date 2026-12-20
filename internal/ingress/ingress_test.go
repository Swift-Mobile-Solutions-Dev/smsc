package ingress

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

func testSink(t *testing.T, opt QueueSinkOptions) (*QueueSink, *queue.Queue) {
	t.Helper()
	pol := &policy.Policy{Sponsors: []policy.Sponsor{
		{Name: "open", Ingress: "smpp", CLIPolicy: policy.AnyCLI},
		{Name: "dids", Ingress: "sip", CLIPolicy: policy.SponsorDIDsOnly, DIDs: []string{"+15550100"}},
	}}
	opt.Policy = func() *policy.Policy { return pol }
	q := queue.New(queue.NewMemory(), queue.Options{})
	return NewQueueSink(q, opt), q
}

func msg(t *testing.T, sponsor, proto, from string) *Message {
	tp, err := BuildSubmit(SubmitParams{Dest: sms.Address{TON: 1, NPI: 1, Digits: "15550101"}, DCS: 0xF6, Payload: []byte{1, 2}})
	if err != nil {
		t.Fatal(err)
	}
	return &Message{Sponsor: sponsor, Protocol: proto, Originator: from, Destination: "15550101", TPDU: tp}
}

func TestQueueSinkPolicy(t *testing.T) {
	s, q := testSink(t, QueueSinkOptions{})
	ctx := context.Background()
	if err := s.Accept(ctx, msg(t, "open", "smpp", "anything")); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]*Message{
		"unknown sponsor":  msg(t, "ghost", "smpp", "1"),
		"wrong ingress":    msg(t, "open", "sip", "1"),
		"foreign DID":      msg(t, "dids", "sip", "15550199"),
		"empty originator": msg(t, "dids", "sip", ""),
	} {
		if err := s.Accept(ctx, m); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if err := s.Accept(ctx, msg(t, "dids", "sip", "15550100")); err != nil {
		t.Fatalf("own DID rejected: %v", err)
	}
	c, _ := q.Store().CountByState(ctx)
	if c[queue.StateQueued] != 2 {
		t.Fatalf("queued %v", c)
	}
	if s.opt.Drops.Count("smpp", "forbidden") != 1 || s.opt.Drops.Count("sip", "forbidden") != 3 {
		t.Fatalf("drops %v", s.opt.Drops.Reasons())
	}
}

func TestQueueSinkNoPolicyFailsClosed(t *testing.T) {
	s, _ := testSink(t, QueueSinkOptions{})
	s.opt.Policy = func() *policy.Policy { return nil }
	if err := s.Accept(context.Background(), msg(t, "open", "smpp", "1")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("got %v", err)
	}
}

func TestBackpressureAndRate(t *testing.T) {
	s, _ := testSink(t, QueueSinkOptions{MaxPending: 2})
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := s.Accept(ctx, msg(t, "open", "smpp", "1")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Accept(ctx, msg(t, "open", "smpp", "1")); !errors.Is(err, ErrBackpressure) {
		t.Fatalf("got %v", err)
	}
	now := time.Unix(1000, 0)
	r, _ := testSink(t, QueueSinkOptions{RatePerSecond: 1, Now: func() time.Time { return now }})
	if err := r.Accept(ctx, msg(t, "open", "smpp", "1")); err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(ctx, msg(t, "open", "smpp", "1")); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
	now = now.Add(time.Second)
	if err := r.Accept(ctx, msg(t, "open", "smpp", "1")); err != nil {
		t.Fatalf("window did not reset: %v", err)
	}
}

func TestBuildSubmitGSM7AndLimits(t *testing.T) {
	p, dcs, _ := TextPayload("hello")
	tp, err := BuildSubmit(SubmitParams{Dest: sms.Address{TON: 1, NPI: 1, Digits: "15550101"}, DCS: dcs, Payload: p})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := sms.UnmarshalSubmit(tp)
	if s.UDL != 5 {
		t.Fatalf("UDL %d", s.UDL)
	}
	if _, err := BuildSubmit(SubmitParams{Dest: sms.Address{Digits: "1"}, DCS: 0xF6, Payload: make([]byte, 141)}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("oversize accepted: %v", err)
	}
	if _, err := BuildSubmit(SubmitParams{Dest: sms.Address{Digits: "1x"}, Payload: []byte("a")}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad digits accepted: %v", err)
	}
}

func TestPeersFailClosed(t *testing.T) {
	var none Peers
	p, err := ParsePeers("192.0.2.0/24", "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if none.Contains(AddrOf(&fakeAddr{"192.0.2.1:1"})) || !p.Contains(AddrOf(&fakeAddr{"192.0.2.1:99"})) ||
		!p.Contains(AddrOf(&fakeAddr{"198.51.100.7:1"})) || p.Contains(AddrOf(&fakeAddr{"203.0.113.1:1"})) {
		t.Fatal("allowlist wrong")
	}
	if _, err := ParsePeers("nonsense"); err == nil {
		t.Fatal("bad peer accepted")
	}
}

type fakeAddr struct{ s string }

func (f *fakeAddr) Network() string { return "tcp" }
func (f *fakeAddr) String() string  { return f.s }
