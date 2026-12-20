package ingress

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

func TestConnLimiter(t *testing.T) {
	l := NewConnLimiter(3, 2)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	r1, ok1 := l.Acquire(a)
	_, ok2 := l.Acquire(a)
	_, ok3 := l.Acquire(a) // per-IP cap
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("per-ip: %v %v %v", ok1, ok2, ok3)
	}
	if _, ok := l.Acquire(b); !ok {
		t.Fatal("other source rejected")
	}
	if _, ok := l.Acquire(b); ok { // global cap (3)
		t.Fatal("global cap not enforced")
	}
	r1()
	r1() // idempotent
	if _, ok := l.Acquire(b); !ok {
		t.Fatal("slot not released")
	}
}

func TestDedupeKeyRejectsRetransmission(t *testing.T) {
	s, q := testSink(t, QueueSinkOptions{})
	ctx := context.Background()
	m1 := msg(t, "open", "smpp", "1")
	m1.DedupeKey = "call-1|1"
	m2 := msg(t, "open", "smpp", "1")
	m2.DedupeKey = "call-1|1"
	if err := s.Accept(ctx, m1); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(ctx, m2); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("want ErrDuplicate, got %v", err)
	}
	m3 := msg(t, "open", "smpp", "1")
	m3.DedupeKey = "call-1|2"
	if err := s.Accept(ctx, m3); err != nil {
		t.Fatal(err)
	}
	c, _ := q.Store().CountByState(ctx)
	if c[queue.StateQueued] != 2 {
		t.Fatalf("queued %v", c)
	}
}
