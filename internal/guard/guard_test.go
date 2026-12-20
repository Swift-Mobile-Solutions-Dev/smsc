package guard

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestLimiterRefillAndHotReload(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(Limits{Rate: 1, Burst: 2}, 0, func() time.Time { return now })
	if !l.Allow("a") || !l.Allow("a") || l.Allow("a") {
		t.Fatal("burst of 2 expected")
	}
	if !l.Allow("b") {
		t.Fatal("keys are independent")
	}
	now = now.Add(time.Second)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("one token should refill after 1s")
	}
	l.SetLimits(Limits{Rate: 100, Burst: 100})
	now = now.Add(time.Second)
	for i := 0; i < 100; i++ {
		if !l.Allow("a") {
			t.Fatalf("reloaded limit denied at %d", i)
		}
	}
	l.SetLimits(Limits{})
	for i := 0; i < 1000; i++ {
		if !l.Allow("a") {
			t.Fatal("disabled limiter must allow")
		}
	}
}

func TestLimiterKeyCapFailsClosed(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(Limits{Rate: 1, Burst: 1}, 2, func() time.Time { return now })
	l.Allow("a")
	l.Allow("b")
	if l.Allow("c") {
		t.Fatal("table full of active buckets must deny unknown keys")
	}
	now = now.Add(2 * time.Second) // both refilled, so evictable
	if !l.Allow("c") {
		t.Fatal("idle buckets should be evicted")
	}
	if l.Len() > 2 {
		t.Fatalf("len %d", l.Len())
	}
}

func TestLimiterRace(t *testing.T) {
	l := NewLimiter(Limits{Rate: 1000, Burst: 10}, 0, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				l.Allow("k")
				if j%50 == 0 {
					l.SetLimits(Limits{Rate: 500, Burst: 5})
				}
			}
		}()
	}
	wg.Wait()
}

func TestIdentityAndKeySetFailClosed(t *testing.T) {
	if (IdentitySet{}).Contains("x") || (KeySet{}).Contains("x") {
		t.Fatal("zero values must deny")
	}
	s := NewIdentitySet(" GT:447700900000 ", "")
	if !s.Contains("gt:447700900000") || s.Contains("") || s.Contains("gt:1") || s.Len() != 1 {
		t.Fatal("identity matching")
	}
	k := NewKeySet("key-one", "key-two", "")
	if !k.Contains("key-two") || k.Contains("key-three") || k.Contains("") {
		t.Fatal("key matching")
	}
}

func TestCLIAudit(t *testing.T) {
	var a CLIAudit
	a.Record("s1", "any_cli", DecisionPass)
	a.Record("s1", "any_cli", DecisionPass)
	a.Record("s2", "sponsor_dids_only", DecisionReject)
	if a.Count("s1", "any_cli", DecisionPass) != 2 {
		t.Fatal("count")
	}
	snap := a.Snapshot()
	if len(snap) != 2 || snap[0].Sponsor != "s1" || snap[1].Decision != DecisionReject {
		t.Fatalf("snapshot %+v", snap)
	}
}

func TestGateCapAndDrain(t *testing.T) {
	g := NewGate(2)
	d1, err := g.Enter()
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := g.Enter()
	if _, err := g.Enter(); !errors.Is(err, ErrAtCapacity) {
		t.Fatalf("got %v", err)
	}
	d1()
	d1() // idempotent
	if g.InFlight() != 1 {
		t.Fatalf("in flight %d", g.InFlight())
	}
	g.Drain()
	g.Drain()
	if _, err := g.Enter(); !errors.Is(err, ErrDraining) {
		t.Fatalf("got %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := g.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait should time out, got %v", err)
	}
	go func() { time.Sleep(10 * time.Millisecond); d2() }()
	if err := g.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestGateDrainWhenIdle(t *testing.T) {
	g := NewGate(0)
	g.Drain()
	if err := g.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}
