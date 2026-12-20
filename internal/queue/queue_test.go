package queue

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func backends(t *testing.T) map[string]func(t *testing.T) Store {
	b := map[string]func(t *testing.T) Store{
		"memory": func(*testing.T) Store { return NewMemory() },
		"sqlite": func(t *testing.T) Store {
			s, err := OpenSQL(context.Background(), "sqlite", filepath.Join(t.TempDir(), "q.db"))
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
	}
	if dsn := os.Getenv("SMSC_TEST_POSTGRES_DSN"); dsn != "" {
		b["postgres"] = func(t *testing.T) Store {
			s, err := OpenSQL(context.Background(), "pgx", dsn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec(`DELETE FROM smsc_queue`); err != nil {
				t.Fatal(err)
			}
			return s
		}
	}
	return b
}

func forEach(t *testing.T, fn func(t *testing.T, q *Queue, clk *clock)) {
	for name, mk := range backends(t) {
		t.Run(name, func(t *testing.T) {
			clk := &clock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
			st := mk(t)
			t.Cleanup(func() { st.Close() })
			q := New(st, Options{
				Retry: RetryPolicy{Initial: time.Minute, Max: 10 * time.Minute, Multiplier: 2, MaxAttempts: 4},
				Lease: time.Minute, DefaultValidity: time.Hour, Now: clk.now,
			})
			fn(t, q, clk)
		})
	}
}

func msg(id, msisdn, imsi string) *Message {
	return &Message{ID: id, MSISDN: msisdn, IMSI: imsi, Originator: "15550100", TPDU: []byte{0x01, 0xFF, 0x00, 0x7F}}
}

func TestBackoffDelay(t *testing.T) {
	p := RetryPolicy{Initial: time.Minute, Max: 10 * time.Minute, Multiplier: 2}
	want := []time.Duration{1, 2, 4, 8, 10, 10}
	for i, w := range want {
		if got := p.Delay(i + 1); got != w*time.Minute {
			t.Errorf("attempt %d: %v want %v", i+1, got, w*time.Minute)
		}
	}
	if d := p.Delay(100000); d != 10*time.Minute {
		t.Errorf("overflow delay %v", d)
	}
	if d := (RetryPolicy{Initial: time.Second, Multiplier: 10}).Delay(100000); d <= 0 {
		t.Errorf("uncapped overflow gave %v", d)
	}
}

func TestPersistenceAndTPDUPreserved(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		m := msg("a", "15550100", "001010000000001")
		if err := q.Submit(ctx, m); err != nil {
			t.Fatal(err)
		}
		if err := q.Submit(ctx, msg("a", "15550100", "")); err != ErrDuplicate {
			t.Fatalf("want ErrDuplicate, got %v", err)
		}
		got, err := q.Store().Get(ctx, "a")
		if err != nil {
			t.Fatal(err)
		}
		if got.State != StateQueued || !bytes.Equal(got.TPDU, m.TPDU) || got.IMSI != "001010000000001" ||
			!got.ExpiresAt.Equal(clk.now().Add(time.Hour)) {
			t.Fatalf("unexpected %+v", got)
		}
		if _, err := q.Store().Get(ctx, "missing"); err != ErrNotFound {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
		if err := q.Submit(ctx, &Message{ID: "x"}); err == nil {
			t.Fatal("incomplete message must be rejected")
		}
	})
}

func TestReopenKeepsMessages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.db")
	ctx := context.Background()
	s1, err := OpenSQL(ctx, "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	q1 := New(s1, Options{Now: func() time.Time { return now }})
	if err := q1.Submit(ctx, msg("p", "15550101", "")); err != nil {
		t.Fatal(err)
	}
	s1.Close()
	s2, err := OpenSQL(ctx, "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if m, err := s2.Get(ctx, "p"); err != nil || m.State != StateQueued {
		t.Fatalf("not persisted: %+v %v", m, err)
	}
}

func TestDeliveryFlowAndStateGuards(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		_ = q.Submit(ctx, msg("a", "15550100", ""))
		if err := q.Delivered(ctx, "a"); err != ErrInvalidState {
			t.Fatalf("delivering QUEUED must fail, got %v", err)
		}
		got, err := q.Next(ctx, 10)
		if err != nil || len(got) != 1 || got[0].State != StateInFlight || got[0].Attempts != 1 {
			t.Fatalf("claim: %+v %v", got, err)
		}
		if again, _ := q.Next(ctx, 10); len(again) != 0 {
			t.Fatal("in-flight message must not be claimed twice")
		}
		if err := q.Delivered(ctx, "a"); err != nil {
			t.Fatal(err)
		}
		if err := q.Delivered(ctx, "a"); err != ErrInvalidState {
			t.Fatalf("double ack: %v", err)
		}
		if err := q.Delivered(ctx, "nope"); err != ErrNotFound {
			t.Fatalf("unknown id: %v", err)
		}
		c, _ := q.Store().CountByState(ctx)
		if c[StateDelivered] != 1 {
			t.Fatalf("counts %v", c)
		}
	})
}

func TestRetryBackoffAndMaxAttempts(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		q.opt.DefaultValidity = 24 * time.Hour
		_ = q.Submit(ctx, msg("a", "15550100", ""))
		for i, delay := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
			got, _ := q.Next(ctx, 1)
			if len(got) != 1 {
				t.Fatalf("attempt %d: nothing due", i+1)
			}
			st, err := q.Failed(ctx, "a", "absent subscriber")
			if err != nil || st != StateQueued {
				t.Fatalf("attempt %d: %v %v", i+1, st, err)
			}
			clk.add(delay - time.Second)
			if n, _ := q.Next(ctx, 1); len(n) != 0 {
				t.Fatalf("attempt %d retried before backoff elapsed", i+1)
			}
			clk.add(time.Second)
		}
		if got, _ := q.Next(ctx, 1); len(got) != 1 || got[0].Attempts != 4 {
			t.Fatalf("4th attempt: %+v", got)
		}
		if st, err := q.Failed(ctx, "a", "absent subscriber"); err != nil || st != StateFailed {
			t.Fatalf("want FAILED, got %v %v", st, err)
		}
		m, _ := q.Store().Get(ctx, "a")
		if m.State != StateFailed || m.LastError != "absent subscriber" {
			t.Fatalf("final %+v", m)
		}
	})
}

func TestUndeliverable(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		_ = q.Submit(ctx, msg("a", "15550100", ""))
		_, _ = q.Next(ctx, 1)
		if err := q.Undeliverable(ctx, "a", "unknown subscriber"); err != nil {
			t.Fatal(err)
		}
		if m, _ := q.Store().Get(ctx, "a"); m.State != StateUndeliverable {
			t.Fatalf("state %v", m.State)
		}
	})
}

func TestValidityExpiry(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		short := msg("short", "15550100", "")
		short.ExpiresAt = clk.now().Add(30 * time.Second)
		_ = q.Submit(ctx, short)
		_ = q.Submit(ctx, msg("long", "15550101", ""))
		past := msg("past", "15550102", "")
		past.ExpiresAt = clk.now().Add(-time.Second)
		if err := q.Submit(ctx, past); err == nil {
			t.Fatal("already-expired message must be rejected")
		}

		clk.add(31 * time.Second)
		got, _ := q.Next(ctx, 10)
		if len(got) != 1 || got[0].ID != "long" {
			t.Fatalf("expired message must not be claimed: %+v", got)
		}
		n, err := q.Sweep(ctx)
		if err != nil || n != 1 {
			t.Fatalf("sweep: %d %v", n, err)
		}
		if m, _ := q.Store().Get(ctx, "short"); m.State != StateExpired {
			t.Fatalf("state %v", m.State)
		}
		// An in-flight message whose validity ends is expired too.
		clk.add(2 * time.Hour)
		if n, _ := q.Sweep(ctx); n != 1 {
			t.Fatalf("in-flight expiry swept %d", n)
		}
		if _, err := q.Failed(ctx, "long", "late"); err != ErrInvalidState {
			t.Fatalf("failed after expiry: %v", err)
		}
	})
}

func TestStaleLeaseIsReclaimed(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		_ = q.Submit(ctx, msg("a", "15550100", ""))
		_, _ = q.Next(ctx, 1)
		clk.add(2 * time.Minute) // lease is 1 minute: the worker crashed
		got, _ := q.Next(ctx, 1)
		if len(got) != 1 || got[0].Attempts != 2 {
			t.Fatalf("lease not reclaimed: %+v", got)
		}
	})
}

func TestAlertServiceCentreWake(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		_ = q.Submit(ctx, msg("m1", "15550100", ""))
		_ = q.Submit(ctx, msg("m2", "15550100", "001010000000001"))
		_ = q.Submit(ctx, msg("m3", "15550199", "001010000000001"))
		_ = q.Submit(ctx, msg("other", "15550150", "001010000000009"))
		for range 4 {
			got, _ := q.Next(ctx, 10)
			for _, m := range got {
				if _, err := q.Failed(ctx, m.ID, "absent subscriber"); err != nil {
					t.Fatal(err)
				}
			}
		}
		if got, _ := q.Next(ctx, 10); len(got) != 0 {
			t.Fatalf("messages must be backing off, got %d due", len(got))
		}

		n, err := q.AlertServiceCentre(ctx, "15550100", "")
		if err != nil || n != 2 {
			t.Fatalf("MSISDN wake promoted %d (%v)", n, err)
		}
		got, _ := q.Next(ctx, 10)
		if len(got) != 2 {
			t.Fatalf("want m1+m2 due, got %d", len(got))
		}
		for _, m := range got {
			_ = q.Delivered(ctx, m.ID)
		}

		n, err = q.AlertServiceCentre(ctx, "", "001010000000001")
		if err != nil || n != 1 { // m3 only; m2 is delivered
			t.Fatalf("IMSI wake promoted %d (%v)", n, err)
		}
		if got, _ := q.Next(ctx, 10); len(got) != 1 || got[0].ID != "m3" {
			t.Fatalf("want m3, got %+v", got)
		}
		if _, err := q.AlertServiceCentre(ctx, "", ""); err != ErrNoKey {
			t.Fatalf("empty wake: %v", err)
		}
		if n, _ := q.AlertServiceCentre(ctx, "15550000", ""); n != 0 {
			t.Fatalf("unknown msisdn promoted %d", n)
		}
	})
}

func TestWakeSkipsExpiredAndInFlight(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		e := msg("e", "15550100", "")
		e.ExpiresAt = clk.now().Add(time.Minute)
		_ = q.Submit(ctx, e)
		f := msg("f", "15550100", "")
		f.ExpiresAt = clk.now().Add(time.Minute)
		_ = q.Submit(ctx, f)
		_, _ = q.Next(ctx, 1) // one becomes IN_FLIGHT, the other stays QUEUED
		clk.add(2 * time.Minute)
		if n, _ := q.AlertServiceCentre(ctx, "15550100", ""); n != 0 {
			t.Fatalf("wake touched in-flight/expired messages: %d", n)
		}
	})
}

func TestConcurrentClaimsDoNotDuplicate(t *testing.T) {
	forEach(t, func(t *testing.T, q *Queue, clk *clock) {
		ctx := context.Background()
		for i := 0; i < 20; i++ {
			_ = q.Submit(ctx, msg(string(rune('a'+i)), "15550100", ""))
		}
		var mu sync.Mutex
		seen := map[string]int{}
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					got, err := q.Next(ctx, 3)
					if err != nil || len(got) == 0 {
						return
					}
					mu.Lock()
					for _, m := range got {
						seen[m.ID]++
					}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if len(seen) != 20 {
			t.Fatalf("claimed %d of 20", len(seen))
		}
		for id, n := range seen {
			if n != 1 {
				t.Fatalf("%s claimed %d times", id, n)
			}
		}
	})
}

func TestUnsupportedDriver(t *testing.T) {
	if _, err := OpenSQL(context.Background(), "mysql", "x"); err == nil {
		t.Fatal("unsupported driver must fail")
	}
}
