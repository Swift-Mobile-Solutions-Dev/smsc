package delivery

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

type blocker struct {
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (b *blocker) Dispatch(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
	b.calls.Add(1)
	b.started <- struct{}{}
	select {
	case <-b.release:
		return egress.Result{Peer: "peer-a"}, nil
	case <-ctx.Done():
		return egress.Result{}, egress.Transientf(ctx.Err(), "cancelled")
	}
}

func setup(t *testing.T, n, conc int) (*Runner, *queue.Queue, *blocker) {
	t.Helper()
	q := queue.New(queue.NewMemory(), queue.Options{})
	for i := 0; i < n; i++ {
		err := q.Submit(context.Background(), &queue.Message{ID: "m" + strconv.Itoa(i), MSISDN: "15550101", TPDU: []byte{1}})
		if err != nil {
			t.Fatal(err)
		}
	}
	b := &blocker{started: make(chan struct{}, 16), release: make(chan struct{})}
	r := &Runner{
		Queue: q, Dispatcher: b, Concurrency: conc, Poll: 5 * time.Millisecond,
		Build: func(m *queue.Message) (*egress.Delivery, error) {
			return &egress.Delivery{ID: m.ID, Destination: m.MSISDN, TPDU: m.TPDU}, nil
		},
	}
	return r, q, b
}

func counts(t *testing.T, q *queue.Queue) map[queue.State]int {
	t.Helper()
	c, err := q.Store().CountByState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func startRun(r *Runner) <-chan struct{} {
	done := make(chan struct{})
	go func() { r.Run(context.Background()); close(done) }()
	return done
}

func waitStarted(t *testing.T, b *blocker, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-b.started:
		case <-time.After(3 * time.Second):
			t.Fatal("delivery did not start")
		}
	}
}

func TestDrainWaitsForInFlightAndLeavesQueuedIntact(t *testing.T) {
	r, q, b := setup(t, 5, 2)
	run := startRun(r)
	waitStarted(t, b, 2)

	// Release deliveries shortly after the drain begins; Drain must wait for them.
	go func() { time.Sleep(50 * time.Millisecond); close(b.release) }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
	<-run
	c := counts(t, q)
	if c[queue.StateDelivered] != 2 || c[queue.StateInFlight] != 0 || c[queue.StateQueued] != 3 {
		t.Fatalf("state after drain: %v", c)
	}
	if r.InFlight() != 0 {
		t.Fatal("deliveries still in flight")
	}
}

func TestDrainTimeoutRequeuesInFlight(t *testing.T) {
	r, q, b := setup(t, 2, 2)
	run := startRun(r)
	waitStarted(t, b, 2)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := r.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	<-run
	c := counts(t, q)
	if c[queue.StateQueued] != 2 || c[queue.StateInFlight] != 0 || c[queue.StateFailed] != 0 {
		t.Fatalf("interrupted messages must return to QUEUED: %v", c)
	}
}

func TestPermanentAndTransientOutcomes(t *testing.T) {
	q := queue.New(queue.NewMemory(), queue.Options{})
	for _, id := range []string{"perm", "temp"} {
		if err := q.Submit(context.Background(), &queue.Message{ID: id, MSISDN: "15550101", TPDU: []byte{1}}); err != nil {
			t.Fatal(err)
		}
	}
	r := &Runner{
		Queue: q, Concurrency: 2, Poll: 5 * time.Millisecond,
		Build: func(m *queue.Message) (*egress.Delivery, error) { return &egress.Delivery{ID: m.ID}, nil },
		Dispatcher: dispatchFunc(func(_ context.Context, d *egress.Delivery) (egress.Result, error) {
			if d.ID == "perm" {
				return egress.Result{}, egress.Permanentf(nil, "unknown subscriber")
			}
			return egress.Result{}, egress.Transientf(nil, "timeout")
		}),
	}
	run := startRun(r)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c := counts(t, q); c[queue.StateUndeliverable] == 1 && c[queue.StateQueued] == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := r.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-run
	if c := counts(t, q); c[queue.StateUndeliverable] != 1 || c[queue.StateQueued] != 1 {
		t.Fatalf("got %v", c)
	}
}

type dispatchFunc func(context.Context, *egress.Delivery) (egress.Result, error)

func (f dispatchFunc) Dispatch(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
	return f(ctx, d)
}
