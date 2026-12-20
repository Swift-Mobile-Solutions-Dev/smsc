// Package delivery claims due messages from the store-and-forward queue and
// hands them to the egress dispatcher, with graceful drain on shutdown.
package delivery

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

// Dispatcher delivers one message (satisfied by *egress.Dispatcher).
type Dispatcher interface {
	Dispatch(ctx context.Context, d *egress.Delivery) (egress.Result, error)
}

// Runner is the delivery worker pool.
type Runner struct {
	Queue      *queue.Queue
	Dispatcher Dispatcher
	// Build turns a claimed queue message into a Delivery. An error is a
	// permanent failure (the message can never be built).
	Build func(*queue.Message) (*egress.Delivery, error)
	// Protocol returns the egress protocol of a peer for metrics labels.
	Protocol    func(peer string) string
	Concurrency int           // simultaneous deliveries, default 16
	Poll        time.Duration // idle poll interval, default 1s
	Logger      *slog.Logger
	Metrics     *metrics.Metrics // optional

	once    sync.Once
	stop    chan struct{} // closed by Drain: no further claims
	workCtx context.Context
	cancel  context.CancelFunc
	loop    sync.WaitGroup // the Run claim loop
	wg      sync.WaitGroup // deliveries; Add only happens inside the claim loop
	slots   chan struct{}

	mu       sync.Mutex
	inflight map[string]struct{} // ids currently being delivered
}

func (r *Runner) init() {
	r.once.Do(func() {
		if r.Concurrency <= 0 {
			r.Concurrency = 16
		}
		if r.Poll <= 0 {
			r.Poll = time.Second
		}
		if r.Logger == nil {
			r.Logger = slog.Default()
		}
		r.stop = make(chan struct{})
		r.workCtx, r.cancel = context.WithCancel(context.Background())
		r.slots = make(chan struct{}, r.Concurrency)
		r.inflight = map[string]struct{}{}
	})
}

// InFlight returns the number of deliveries in progress.
func (r *Runner) InFlight() int {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.inflight)
}

// Run claims and delivers messages until ctx is cancelled or Drain is called.
// It returns once claiming has stopped; deliveries already started keep
// running until Drain waits for them.
func (r *Runner) Run(ctx context.Context) {
	r.init()
	r.mu.Lock()
	if r.stopped() {
		r.mu.Unlock()
		return
	}
	r.loop.Add(1) // registered under mu so Drain never Waits concurrently with Add
	r.mu.Unlock()
	defer r.loop.Done()
	t := time.NewTicker(r.Poll)
	defer t.Stop()
	for {
		r.fill(ctx)
		select {
		case <-ctx.Done():
			return
		case <-r.stop:
			return
		case <-t.C:
		}
	}
}

// fill claims as many messages as there are free worker slots.
func (r *Runner) fill(ctx context.Context) {
	free := cap(r.slots) - len(r.slots)
	if free <= 0 || ctx.Err() != nil || r.stopped() {
		return
	}
	msgs, err := r.Queue.Next(ctx, free)
	if err != nil {
		if ctx.Err() == nil {
			r.Logger.Error("queue claim failed", "err", logging.Redact(err.Error()))
		}
		return
	}
	for _, m := range msgs {
		r.slots <- struct{}{}
		r.mu.Lock()
		r.inflight[m.ID] = struct{}{}
		r.mu.Unlock()
		r.wg.Add(1)
		go r.deliver(m)
	}
}

func (r *Runner) stopped() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

func (r *Runner) deliver(m *queue.Message) {
	defer func() {
		r.mu.Lock()
		delete(r.inflight, m.ID)
		r.mu.Unlock()
		<-r.slots
		r.wg.Done()
	}()
	defer func() {
		if p := recover(); p != nil {
			r.Logger.Error("delivery panic recovered", "id", m.ID, "panic", p)
			r.finish(m, "failed", errors.New("internal error"))
		}
	}()
	r.Metrics.QueueWait(time.Since(m.CreatedAt))
	d, err := r.Build(m)
	var res egress.Result
	if err == nil {
		res, err = r.Dispatcher.Dispatch(r.workCtx, d)
	} else {
		err = egress.Permanentf(err, "build delivery")
	}
	if err != nil && r.workCtx.Err() != nil {
		r.requeue(m) // drain timeout cancelled us: not a delivery failure
		return
	}
	proto, route := "unknown", res.Peer
	if r.Protocol != nil && res.Peer != "" {
		proto = r.Protocol(res.Peer)
	}
	switch {
	case err == nil:
		r.Metrics.Egress(proto, route, "ok")
		r.finish(m, "delivered", nil)
	case egress.IsPermanent(err):
		r.Metrics.Egress(proto, "none", "permanent")
		r.finish(m, "undeliverable", err)
	default:
		r.Metrics.Egress(proto, "none", "transient")
		r.finish(m, "failed", err)
	}
}

// finish records the outcome using a context that survives the drain cancel.
func (r *Runner) finish(m *queue.Message, outcome string, cause error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var err error
	reason := ""
	if cause != nil {
		reason = logging.Redact(cause.Error())
	}
	switch outcome {
	case "delivered":
		err = r.Queue.Delivered(ctx, m.ID)
	case "undeliverable":
		err = r.Queue.Undeliverable(ctx, m.ID, reason)
	default:
		_, err = r.Queue.Failed(ctx, m.ID, reason)
	}
	if err != nil {
		r.Logger.Error("record delivery outcome failed", "id", m.ID, "outcome", outcome, "err", logging.Redact(err.Error()))
		return
	}
	r.Metrics.DLR(outcome, time.Since(m.CreatedAt))
}

// requeue returns an interrupted message to QUEUED, immediately due.
func (r *Runner) requeue(m *queue.Message) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now := time.Now().UTC()
	if err := r.Queue.Store().Reschedule(ctx, m.ID, now, "interrupted by shutdown", now); err != nil {
		r.Logger.Error("requeue after drain failed", "id", m.ID, "err", logging.Redact(err.Error()))
		return
	}
	r.Metrics.Requeued(1)
}

// Drain stops claiming new messages and waits for in-flight deliveries. If ctx
// expires first the remaining deliveries are cancelled and their messages are
// returned to the queue, so nothing is left IN_FLIGHT; ctx.Err() is returned.
func (r *Runner) Drain(ctx context.Context) error {
	r.init()
	r.mu.Lock()
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	r.mu.Unlock()
	done := make(chan struct{})
	go func() { r.loop.Wait(); r.wg.Wait(); close(done) }()
	select {
	case <-done:
		r.cancel()
		return nil
	case <-ctx.Done():
		r.cancel()
		<-done // cancelled deliveries requeue themselves
		return ctx.Err()
	}
}
