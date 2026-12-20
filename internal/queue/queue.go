package queue

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"
)

// Options configures a Queue.
type Options struct {
	Retry RetryPolicy
	// Lease is how long a claimed message stays IN_FLIGHT before it becomes
	// claimable again (crash recovery). Default 2 minutes.
	Lease time.Duration
	// DefaultValidity applies when Submit is given no expiry. Default 24h.
	DefaultValidity time.Duration
	Logger          *slog.Logger
	Now             func() time.Time // tests
}

// Queue applies retry, expiry and wake policy on top of a Store.
type Queue struct {
	store Store
	opt   Options
}

// New wraps store. Zero-valued options take their defaults.
func New(store Store, opt Options) *Queue {
	if opt.Retry == (RetryPolicy{}) {
		opt.Retry = DefaultRetryPolicy()
	}
	if opt.Lease <= 0 {
		opt.Lease = 2 * time.Minute
	}
	if opt.DefaultValidity <= 0 {
		opt.DefaultValidity = 24 * time.Hour
	}
	if opt.Logger == nil {
		opt.Logger = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Queue{store: store, opt: opt}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// Store exposes the underlying backend (health checks, metrics).
func (q *Queue) Store() Store { return q.store }

// Submit enqueues m as QUEUED and immediately due. A zero ExpiresAt means
// DefaultValidity from now. ID, MSISDN and TPDU are required.
func (q *Queue) Submit(ctx context.Context, m *Message) error {
	if m.ID == "" || m.MSISDN == "" || len(m.TPDU) == 0 {
		return errors.New("queue: message needs id, msisdn and tpdu")
	}
	now := q.opt.Now().UTC()
	c := *m
	c.State, c.Attempts, c.NextAttempt, c.LockedUntil = StateQueued, 0, now, time.Time{}
	c.CreatedAt, c.UpdatedAt = now, now
	if c.ExpiresAt.IsZero() {
		c.ExpiresAt = now.Add(q.opt.DefaultValidity)
	}
	if !c.ExpiresAt.After(now) {
		return errors.New("queue: validity period already elapsed")
	}
	if err := q.store.Put(ctx, &c); err != nil {
		return err
	}
	*m = c
	return nil
}

// Next claims up to limit messages that are due for a delivery attempt.
func (q *Queue) Next(ctx context.Context, limit int) ([]*Message, error) {
	return q.store.Claim(ctx, q.opt.Now().UTC(), q.opt.Lease, limit)
}

// Delivered records a successful delivery (DLR state DELIVERED).
func (q *Queue) Delivered(ctx context.Context, id string) error {
	return q.store.Finish(ctx, id, StateDelivered, "", q.opt.Now().UTC())
}

// Undeliverable records a permanent failure reported by the destination.
func (q *Queue) Undeliverable(ctx context.Context, id, reason string) error {
	return q.store.Finish(ctx, id, StateUndeliverable, reason, q.opt.Now().UTC())
}

// Failed records a temporary failure. The message is rescheduled with
// exponential backoff, or moved to FAILED once MaxAttempts is reached, or to
// EXPIRED when its validity period has already ended. A retry scheduled past
// the validity end stays QUEUED so an AlertServiceCentre wake can still
// deliver it in time; Sweep expires it otherwise. The resulting state is
// returned.
func (q *Queue) Failed(ctx context.Context, id, reason string) (State, error) {
	m, err := q.store.Get(ctx, id)
	if err != nil {
		return "", err
	}
	if m.State != StateInFlight {
		return "", ErrInvalidState
	}
	now := q.opt.Now().UTC()
	next := now.Add(q.opt.Retry.Delay(m.Attempts))
	switch {
	case !m.ExpiresAt.After(now):
		return StateExpired, q.store.Finish(ctx, id, StateExpired, reason, now)
	case q.opt.Retry.MaxAttempts > 0 && m.Attempts >= q.opt.Retry.MaxAttempts:
		return StateFailed, q.store.Finish(ctx, id, StateFailed, reason, now)
	}
	return StateQueued, q.store.Reschedule(ctx, id, next, reason, now)
}

// Sweep expires messages whose validity period has elapsed.
func (q *Queue) Sweep(ctx context.Context) (int, error) {
	return q.store.ExpireDue(ctx, q.opt.Now().UTC())
}

// AlertServiceCentre handles an SS7 MAP alertServiceCentre (or equivalent)
// notification that the subscriber is reachable again: every QUEUED message for
// the MSISDN and/or IMSI becomes immediately due, bypassing its backoff.
func (q *Queue) AlertServiceCentre(ctx context.Context, msisdn, imsi string) (int, error) {
	n, err := q.store.Wake(ctx, msisdn, imsi, q.opt.Now().UTC())
	if err == nil {
		q.opt.Logger.Info("alert service centre wake",
			"msisdn", logging.MaskMSISDN(msisdn), "imsi", logging.MaskIMSI(imsi), "promoted", n)
	}
	return n, err
}

// Run sweeps for expired messages every interval until ctx is cancelled.
func (q *Queue) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := q.Sweep(ctx); err != nil && ctx.Err() == nil {
				q.opt.Logger.Error("queue sweep failed", "err", logging.Redact(err.Error()))
			}
		}
	}
}
