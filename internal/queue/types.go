// Package queue implements the persistent store-and-forward queue: retry
// scheduling with exponential backoff, validity expiry, delivery-receipt state
// tracking and AlertServiceCentre wake-ups.
package queue

import (
	"context"
	"errors"
	"math"
	"time"
)

// State is the delivery state of a queued message.
type State string

// Delivery states.
const (
	StateQueued        State = "QUEUED"
	StateInFlight      State = "IN_FLIGHT"
	StateDelivered     State = "DELIVERED"
	StateExpired       State = "EXPIRED"
	StateFailed        State = "FAILED"
	StateUndeliverable State = "UNDELIVERABLE"
)

// Terminal reports whether no further delivery attempts happen in s.
func (s State) Terminal() bool {
	switch s {
	case StateDelivered, StateExpired, StateFailed, StateUndeliverable:
		return true
	}
	return false
}

// Errors returned by stores.
var (
	ErrNotFound     = errors.New("queue: message not found")
	ErrInvalidState = errors.New("queue: message not in the required state")
	ErrDuplicate    = errors.New("queue: duplicate message id")
	ErrNoKey        = errors.New("queue: wake requires an MSISDN or IMSI")
)

// Message is one queued SMS. TPDU holds the raw encoded TPDU exactly as it must
// be forwarded; the queue never inspects or rewrites it.
type Message struct {
	ID          string
	MSISDN      string // destination, digits only (E.164 without '+')
	IMSI        string // optional; enables wake by IMSI
	Originator  string
	TPDU        []byte
	State       State
	Attempts    int
	NextAttempt time.Time
	ExpiresAt   time.Time
	LockedUntil time.Time // lease end while IN_FLIGHT
	LastError   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Store is a persistence backend. All methods must be safe for concurrent use.
type Store interface {
	// Put inserts a new message.
	Put(ctx context.Context, m *Message) error
	Get(ctx context.Context, id string) (*Message, error)
	// Claim moves up to limit due messages (QUEUED with NextAttempt <= now, or
	// IN_FLIGHT whose lease expired) to IN_FLIGHT, increments Attempts and
	// sets LockedUntil = now+lease. Expired messages are never claimed.
	Claim(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]*Message, error)
	// Finish moves an IN_FLIGHT message to a terminal state.
	Finish(ctx context.Context, id string, st State, lastErr string, now time.Time) error
	// Reschedule returns an IN_FLIGHT message to QUEUED at next.
	Reschedule(ctx context.Context, id string, next time.Time, lastErr string, now time.Time) error
	// ExpireDue marks every non-terminal message with ExpiresAt <= now EXPIRED.
	ExpireDue(ctx context.Context, now time.Time) (int, error)
	// Wake makes QUEUED messages for the MSISDN and/or IMSI immediately due.
	Wake(ctx context.Context, msisdn, imsi string, now time.Time) (int, error)
	// CountByState returns message counts per state.
	CountByState(ctx context.Context) (map[State]int, error)
	Ping(ctx context.Context) error
	Close() error
}

// RetryPolicy is an exponential backoff schedule.
type RetryPolicy struct {
	Initial     time.Duration // delay after the first failed attempt
	Max         time.Duration // cap on a single delay
	Multiplier  float64       // growth factor, >= 1
	MaxAttempts int           // attempts before FAILED; 0 = unlimited
}

// DefaultRetryPolicy retries after 1m, 2m, 4m ... capped at 1h, 20 attempts.
func DefaultRetryPolicy() RetryPolicy {
	return RetryPolicy{Initial: time.Minute, Max: time.Hour, Multiplier: 2, MaxAttempts: 20}
}

// Delay returns the wait after the given number of completed attempts (>= 1).
func (p RetryPolicy) Delay(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	m := p.Multiplier
	if m < 1 {
		m = 1
	}
	d := float64(p.Initial) * math.Pow(m, float64(attempts-1))
	if p.Max > 0 && (d >= float64(p.Max) || math.IsNaN(d)) {
		return p.Max
	}
	if math.IsNaN(d) || d >= math.MaxInt64 {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(d)
}
