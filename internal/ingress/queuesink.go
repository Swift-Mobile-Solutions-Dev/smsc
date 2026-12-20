package ingress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

// QueueSinkOptions configure a QueueSink.
type QueueSinkOptions struct {
	// Policy returns the current policy snapshot (nil fails closed).
	Policy func() *policy.Policy
	// MaxPending rejects with ErrBackpressure once QUEUED+IN_FLIGHT reaches it
	// (0 = unlimited).
	MaxPending int
	// RatePerSecond limits accepted messages per sponsor (0 = unlimited).
	RatePerSecond int
	Logger        *slog.Logger
	Drops         *Drops
	Now           func() time.Time
}

// QueueSink applies sponsor and CLI policy then enqueues into the
// store-and-forward queue.
type QueueSink struct {
	q   *queue.Queue
	opt QueueSinkOptions

	mu   sync.Mutex
	rate map[string]*window
}

type window struct {
	start time.Time
	n     int
}

// NewQueueSink builds a sink over q.
func NewQueueSink(q *queue.Queue, opt QueueSinkOptions) *QueueSink {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.Drops == nil {
		opt.Drops = &Drops{}
	}
	return &QueueSink{q: q, opt: opt, rate: map[string]*window{}}
}

// Accept implements Sink.
func (s *QueueSink) Accept(ctx context.Context, m *Message) error {
	if err := s.check(m); err != nil {
		s.opt.Drops.Inc(m.Protocol, dropReason(err))
		return err
	}
	if s.opt.MaxPending > 0 {
		c, err := s.q.Store().CountByState(ctx)
		if err != nil {
			return fmt.Errorf("ingress: queue unavailable: %w", err)
		}
		if c[queue.StateQueued]+c[queue.StateInFlight] >= s.opt.MaxPending {
			s.opt.Drops.Inc(m.Protocol, "backpressure")
			return ErrBackpressure
		}
	}
	if m.ID == "" {
		if m.DedupeKey != "" {
			m.ID = DerivedID(m.Protocol, m.Sponsor, m.DedupeKey)
		} else {
			m.ID = NewID()
		}
	}
	qm := &queue.Message{ID: m.ID, MSISDN: m.Destination, IMSI: m.IMSI, Originator: m.Originator, TPDU: m.TPDU}
	if err := s.q.Submit(ctx, qm); err != nil {
		if errors.Is(err, queue.ErrDuplicate) {
			return ErrDuplicate
		}
		return err
	}
	s.opt.Logger.Info("sms accepted", "id", m.ID, "proto", m.Protocol, "sponsor", m.Sponsor,
		"from", logging.MaskMSISDN(m.Originator), "to", logging.MaskMSISDN(m.Destination))
	return nil
}

func dropReason(err error) string {
	switch {
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	}
	return "invalid"
}

func (s *QueueSink) check(m *Message) error {
	if m.Destination == "" || len(m.TPDU) == 0 {
		return ErrMalformed
	}
	var pol *policy.Policy
	if s.opt.Policy != nil {
		pol = s.opt.Policy()
	}
	if pol == nil {
		return ErrForbidden
	}
	sp, ok := pol.Sponsor(m.Sponsor)
	if !ok || sp.Ingress != m.Protocol || !sp.AllowsCLI(m.Originator) {
		return ErrForbidden
	}
	if s.opt.RatePerSecond > 0 {
		now := s.opt.Now()
		s.mu.Lock()
		defer s.mu.Unlock()
		w := s.rate[m.Sponsor]
		if w == nil || now.Sub(w.start) >= time.Second {
			w = &window{start: now}
			s.rate[m.Sponsor] = w
		}
		if w.n >= s.opt.RatePerSecond {
			return ErrRateLimited
		}
		w.n++
	}
	return nil
}
