package ingress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/guard"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

// QueueSinkOptions configure a QueueSink.
type QueueSinkOptions struct {
	// Policy returns the current policy snapshot (nil fails closed).
	Policy func() *policy.Policy
	// MaxPending rejects with ErrOverloaded once QUEUED+IN_FLIGHT reaches it
	// (0 = unlimited).
	MaxPending int
	// RatePerSecond limits accepted messages per sponsor (0 = unlimited). It is a
	// shorthand for SponsorRate and ignored when SponsorRate is set.
	RatePerSecond int
	// SponsorRate and OriginatorRate are hot-reloadable token-bucket limiters
	// keyed by sponsor and by sponsor+originator. Callers keep the pointer and
	// call SetLimits on configuration reload.
	SponsorRate, OriginatorRate *guard.Limiter
	// Gate caps in-flight Accept calls and carries the graceful-drain state.
	Gate *guard.Gate
	// Audit counts CLI-policy decisions (pass, rewrite, reject) without logging
	// any CLI or number.
	Audit  *guard.CLIAudit
	Logger *slog.Logger
	Drops  *Drops
	Now    func() time.Time
}

// QueueSink applies sponsor and CLI policy then enqueues into the
// store-and-forward queue.
type QueueSink struct {
	q   *queue.Queue
	opt QueueSinkOptions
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
	if opt.Audit == nil {
		opt.Audit = &guard.CLIAudit{}
	}
	if opt.SponsorRate == nil && opt.RatePerSecond > 0 {
		opt.SponsorRate = guard.NewLimiter(guard.Limits{Rate: float64(opt.RatePerSecond), Burst: opt.RatePerSecond}, 0, opt.Now)
	}
	return &QueueSink{q: q, opt: opt}
}

// Audit exposes the CLI-policy audit counters.
func (s *QueueSink) Audit() *guard.CLIAudit { return s.opt.Audit }

// Accept implements Sink.
func (s *QueueSink) Accept(ctx context.Context, m *Message) error {
	if s.opt.Gate != nil {
		done, err := s.opt.Gate.Enter()
		if err != nil {
			err = gateError(err)
			s.opt.Drops.Inc(m.Protocol, dropReason(err))
			return err
		}
		defer done()
	}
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
			return ErrOverloaded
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

func gateError(err error) error {
	if errors.Is(err, guard.ErrDraining) {
		return ErrDraining
	}
	return ErrOverloaded
}

// errOriginatorRate is an ErrRateLimited specialised for drop telemetry.
var errOriginatorRate = fmt.Errorf("%w: originator", ErrRateLimited)

func dropReason(err error) string {
	switch {
	case errors.Is(err, ErrDraining):
		return "draining"
	case errors.Is(err, ErrOverloaded):
		return "overloaded"
	case errors.Is(err, errOriginatorRate):
		return "originator_rate_limited"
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
	if !ok || sp.Ingress != m.Protocol {
		return ErrForbidden
	}
	cli, rewritten, ok := sp.ApplyCLI(m.Originator)
	switch {
	case !ok:
		s.opt.Audit.Record(sp.Name, sp.CLIPolicy, guard.DecisionReject)
		return ErrForbidden
	case rewritten:
		s.opt.Audit.Record(sp.Name, sp.CLIPolicy, guard.DecisionRewrite)
		// A sponsor DID is an international E.164 number (TON/NPI 1/1).
		m.Originator, m.OriginatorTON, m.OriginatorNPI = cli, 1, 1
	default:
		s.opt.Audit.Record(sp.Name, sp.CLIPolicy, guard.DecisionPass)
	}
	if s.opt.SponsorRate != nil && !s.opt.SponsorRate.Allow(m.Sponsor) {
		return ErrRateLimited
	}
	if s.opt.OriginatorRate != nil && !s.opt.OriginatorRate.Allow(m.Sponsor+"|"+originatorKey(m.Originator)) {
		return errOriginatorRate
	}
	return nil
}

// originatorKey hashes the originator so limiter state never retains a raw CLI.
func originatorKey(o string) string {
	h := sha256.Sum256([]byte(policy.Normalize(o)))
	return hex.EncodeToString(h[:8])
}
