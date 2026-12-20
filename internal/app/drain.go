package app

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/guard"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/metrics"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

const defaultDrainTimeout = 30 * time.Second

// drainHooks are the front-end and worker shutdown steps run by Drain.
type drainHooks struct {
	mu    sync.Mutex
	hooks []func(context.Context) error
}

func (h *drainHooks) add(f func(context.Context) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hooks = append(h.hooks, f)
}

func (h *drainHooks) snapshot() []func(context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]func(context.Context) error(nil), h.hooks...)
}

func limitsOf(rate float64, burst int) guard.Limits { return guard.Limits{Rate: rate, Burst: burst} }

// buildIngress creates the shared rate limiters, concurrency/drain gate, drop
// telemetry, the policy-enforcing sink and the Prometheus series.
func (a *App) buildIngress(reg *prometheus.Registry) error {
	o := a.opt
	a.gate = guard.NewGate(o.MaxInFlight)
	a.sponsorRate = guard.NewLimiter(limitsOf(o.SponsorRate, o.RateBurst), 0, nil)
	a.originatorRate = guard.NewLimiter(limitsOf(o.OriginatorRate, o.RateBurst), 0, nil)
	a.drops = &ingress.Drops{}
	qs := ingress.NewQueueSink(a.queue, ingress.QueueSinkOptions{
		Policy: func() *policy.Policy {
			if s := a.pol.Load(); s != nil {
				return s.Value
			}
			return nil
		},
		MaxPending: o.MaxPending, SponsorRate: a.sponsorRate, OriginatorRate: a.originatorRate,
		Gate: a.gate, Logger: a.log, Drops: a.drops,
	})
	m, err := metrics.New(reg)
	if err != nil {
		return err
	}
	a.metrics = m
	a.sink = m.WrapSink(qs)
	return reg.Register(metrics.SnapshotCollector{Drops: a.drops, Audit: qs.Audit(), Gate: a.gate})
}

// Sink is the policy-enforcing, rate-limited, metered sink every protocol
// front end must submit to (valid after Start).
func (a *App) Sink() ingress.Sink { return a.sink }

// Drops is the shared ingress drop telemetry (valid after Start).
func (a *App) Drops() *ingress.Drops { return a.drops }

// Metrics returns the hot-path metrics (valid after Start).
func (a *App) Metrics() *metrics.Metrics { return a.metrics }

// SetRateLimits hot-reloads the per-sponsor and per-originator token buckets
// (messages/s; 0 disables) without restarting or dropping a connection.
func (a *App) SetRateLimits(sponsor, originator float64, burst int) {
	a.sponsorRate.SetLimits(limitsOf(sponsor, burst))
	a.originatorRate.SetLimits(limitsOf(originator, burst))
}

// OnDrain registers a shutdown step, run in registration order under the shared
// drain budget. Register the SMPP server's Drain, the SIP/MAP/HTTP listeners'
// stop, and the delivery runner's Drain here.
func (a *App) OnDrain(f func(context.Context) error) { a.drain.add(f) }

// Drain stops accepting new ingress at once (the sink answers with protocol
// backpressure), runs the registered steps (SMPP unbind, in-flight deliveries)
// within the drain timeout, and returns the first error. The queue itself is
// closed by Close after Drain returns, so queued state is persisted intact.
func (a *App) Drain(ctx context.Context) error {
	to := a.opt.DrainTimeout
	if to <= 0 {
		to = defaultDrainTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	a.gate.Drain()
	var errs []error
	for _, h := range a.drain.snapshot() {
		if err := h(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := a.gate.Wait(ctx); err != nil {
		errs = append(errs, errors.New("drain: in-flight ingress requests did not finish: "+err.Error()))
	}
	a.log.Info("drain complete", "errors", len(errs))
	return errors.Join(errs...)
}
