// Package metrics defines the carrier-facing Prometheus series: ingress and
// egress throughput by protocol and route, LCR failovers, CLI-policy decisions,
// queue wait, DLR latency and drop/throttle counters. Labels never contain
// MSISDNs, IMSIs, CLIs or message content. A nil *Metrics is a valid no-op.
package metrics

import (
	"context"
	"errors"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/guard"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
)

const ns = "smsc"

// Metrics holds the counters and histograms updated on the hot path.
type Metrics struct {
	ingress   *prometheus.CounterVec // protocol, result
	egress    *prometheus.CounterVec // protocol, route, result
	failover  *prometheus.CounterVec // route
	queueWait prometheus.Histogram
	dlr       *prometheus.HistogramVec // result
	requeued  prometheus.Counter
}

// New registers the hot-path metrics on reg.
func New(reg prometheus.Registerer) (*Metrics, error) {
	m := &Metrics{
		ingress: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "ingress_messages_total",
			Help: "Messages offered to the sink by ingress protocol and outcome."}, []string{"protocol", "result"}),
		egress: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "egress_messages_total",
			Help: "Delivery attempts by egress protocol, LCR route and result."}, []string{"protocol", "route", "result"}),
		failover: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: ns, Name: "lcr_failover_total",
			Help: "LCR failovers to the next candidate peer, by rule."}, []string{"route"}),
		queueWait: prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: ns, Name: "queue_wait_seconds",
			Help: "Age of a message when it is claimed for delivery.", Buckets: prometheus.ExponentialBuckets(0.05, 4, 10)}),
		dlr: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: ns, Name: "dlr_latency_seconds",
			Help: "Time from acceptance to a terminal delivery state.", Buckets: prometheus.ExponentialBuckets(0.05, 4, 10)}, []string{"result"}),
		requeued: prometheus.NewCounter(prometheus.CounterOpts{Namespace: ns, Name: "drain_requeued_total",
			Help: "In-flight messages returned to the queue when the drain timeout expired."}),
	}
	for _, c := range []prometheus.Collector{m.ingress, m.egress, m.failover, m.queueWait, m.dlr, m.requeued} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// Result classifies a sink error into a bounded label value.
func Result(err error) string {
	switch {
	case err == nil:
		return "accepted"
	case errors.Is(err, ingress.ErrDraining):
		return "draining"
	case errors.Is(err, ingress.ErrOverloaded):
		return "overloaded"
	case errors.Is(err, ingress.ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ingress.ErrBackpressure):
		return "backpressure"
	case errors.Is(err, ingress.ErrForbidden):
		return "forbidden"
	case errors.Is(err, ingress.ErrDuplicate):
		return "duplicate"
	case errors.Is(err, ingress.ErrMalformed):
		return "malformed"
	}
	return "error"
}

// WrapSink counts every message offered to next by protocol and outcome.
func (m *Metrics) WrapSink(next ingress.Sink) ingress.Sink {
	if m == nil {
		return next
	}
	return ingress.SinkFunc(func(ctx context.Context, msg *ingress.Message) error {
		err := next.Accept(ctx, msg)
		m.ingress.WithLabelValues(msg.Protocol, Result(err)).Inc()
		return err
	})
}

// Egress records one delivery attempt outcome.
func (m *Metrics) Egress(protocol, route, result string) {
	if m != nil {
		m.egress.WithLabelValues(protocol, route, result).Inc()
	}
}

// Failover records an LCR failover for a rule.
func (m *Metrics) Failover(route string) {
	if m != nil {
		m.failover.WithLabelValues(route).Inc()
	}
}

// QueueWait records how long a message waited before being claimed.
func (m *Metrics) QueueWait(d time.Duration) {
	if m != nil {
		m.queueWait.Observe(d.Seconds())
	}
}

// DLR records the latency to a terminal state.
func (m *Metrics) DLR(result string, d time.Duration) {
	if m != nil {
		m.dlr.WithLabelValues(result).Observe(d.Seconds())
	}
}

// Requeued counts messages returned to the queue by a drain timeout.
func (m *Metrics) Requeued(n int) {
	if m != nil {
		m.requeued.Add(float64(n))
	}
}

var (
	dropsDesc = prometheus.NewDesc(ns+"_ingress_drops_total",
		"Rejected ingress inputs by protocol and reason (malformed, throttled, forbidden, draining).", []string{"protocol", "reason"}, nil)
	cliDesc = prometheus.NewDesc(ns+"_cli_policy_decisions_total",
		"CLI policy decisions (pass, rewrite, reject) by sponsor and policy.", []string{"sponsor", "policy", "decision"}, nil)
	inflightDesc = prometheus.NewDesc(ns+"_ingress_inflight",
		"Ingress requests currently being processed.", nil, nil)
	drainDesc = prometheus.NewDesc(ns+"_draining",
		"1 while the daemon is draining for shutdown.", nil, nil)
)

// SnapshotCollector exports counters that live outside this package (drop
// telemetry, the CLI audit and the drain gate) at scrape time.
type SnapshotCollector struct {
	Drops *ingress.Drops
	Audit *guard.CLIAudit
	Gate  *guard.Gate
}

// Describe implements prometheus.Collector.
func (SnapshotCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- dropsDesc
	ch <- cliDesc
	ch <- inflightDesc
	ch <- drainDesc
}

// Collect implements prometheus.Collector.
func (c SnapshotCollector) Collect(ch chan<- prometheus.Metric) {
	if c.Drops != nil {
		for _, s := range c.Drops.Snapshot() {
			ch <- prometheus.MustNewConstMetric(dropsDesc, prometheus.CounterValue, float64(s.Count), s.Proto, s.Reason)
		}
	}
	if c.Audit != nil {
		for _, s := range c.Audit.Snapshot() {
			ch <- prometheus.MustNewConstMetric(cliDesc, prometheus.CounterValue, float64(s.Count), s.Sponsor, s.Policy, s.Decision)
		}
	}
	if c.Gate != nil {
		drain := 0.0
		if c.Gate.Draining() {
			drain = 1
		}
		ch <- prometheus.MustNewConstMetric(inflightDesc, prometheus.GaugeValue, float64(c.Gate.InFlight()))
		ch <- prometheus.MustNewConstMetric(drainDesc, prometheus.GaugeValue, drain)
	}
}
