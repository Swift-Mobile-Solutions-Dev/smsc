// Package e2e exercises the SMSC pipeline end to end: protocol ingress,
// sponsor CLI policy, store-and-forward queue, delivery runner, LCR dispatch
// and protocol egress. Only the far-end peers (SMPP terminator, SS7 HLR/MSC,
// application endpoint) are simulated.
package e2e

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/delivery"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/lcr"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

const policyYAML = `
sponsors:
  - {name: open, ingress: smpp, cli_policy: any_cli}
  - {name: ims-open, ingress: sip, cli_policy: any_cli}
  - {name: stp, ingress: map, cli_policy: any_cli}
  - {name: api, ingress: http, cli_policy: any_cli}
  - name: ims-strict
    ingress: sip
    cli_policy: sponsor_dids_only
    dids: ["+15550100"]
  - name: ims-rewrite
    ingress: sip
    cli_policy: sponsor_dids_only
    dids: ["+15550101"]
    on_cli_mismatch: rewrite
    fallback_did: "+15550101"
egress:
  - {peer: smpp-term, protocol: smpp}
  - {peer: map-p2p, protocol: map}
  - {peer: app, protocol: http}
`

// stack is the in-process SMSC core wired like the daemon: sink -> queue ->
// runner -> dispatcher -> peers.
type stack struct {
	t     *testing.T
	Q     *queue.Queue
	Sink  ingress.Sink
	Drops *ingress.Drops
	Table *lcr.Holder
	Pol   atomic.Pointer[policy.Policy]
	Run   *delivery.Runner
	Mode  egress.Mode

	mu       sync.Mutex
	sponsors map[string]string // message id -> sponsor
	accepted []string
}

func mustPolicy(t *testing.T, y string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	return p
}

// route compiles a single-tier LCR rule set sending prefix to the given peers.
func route(t *testing.T, prefix string, peers ...string) *lcr.Table {
	t.Helper()
	var ms []lcr.Member
	for _, p := range peers {
		ms = append(ms, lcr.Member{Peer: p})
	}
	tb, err := lcr.Compile([]lcr.Rule{{Name: "r-" + prefix, Prefix: prefix, Tiers: []lcr.Tier{{Priority: 1, Members: ms}}}})
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// newStack builds the pipeline. retry is the first retry delay; a long value
// proves that redelivery was triggered by an event, not by the backoff timer.
func newStack(t *testing.T, table *lcr.Table, peers map[string]egress.Sender, mode egress.Mode, retry time.Duration, app egress.Sender) *stack {
	t.Helper()
	return newStackBuild(t, table, peers, mode, retry, app, nil)
}

// newStackBuild is newStack with an optional delivery builder (default: MT).
func newStackBuild(t *testing.T, table *lcr.Table, peers map[string]egress.Sender, mode egress.Mode, retry time.Duration, app egress.Sender, build func(*stack, *queue.Message) (*egress.Delivery, error)) *stack {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &stack{t: t, Drops: &ingress.Drops{}, Table: &lcr.Holder{}, Mode: mode, sponsors: map[string]string{}}
	s.Table.Store(table)
	s.Pol.Store(mustPolicy(t, policyYAML))
	s.Q = queue.New(queue.NewMemory(), queue.Options{
		Retry:           queue.RetryPolicy{Initial: retry, Max: retry, Multiplier: 1, MaxAttempts: 10},
		DefaultValidity: time.Hour, Logger: logger,
	})
	qs := ingress.NewQueueSink(s.Q, ingress.QueueSinkOptions{Policy: s.Pol.Load, Drops: s.Drops, Logger: logger})
	s.Sink = ingress.SinkFunc(func(ctx context.Context, m *ingress.Message) error {
		if m.ID == "" { // fix the ID first so the runner can always resolve the sponsor
			if m.DedupeKey != "" {
				m.ID = ingress.DerivedID(m.Protocol, m.Sponsor, m.DedupeKey)
			} else {
				m.ID = ingress.NewID()
			}
		}
		s.mu.Lock()
		s.sponsors[m.ID] = m.Sponsor
		s.mu.Unlock()
		if err := qs.Accept(ctx, m); err != nil {
			return err
		}
		s.mu.Lock()
		s.accepted = append(s.accepted, m.ID)
		s.mu.Unlock()
		return nil
	})
	disp := &egress.Dispatcher{
		Router: s.Table, Peers: peers, App: app, Logger: logger, Rand: func() float64 { return 0 },
		Sponsor: func(n string) (policy.Sponsor, bool) { return s.Pol.Load().Sponsor(n) },
	}
	b := s.build
	if build != nil {
		b = func(m *queue.Message) (*egress.Delivery, error) { return build(s, m) }
	}
	s.Run = &delivery.Runner{Queue: s.Q, Dispatcher: disp, Build: b, Poll: 5 * time.Millisecond, Logger: logger}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		dctx, dc := context.WithTimeout(context.Background(), 5*time.Second)
		defer dc()
		_ = s.Run.Drain(dctx)
		_ = s.Q.Store().Close()
	})
	return s
}

// build turns the queued SMS-SUBMIT into an MT delivery, keeping PID, DCS,
// UDHI and the user data octets untouched.
func (s *stack) build(m *queue.Message) (*egress.Delivery, error) {
	sub, err := sms.UnmarshalSubmit(m.TPDU)
	if err != nil {
		return nil, err
	}
	dl := &sms.Deliver{UDHI: sub.UDHI, OA: sms.Address{TON: sms.TONInternat, NPI: sms.NPIISDN, Digits: m.Originator},
		PID: sub.PID, DCS: sub.DCS, UDL: sub.UDL, UD: sub.UD}
	tp, err := dl.Marshal()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	sponsor := s.sponsors[m.ID]
	s.mu.Unlock()
	d := &egress.Delivery{
		ID: m.ID, Sponsor: sponsor, Originator: m.Originator, OrigTON: sms.TONInternat, OrigNPI: sms.NPIISDN,
		Destination: m.MSISDN, DestTON: sub.DA.TON, DestNPI: sub.DA.NPI, IMSI: m.IMSI,
		TPDU: tp, PID: sub.PID, DCS: sub.DCS, UDHI: sub.UDHI, Payload: sub.UD, OTA: sub.PID == 0x7F, Mode: s.Mode,
	}
	if sub.UDHI {
		d.ESMClass = 0x40
	}
	return d, nil
}

// sponsor returns the sponsor that submitted message id.
func (s *stack) sponsor(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sponsors[id]
}

// ids returns the accepted message IDs.
func (s *stack) ids() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.accepted...)
}

// first waits for the first accepted message and returns its ID.
func (s *stack) first() string {
	s.t.Helper()
	waitFor(s.t, "message accepted", func() bool { return len(s.ids()) > 0 })
	return s.ids()[0]
}

func (s *stack) state(id string) queue.State {
	m, err := s.Q.Store().Get(context.Background(), id)
	if err != nil {
		return ""
	}
	return m.State
}

func (s *stack) waitState(id string, want queue.State) {
	s.t.Helper()
	waitFor(s.t, "state "+string(want), func() bool { return s.state(id) == want })
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// recorder is a fake egress peer that records deliveries and can be scripted.
type recorder struct {
	mu   sync.Mutex
	got  []*egress.Delivery
	fail func(n int) error // optional: error for the n-th (1-based) call
	tag  string
}

func (r *recorder) Send(_ context.Context, d *egress.Delivery) (egress.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := *d
	c.TPDU = append([]byte(nil), d.TPDU...)
	c.Payload = append([]byte(nil), d.Payload...)
	r.got = append(r.got, &c)
	if r.fail != nil {
		if err := r.fail(len(r.got)); err != nil {
			return egress.Result{}, err
		}
	}
	return egress.Result{RemoteID: r.tag, Delivered: true}, nil
}

func (r *recorder) all() []*egress.Delivery {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*egress.Delivery(nil), r.got...)
}

func (r *recorder) waitN(t *testing.T, n int) []*egress.Delivery {
	t.Helper()
	waitFor(t, "deliveries", func() bool { return len(r.all()) >= n })
	return r.all()
}

// moSubmit builds an SMS-SUBMIT TPDU to dest with the given PID/DCS/UD.
func moSubmit(t *testing.T, dest string, pid, dcs byte, udhi bool, ud []byte) []byte {
	t.Helper()
	tp, err := ingress.BuildSubmit(ingress.SubmitParams{
		Dest: sms.Address{TON: sms.TONInternat, NPI: sms.NPIISDN, Digits: dest}, PID: pid, DCS: dcs, UDHI: udhi, Payload: ud,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tp
}
