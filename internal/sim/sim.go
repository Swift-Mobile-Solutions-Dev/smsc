// Package sim implements the dry-run SMS LCR route simulator. It resolves a
// destination against the hot-reloaded roaming-core GT routing table and
// applies the sponsor CLI policy, without sending anything.
package sim

import (
	"strings"
	"sync/atomic"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/routing"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

// Request is a simulated submission.
type Request struct {
	Destination string `json:"destination"`       // E.164
	Originator  string `json:"originator"`        // CLI
	Sponsor     string `json:"sponsor"`           // ingress sponsor name
	Ingress     string `json:"ingress,omitempty"` // optional protocol assertion
}

// Candidate is one prefix considered during the lookup (least specific first).
type Candidate struct {
	Match    string `json:"match"`
	Peer     string `json:"peer"`
	Priority int    `json:"priority"`
	Selected bool   `json:"selected"`
}

// CLIDecision is the CLI policy outcome.
type CLIDecision struct {
	Policy  string `json:"policy"`
	Allowed bool   `json:"allowed"`
}

// Result is the dry-run outcome.
type Result struct {
	Allowed       bool        `json:"allowed"`
	Reason        string      `json:"reason"`
	Matched       bool        `json:"matched"`
	Route         *Candidate  `json:"route,omitempty"`
	EgressPeer    string      `json:"egress_peer,omitempty"`
	EgressProto   string      `json:"egress_protocol,omitempty"`
	IngressProto  string      `json:"ingress_protocol,omitempty"`
	CLI           CLIDecision `json:"cli"`
	Candidates    []Candidate `json:"candidates"`
	ConfigVersion uint64      `json:"config_version"`
}

type table struct {
	cfgVer uint64
	trie   *routing.DigitTrie
}

// Simulator reads both stores lock-free; the compiled trie is cached behind an
// atomic.Pointer and rebuilt whenever the config version changes.
type Simulator struct {
	cfg     *config.Store[*config.Config]
	pol     *config.Store[*policy.Policy]
	metrics *telemetry.Metrics // optional
	cache   atomic.Pointer[table]
}

// New returns a simulator over the given stores. metrics may be nil.
func New(cfg *config.Store[*config.Config], pol *config.Store[*policy.Policy], m *telemetry.Metrics) *Simulator {
	return &Simulator{cfg: cfg, pol: pol, metrics: m}
}

func (s *Simulator) trie(snap *config.Snapshot[*config.Config]) (*routing.DigitTrie, error) {
	if t := s.cache.Load(); t != nil && t.cfgVer == snap.Version {
		return t.trie, nil
	}
	tr := routing.NewDigitTrie()
	for _, r := range snap.Value.Routes.GT {
		err := tr.Insert(routing.Route{Match: strings.TrimPrefix(r.Match, "+"), Target: r.Peer, Priority: r.Priority, Name: r.Name})
		if err != nil {
			return nil, err
		}
	}
	s.cache.Store(&table{cfgVer: snap.Version, trie: tr})
	return tr, nil
}

func deny(r *Result, reason string) *Result {
	r.Allowed, r.Reason = false, reason
	return r
}

// Simulate evaluates req. It fails closed: any missing configuration, unknown
// sponsor or peer, or CLI violation yields Allowed=false with a reason.
func (s *Simulator) Simulate(req Request) *Result {
	res := &Result{Candidates: []Candidate{}}
	cs, ps := s.cfg.Load(), s.pol.Load()
	if cs == nil || ps == nil {
		return deny(res, "configuration not loaded")
	}
	res.ConfigVersion = cs.Version

	dest := policy.Normalize(req.Destination)
	if len(dest) < 5 || len(dest) > 15 || strings.Trim(dest, "0123456789") != "" {
		if s.metrics != nil {
			s.metrics.SecurityDrops.WithLabelValues("sms", "invalid_destination").Inc()
		}
		return deny(res, "destination is not a valid E.164 number")
	}

	sp, ok := ps.Value.Sponsor(req.Sponsor)
	if !ok {
		return deny(res, "unknown sponsor")
	}
	res.IngressProto = sp.Ingress
	if req.Ingress != "" && req.Ingress != sp.Ingress {
		return deny(res, "ingress protocol does not match sponsor")
	}
	res.CLI = CLIDecision{Policy: sp.CLIPolicy, Allowed: sp.AllowsCLI(req.Originator)}

	tr, err := s.trie(cs)
	if err != nil {
		return deny(res, "routing table invalid")
	}
	tc := tr.Explain(dest)
	for _, c := range tc.Candidates {
		res.Candidates = append(res.Candidates, Candidate{Match: c.Route.Match, Peer: c.Route.Target, Priority: c.Route.Priority, Selected: c.Selected})
	}
	if s.metrics != nil {
		s.metrics.ObserveLookup("sms", tc.Matched != nil)
	}
	if tc.Matched == nil {
		return deny(res, "no route for destination")
	}
	res.Matched = true
	res.Route = &Candidate{Match: tc.Matched.Match, Peer: tc.Matched.Target, Priority: tc.Matched.Priority, Selected: true}
	res.EgressPeer = tc.Matched.Target
	proto, ok := ps.Value.EgressProtocol(res.EgressPeer)
	if !ok {
		return deny(res, "route peer has no egress protocol")
	}
	res.EgressProto = proto
	if !res.CLI.Allowed {
		return deny(res, "originator CLI not permitted by sponsor policy")
	}
	res.Allowed, res.Reason = true, "route matched"
	return res
}
