// Package lcr implements SMS least-cost routing: longest-prefix E.164
// destination matching combined with originator, ingress-protocol and sponsor
// rules, priority tiers and weighted active-active balancing inside a tier.
// The compiled table is immutable and swapped through an atomic pointer.
package lcr

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"sync/atomic"
)

// Member is one egress peer in a tier with its balancing weight.
type Member struct {
	Peer   string `yaml:"peer" json:"peer"`
	Weight int    `yaml:"weight" json:"weight"` // 0 is treated as 1
}

// Tier is a priority level; lower Priority is tried first.
type Tier struct {
	Priority int      `yaml:"priority" json:"priority"`
	Members  []Member `yaml:"members" json:"members"`
}

// Rule selects tiers for matching traffic. Empty selectors match anything.
type Rule struct {
	Name             string `yaml:"name" json:"name"`
	Prefix           string `yaml:"prefix" json:"prefix"` // destination E.164 prefix
	OriginatorPrefix string `yaml:"originator_prefix,omitempty" json:"originator_prefix,omitempty"`
	Ingress          string `yaml:"ingress,omitempty" json:"ingress,omitempty"`
	Sponsor          string `yaml:"sponsor,omitempty" json:"sponsor,omitempty"`
	Tiers            []Tier `yaml:"tiers" json:"tiers"`
}

// Request is the traffic descriptor matched against rules.
type Request struct {
	Destination string
	Originator  string
	Ingress     string
	Sponsor     string
}

// ErrNoRoute means no rule matched.
var ErrNoRoute = errors.New("lcr: no route for destination")

// Table is an immutable compiled rule set.
type Table struct{ rules []Rule }

func norm(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '+' || r == ' ' || r == '-' {
			return -1
		}
		return r
	}, s)
}

// Compile validates and normalises rules.
func Compile(rules []Rule) (*Table, error) {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		r.Prefix, r.OriginatorPrefix = norm(r.Prefix), norm(r.OriginatorPrefix)
		if r.Name == "" || len(r.Tiers) == 0 {
			return nil, fmt.Errorf("lcr: rule %q needs a name and tiers", r.Name)
		}
		if strings.Trim(r.Prefix, "0123456789") != "" {
			return nil, fmt.Errorf("lcr: rule %q has invalid prefix", r.Name)
		}
		tiers := append([]Tier(nil), r.Tiers...)
		for i := range tiers {
			if len(tiers[i].Members) == 0 {
				return nil, fmt.Errorf("lcr: rule %q has an empty tier", r.Name)
			}
			ms := append([]Member(nil), tiers[i].Members...)
			for j := range ms {
				if ms[j].Peer == "" || ms[j].Weight < 0 {
					return nil, fmt.Errorf("lcr: rule %q has an invalid member", r.Name)
				}
				if ms[j].Weight == 0 {
					ms[j].Weight = 1
				}
			}
			tiers[i].Members = ms
		}
		sort.SliceStable(tiers, func(a, b int) bool { return tiers[a].Priority < tiers[b].Priority })
		r.Tiers = tiers
		out = append(out, r)
	}
	return &Table{rules: out}, nil
}

func (r *Rule) matches(q Request, dest, orig string) bool {
	return strings.HasPrefix(dest, r.Prefix) &&
		strings.HasPrefix(orig, r.OriginatorPrefix) &&
		(r.Ingress == "" || r.Ingress == q.Ingress) &&
		(r.Sponsor == "" || r.Sponsor == q.Sponsor)
}

// specificity orders rules of equal prefix length: more selectors win.
func (r *Rule) specificity() int {
	n := 0
	for _, s := range []string{r.OriginatorPrefix, r.Ingress, r.Sponsor} {
		if s != "" {
			n++
		}
	}
	return n
}

// better reports whether a outranks b.
func better(a, b *Rule) bool {
	if len(a.Prefix) != len(b.Prefix) {
		return len(a.Prefix) > len(b.Prefix)
	}
	if a.specificity() != b.specificity() {
		return a.specificity() > b.specificity()
	}
	return len(a.OriginatorPrefix) > len(b.OriginatorPrefix)
}

// Match returns the best rule: longest destination prefix, then most
// selectors, then longest originator prefix, then configuration order.
func (t *Table) Match(q Request) (*Rule, bool) {
	dest, orig := norm(q.Destination), norm(q.Originator)
	var best *Rule
	for i := range t.rules {
		r := &t.rules[i]
		if r.matches(q, dest, orig) && (best == nil || better(r, best)) {
			best = r
		}
	}
	return best, best != nil
}

// Select returns the failover order of peers: tiers ascending, and within a
// tier a weighted random permutation (each pick drawn proportionally to weight
// from the remaining members). rnd returns a value in [0,1); nil uses the
// global generator.
func (t *Table) Select(q Request, rnd func() float64) ([]string, *Rule, error) {
	r, ok := t.Match(q)
	if !ok {
		return nil, nil, ErrNoRoute
	}
	if rnd == nil {
		rnd = rand.Float64
	}
	var order []string
	for _, tier := range r.Tiers {
		rest := append([]Member(nil), tier.Members...)
		for len(rest) > 0 {
			total := 0
			for _, m := range rest {
				total += m.Weight
			}
			x := rnd() * float64(total)
			idx := len(rest) - 1
			for i, m := range rest {
				if x < float64(m.Weight) {
					idx = i
					break
				}
				x -= float64(m.Weight)
			}
			order = append(order, rest[idx].Peer)
			rest = append(rest[:idx], rest[idx+1:]...)
		}
	}
	return order, r, nil
}

// Holder keeps the active table behind an atomic pointer for lock-free hot
// reload.
type Holder struct{ p atomic.Pointer[Table] }

// Load returns the current table (nil before the first Store).
func (h *Holder) Load() *Table { return h.p.Load() }

// Store swaps in a new table.
func (h *Holder) Store(t *Table) { h.p.Store(t) }

// Select routes through the current table; fail-closed when none is loaded.
func (h *Holder) Select(q Request, rnd func() float64) ([]string, *Rule, error) {
	t := h.p.Load()
	if t == nil {
		return nil, nil, ErrNoRoute
	}
	return t.Select(q, rnd)
}
