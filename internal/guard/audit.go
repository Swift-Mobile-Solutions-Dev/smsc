package guard

import (
	"sort"
	"sync"
)

// CLI decisions recorded by the anti-spoofing audit.
const (
	DecisionPass    = "pass"
	DecisionRewrite = "rewrite"
	DecisionReject  = "reject"
)

// CLIStat is one audit counter. It carries only the sponsor name, the CLI
// policy and the decision; never a CLI, MSISDN or message body.
type CLIStat struct {
	Sponsor, Policy, Decision string
	Count                     uint64
}

// CLIAudit counts CLI-policy decisions per sponsor.
type CLIAudit struct {
	mu sync.Mutex
	m  map[[3]string]uint64
}

// Record counts one decision.
func (a *CLIAudit) Record(sponsor, policy, decision string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[[3]string]uint64{}
	}
	a.m[[3]string{sponsor, policy, decision}]++
}

// Count returns the counter for the given key.
func (a *CLIAudit) Count(sponsor, policy, decision string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.m[[3]string{sponsor, policy, decision}]
}

// Snapshot returns all counters in a stable order.
func (a *CLIAudit) Snapshot() []CLIStat {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]CLIStat, 0, len(a.m))
	for k, v := range a.m {
		out = append(out, CLIStat{Sponsor: k[0], Policy: k[1], Decision: k[2], Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Sponsor != y.Sponsor {
			return x.Sponsor < y.Sponsor
		}
		if x.Policy != y.Policy {
			return x.Policy < y.Policy
		}
		return x.Decision < y.Decision
	})
	return out
}
