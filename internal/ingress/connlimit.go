package ingress

import (
	"net/netip"
	"sync"
)

// ConnLimiter caps concurrent connections globally and per source address.
// A zero limit disables that dimension.
type ConnLimiter struct {
	maxTotal, maxPerIP int

	mu    sync.Mutex
	total int
	perIP map[netip.Addr]int
}

// NewConnLimiter builds a limiter.
func NewConnLimiter(maxTotal, maxPerIP int) *ConnLimiter {
	return &ConnLimiter{maxTotal: maxTotal, maxPerIP: maxPerIP, perIP: map[netip.Addr]int{}}
}

// Acquire reserves a slot for src. On success the returned release func must be
// called exactly once when the connection ends.
func (l *ConnLimiter) Acquire(src netip.Addr) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if (l.maxTotal > 0 && l.total >= l.maxTotal) || (l.maxPerIP > 0 && l.perIP[src] >= l.maxPerIP) {
		return nil, false
	}
	l.total++
	l.perIP[src]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			if l.perIP[src]--; l.perIP[src] <= 0 {
				delete(l.perIP, src)
			}
		})
	}, true
}
