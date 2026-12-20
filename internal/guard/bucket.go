// Package guard holds the carrier-hardening primitives shared by every ingress
// adapter: hot-reloadable token-bucket rate limiters, fail-closed identity
// allowlists, the in-flight/drain gate and anti-spoofing audit counters.
package guard

import (
	"sync"
	"sync/atomic"
	"time"
)

// Limits is a token-bucket configuration: Rate tokens per second with a
// capacity of Burst. A non-positive Rate disables limiting.
type Limits struct {
	Rate  float64
	Burst int
}

func (l Limits) enabled() bool { return l.Rate > 0 }

func (l Limits) burst() float64 {
	if l.Burst < 1 {
		if l.Rate < 1 {
			return 1
		}
		return l.Rate
	}
	return float64(l.Burst)
}

// DefaultMaxKeys bounds the number of distinct keys a Limiter tracks.
const DefaultMaxKeys = 100_000

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a set of token buckets keyed by peer, sponsor or originator.
// Limits are swapped atomically so a configuration reload never blocks the hot
// path. When the key table is full of active buckets, unknown keys are denied
// (fail-closed) rather than growing memory without bound.
type Limiter struct {
	limits  atomic.Pointer[Limits]
	maxKeys int
	now     func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

// NewLimiter builds a Limiter. now may be nil (time.Now); maxKeys <= 0 selects
// DefaultMaxKeys.
func NewLimiter(l Limits, maxKeys int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	if maxKeys <= 0 {
		maxKeys = DefaultMaxKeys
	}
	lim := &Limiter{maxKeys: maxKeys, now: now, buckets: map[string]*bucket{}}
	lim.limits.Store(&l)
	return lim
}

// SetLimits hot-reloads the limits. Existing buckets keep their tokens, clamped
// to the new burst on next use.
func (l *Limiter) SetLimits(n Limits) { l.limits.Store(&n) }

// Limits returns the current limits.
func (l *Limiter) Limits() Limits { return *l.limits.Load() }

// Allow takes one token for key and reports whether it was available.
func (l *Limiter) Allow(key string) bool {
	lim := *l.limits.Load()
	if !lim.enabled() {
		return true
	}
	now := l.now()
	burst := lim.burst()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= l.maxKeys && !l.evict(now, lim) {
			return false
		}
		b = &bucket{tokens: burst, last: now}
		l.buckets[key] = b
	} else {
		if el := now.Sub(b.last).Seconds(); el > 0 {
			b.tokens += el * lim.Rate
		}
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// evict drops buckets that have refilled completely (no state is lost by
// forgetting them) and reports whether room was made. Caller holds l.mu.
func (l *Limiter) evict(now time.Time, lim Limits) bool {
	burst := lim.burst()
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*lim.Rate >= burst {
			delete(l.buckets, k)
		}
	}
	return len(l.buckets) < l.maxKeys
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
