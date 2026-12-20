package guard

import (
	"context"
	"errors"
	"sync"
)

// Errors returned by Gate.Enter.
var (
	ErrDraining   = errors.New("guard: draining, not accepting new work")
	ErrAtCapacity = errors.New("guard: in-flight concurrency cap reached")
)

// Gate caps concurrent in-flight work and supports a graceful drain: once
// Drain begins no new work is admitted, and Wait blocks until the work already
// admitted has finished.
type Gate struct {
	max int

	mu       sync.Mutex
	n        int
	draining bool
	idle     chan struct{} // closed when draining and n == 0
}

// NewGate builds a Gate. max <= 0 means no concurrency cap.
func NewGate(max int) *Gate { return &Gate{max: max, idle: make(chan struct{})} }

// Enter admits one unit of work. The returned func must be called exactly once
// (extra calls are ignored) when the work finishes.
func (g *Gate) Enter() (done func(), err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.draining {
		return nil, ErrDraining
	}
	if g.max > 0 && g.n >= g.max {
		return nil, ErrAtCapacity
	}
	g.n++
	var once sync.Once
	return func() { once.Do(g.leave) }, nil
}

func (g *Gate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n--
	if g.draining && g.n == 0 {
		close(g.idle)
	}
}

// InFlight returns the number of admitted units still running.
func (g *Gate) InFlight() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n
}

// Draining reports whether Drain has begun.
func (g *Gate) Draining() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.draining
}

// Drain stops admitting new work. It is idempotent.
func (g *Gate) Drain() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.draining {
		return
	}
	g.draining = true
	if g.n == 0 {
		close(g.idle)
	}
}

// Wait blocks until all admitted work has finished or ctx ends. Call Drain first.
func (g *Gate) Wait(ctx context.Context) error {
	select {
	case <-g.idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
