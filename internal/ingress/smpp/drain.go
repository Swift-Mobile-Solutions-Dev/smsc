package smpp

import (
	"context"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
)

// unbindTimeout bounds how long a peer gets to answer our unbind.
const unbindTimeout = 5 * time.Second

// Drain gracefully shuts the server down: it stops accepting connections,
// answers any further submit_sm with ESME_RTHROTTLED, sends unbind to every
// bound peer and waits for the sessions to end. When ctx expires first the
// remaining sessions are closed forcibly and ctx.Err() is returned.
func (s *Server) Drain(ctx context.Context) error {
	s.draining.Store(true)
	s.mu.Lock()
	s.closed = true // Serve stops and refuses connections accepted meanwhile
	if s.ln != nil {
		s.ln.Close()
	}
	sessions := make([]*session, 0, len(s.sessions))
	for ss := range s.sessions {
		sessions = append(sessions, ss)
	}
	s.mu.Unlock()

	var uw sync.WaitGroup
	for _, ss := range sessions {
		uw.Add(1)
		go func() {
			defer uw.Done()
			ss.unbind(ctx)
		}()
	}
	uw.Wait()

	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.Close()
		return ctx.Err()
	}
}

// Sessions returns the number of live sessions (bound or not).
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// unbind sends unbind to a bound peer and closes the connection once it has
// answered (or the timeout / ctx elapses). Unbound sessions are just closed.
func (ss *session) unbind(ctx context.Context) {
	if st := bindState(ss.state.Load()); st != stateOpen && st != stateClosed {
		uctx, cancel := context.WithTimeout(ctx, unbindTimeout)
		if _, err := ss.request(uctx, CmdUnbind, nil); err != nil {
			ss.srv.cfg.Drops.Inc(ingress.ProtoSMPP, "unbind_failed")
		}
		cancel()
	}
	ss.conn.Close()
}
