package queue

import (
	"context"
	"sort"
	"sync"
	"time"
)

// Memory is an in-memory Store intended for tests and ephemeral deployments.
type Memory struct {
	mu   sync.Mutex
	msgs map[string]*Message
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{msgs: make(map[string]*Message)} }

func clone(m *Message) *Message {
	c := *m
	c.TPDU = append([]byte(nil), m.TPDU...)
	return &c
}

// Put implements Store.
func (s *Memory) Put(_ context.Context, m *Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.msgs[m.ID]; ok {
		return ErrDuplicate
	}
	s.msgs[m.ID] = clone(m)
	return nil
}

// Get implements Store.
func (s *Memory) Get(_ context.Context, id string) (*Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.msgs[id]
	if !ok {
		return nil, ErrNotFound
	}
	return clone(m), nil
}

// Claim implements Store.
func (s *Memory) Claim(_ context.Context, now time.Time, lease time.Duration, limit int) ([]*Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []*Message
	for _, m := range s.msgs {
		if !m.ExpiresAt.After(now) {
			continue
		}
		queued := m.State == StateQueued && !m.NextAttempt.After(now)
		stale := m.State == StateInFlight && !m.LockedUntil.After(now)
		if queued || stale {
			due = append(due, m)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].NextAttempt.Equal(due[j].NextAttempt) {
			return due[i].NextAttempt.Before(due[j].NextAttempt)
		}
		return due[i].ID < due[j].ID
	})
	if limit >= 0 && len(due) > limit {
		due = due[:limit]
	}
	out := make([]*Message, len(due))
	for i, m := range due {
		m.State, m.LockedUntil, m.UpdatedAt = StateInFlight, now.Add(lease), now
		m.Attempts++
		out[i] = clone(m)
	}
	return out, nil
}

func (s *Memory) inFlight(id string) (*Message, error) {
	m, ok := s.msgs[id]
	if !ok {
		return nil, ErrNotFound
	}
	if m.State != StateInFlight {
		return nil, ErrInvalidState
	}
	return m, nil
}

// Finish implements Store.
func (s *Memory) Finish(_ context.Context, id string, st State, lastErr string, now time.Time) error {
	if !st.Terminal() {
		return ErrInvalidState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.inFlight(id)
	if err != nil {
		return err
	}
	m.State, m.LastError, m.UpdatedAt = st, lastErr, now
	return nil
}

// Reschedule implements Store.
func (s *Memory) Reschedule(_ context.Context, id string, next time.Time, lastErr string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.inFlight(id)
	if err != nil {
		return err
	}
	m.State, m.NextAttempt, m.LastError, m.UpdatedAt = StateQueued, next, lastErr, now
	m.LockedUntil = time.Time{}
	return nil
}

// ExpireDue implements Store.
func (s *Memory) ExpireDue(_ context.Context, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, m := range s.msgs {
		if !m.State.Terminal() && !m.ExpiresAt.After(now) {
			m.State, m.UpdatedAt = StateExpired, now
			n++
		}
	}
	return n, nil
}

// Wake implements Store.
func (s *Memory) Wake(_ context.Context, msisdn, imsi string, now time.Time) (int, error) {
	if msisdn == "" && imsi == "" {
		return 0, ErrNoKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, m := range s.msgs {
		match := (msisdn != "" && m.MSISDN == msisdn) || (imsi != "" && m.IMSI == imsi)
		if match && m.State == StateQueued && m.ExpiresAt.After(now) {
			m.NextAttempt, m.UpdatedAt = now, now
			n++
		}
	}
	return n, nil
}

// CountByState implements Store.
func (s *Memory) CountByState(context.Context) (map[State]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[State]int{}
	for _, m := range s.msgs {
		out[m.State]++
	}
	return out, nil
}

// Ping implements Store.
func (s *Memory) Ping(context.Context) error { return nil }

// Close implements Store.
func (s *Memory) Close() error { return nil }
