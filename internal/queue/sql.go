package queue

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver ("pgx")
	_ "modernc.org/sqlite"             // pure-Go SQLite driver ("sqlite")
)

// Dialect selects SQL flavour differences.
type Dialect int

// Supported dialects.
const (
	SQLite Dialect = iota
	Postgres
)

// SQL is a database/sql backed Store for SQLite and PostgreSQL.
type SQL struct {
	db *sql.DB
	d  Dialect
}

const cols = "id, msisdn, imsi, originator, tpdu, state, attempts, next_attempt, expires_at, locked_until, last_error, created_at, updated_at"

// OpenSQL opens a store. driver is "sqlite" or "pgx"; the schema is created if
// missing. The DSN is never included in returned errors.
func OpenSQL(ctx context.Context, driver, dsn string) (*SQL, error) {
	var d Dialect
	switch driver {
	case "sqlite":
		d = SQLite
	case "pgx", "postgres":
		d, driver = Postgres, "pgx"
	default:
		return nil, fmt.Errorf("queue: unsupported driver %q", driver)
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("queue: open %s database failed", driver)
	}
	if d == SQLite {
		db.SetMaxOpenConns(1) // single writer; also keeps :memory: databases coherent
	}
	s := &SQL{db: db, d: d}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("queue: initialise %s database failed", driver)
	}
	return s, nil
}

func (s *SQL) migrate(ctx context.Context) error {
	blob := "BLOB"
	if s.d == Postgres {
		blob = "BYTEA"
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS smsc_queue (
			id TEXT PRIMARY KEY, msisdn TEXT NOT NULL, imsi TEXT NOT NULL DEFAULT '',
			originator TEXT NOT NULL DEFAULT '', tpdu ` + blob + ` NOT NULL, state TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0, next_attempt BIGINT NOT NULL,
			expires_at BIGINT NOT NULL, locked_until BIGINT NOT NULL DEFAULT 0,
			last_error TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS smsc_queue_due ON smsc_queue (state, next_attempt)`,
		`CREATE INDEX IF NOT EXISTS smsc_queue_msisdn ON smsc_queue (msisdn)`,
		`CREATE INDEX IF NOT EXISTS smsc_queue_imsi ON smsc_queue (imsi)`,
	}
	for _, q := range stmts {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// rebind converts ? placeholders to $n for PostgreSQL.
func (s *SQL) rebind(q string) string {
	if s.d != Postgres {
		return q
	}
	var sb strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			sb.WriteString("$" + strconv.Itoa(n))
		} else {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

type scanner interface{ Scan(...any) error }

func scan(r scanner) (*Message, error) {
	var m Message
	var st string
	var next, exp, lock, created, updated int64
	if err := r.Scan(&m.ID, &m.MSISDN, &m.IMSI, &m.Originator, &m.TPDU, &st, &m.Attempts,
		&next, &exp, &lock, &m.LastError, &created, &updated); err != nil {
		return nil, err
	}
	m.State = State(st)
	m.NextAttempt, m.ExpiresAt, m.LockedUntil = fromMS(next), fromMS(exp), fromMS(lock)
	m.CreatedAt, m.UpdatedAt = fromMS(created), fromMS(updated)
	return &m, nil
}

// Put implements Store.
func (s *SQL) Put(ctx context.Context, m *Message) error {
	_, err := s.db.ExecContext(ctx, s.rebind(`INSERT INTO smsc_queue (`+cols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`),
		m.ID, m.MSISDN, m.IMSI, m.Originator, m.TPDU, string(m.State), m.Attempts,
		ms(m.NextAttempt), ms(m.ExpiresAt), ms(m.LockedUntil), m.LastError, ms(m.CreatedAt), ms(m.UpdatedAt))
	if err != nil {
		if _, gerr := s.Get(ctx, m.ID); gerr == nil {
			return ErrDuplicate
		}
		return fmt.Errorf("queue: insert: %w", err)
	}
	return nil
}

// Get implements Store.
func (s *SQL) Get(ctx context.Context, id string) (*Message, error) {
	m, err := scan(s.db.QueryRowContext(ctx, s.rebind(`SELECT `+cols+` FROM smsc_queue WHERE id = ?`), id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return m, err
}

// Claim implements Store.
func (s *SQL) Claim(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]*Message, error) {
	if limit <= 0 {
		return nil, nil
	}
	lock := ""
	if s.d == Postgres {
		lock = " FOR UPDATE SKIP LOCKED"
	}
	n := ms(now)
	rows, err := s.db.QueryContext(ctx, s.rebind(`UPDATE smsc_queue SET state = 'IN_FLIGHT', attempts = attempts + 1,
		locked_until = ?, updated_at = ? WHERE id IN (SELECT id FROM smsc_queue WHERE expires_at > ? AND
		((state = 'QUEUED' AND next_attempt <= ?) OR (state = 'IN_FLIGHT' AND locked_until <= ?))
		ORDER BY next_attempt, id LIMIT ?`+lock+`) RETURNING `+cols),
		ms(now.Add(lease)), n, n, n, n, limit)
	if err != nil {
		return nil, fmt.Errorf("queue: claim: %w", err)
	}
	defer rows.Close()
	var out []*Message
	for rows.Next() {
		m, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQL) transition(ctx context.Context, id, q string, args ...any) error {
	res, err := s.db.ExecContext(ctx, s.rebind(q), args...)
	if err != nil {
		return fmt.Errorf("queue: update: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	if _, err := s.Get(ctx, id); err != nil {
		return err
	}
	return ErrInvalidState
}

// Finish implements Store.
func (s *SQL) Finish(ctx context.Context, id string, st State, lastErr string, now time.Time) error {
	if !st.Terminal() {
		return ErrInvalidState
	}
	return s.transition(ctx, id, `UPDATE smsc_queue SET state = ?, last_error = ?, updated_at = ?
		WHERE id = ? AND state = 'IN_FLIGHT'`, string(st), lastErr, ms(now), id)
}

// Reschedule implements Store.
func (s *SQL) Reschedule(ctx context.Context, id string, next time.Time, lastErr string, now time.Time) error {
	return s.transition(ctx, id, `UPDATE smsc_queue SET state = 'QUEUED', next_attempt = ?, locked_until = 0,
		last_error = ?, updated_at = ? WHERE id = ? AND state = 'IN_FLIGHT'`, ms(next), lastErr, ms(now), id)
}

func (s *SQL) affected(ctx context.Context, q string, args ...any) (int, error) {
	res, err := s.db.ExecContext(ctx, s.rebind(q), args...)
	if err != nil {
		return 0, fmt.Errorf("queue: update: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ExpireDue implements Store.
func (s *SQL) ExpireDue(ctx context.Context, now time.Time) (int, error) {
	return s.affected(ctx, `UPDATE smsc_queue SET state = 'EXPIRED', updated_at = ?
		WHERE expires_at <= ? AND state IN ('QUEUED','IN_FLIGHT')`, ms(now), ms(now))
}

// Wake implements Store.
func (s *SQL) Wake(ctx context.Context, msisdn, imsi string, now time.Time) (int, error) {
	if msisdn == "" && imsi == "" {
		return 0, ErrNoKey
	}
	var conds []string
	args := []any{ms(now), ms(now), ms(now)}
	if msisdn != "" {
		conds = append(conds, "msisdn = ?")
		args = append(args, msisdn)
	}
	if imsi != "" {
		conds = append(conds, "imsi = ?")
		args = append(args, imsi)
	}
	return s.affected(ctx, `UPDATE smsc_queue SET next_attempt = ?, updated_at = ?
		WHERE state = 'QUEUED' AND expires_at > ? AND (`+strings.Join(conds, " OR ")+`)`, args...)
}

// CountByState implements Store.
func (s *SQL) CountByState(ctx context.Context) (map[State]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT state, COUNT(*) FROM smsc_queue GROUP BY state`)
	if err != nil {
		return nil, fmt.Errorf("queue: count: %w", err)
	}
	defer rows.Close()
	out := map[State]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[State(st)] = n
	}
	return out, rows.Err()
}

// Ping implements Store.
func (s *SQL) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Close implements Store.
func (s *SQL) Close() error { return s.db.Close() }
