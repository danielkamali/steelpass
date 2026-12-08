package sessions

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"steelpass/internal/db"
)

// Progressive lockout (docs/protocol.md §9): 5 failures within 10 minutes
// lock the key for 15 minutes, doubling with each repeat, capped at 24 h.
const (
	lockFailures = 5
	lockWindow   = 10 * time.Minute
	lockBase     = 15 * time.Minute
	lockMax      = 24 * time.Hour
)

// Locked reports whether key is locked and until when.
func Locked(ctx context.Context, q db.Q, key string, now time.Time) (bool, int64, error) {
	var until int64
	err := q.QueryRowContext(ctx, "SELECT locked_until FROM auth_lockouts WHERE key = ?", key).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, nil
	}
	return until > db.Unix(now), until, err
}

// Fail records a failure and returns true if this failure started a lock.
func Fail(ctx context.Context, q db.Q, key string, now time.Time) (bool, error) {
	t := db.Unix(now)
	var failures, start, until, level int64
	err := q.QueryRowContext(ctx, "SELECT failures, window_start, locked_until, level FROM auth_lockouts WHERE key = ?", key).
		Scan(&failures, &start, &until, &level)
	if errors.Is(err, sql.ErrNoRows) {
		failures, start = 0, t
	} else if err != nil {
		return false, err
	}
	if t-start >= int64(lockWindow.Seconds()) {
		failures, start = 0, t
	}
	failures++
	locked := false
	if failures >= lockFailures {
		d := lockBase << min(level, 7)
		if d > lockMax {
			d = lockMax
		}
		until, level, failures, start, locked = t+int64(d.Seconds()), level+1, 0, t, true
	}
	_, err = q.ExecContext(ctx, `INSERT INTO auth_lockouts (key, failures, window_start, locked_until, level) VALUES (?,?,?,?,?)
		ON CONFLICT(key) DO UPDATE SET failures = excluded.failures, window_start = excluded.window_start,
		locked_until = excluded.locked_until, level = excluded.level`, key, failures, start, until, level)
	return locked, err
}

// Succeed clears the failure count but keeps the level, so a repeat offender
// still gets a longer lock next time.
func Succeed(ctx context.Context, q db.Q, key string) error {
	_, err := q.ExecContext(ctx, "UPDATE auth_lockouts SET failures = 0 WHERE key = ?", key)
	return err
}
