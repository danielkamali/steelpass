// Package lockdown is the owner's emergency stop (decision A14). While it is
// on, every session except the starting owner's is revoked, invites are
// paused, and only owners can sign in. The server enforces it; the UI only
// reflects it.
package lockdown

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"steelpass/internal/db"
	"steelpass/internal/invites"
	"steelpass/internal/sessions"
)

var (
	ErrAlreadyOn = errors.New("lockdown is already on")
	ErrNotOn     = errors.New("lockdown is not on")
	ErrBadReason = errors.New("give a reason of 1 to 200 characters")
)

type State struct {
	Active  bool   `json:"active"`
	By      string `json:"startedBy,omitempty"`
	At      int64  `json:"startedAt,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Blocked int64  `json:"blockedAttempts"`
}

func Get(ctx context.Context, q db.Q) (State, error) {
	var s State
	var active int
	var by, reason sql.NullString
	var at sql.NullInt64
	err := q.QueryRowContext(ctx, "SELECT lockdown_active, lockdown_by, lockdown_at, lockdown_reason, lockdown_blocked FROM org WHERE id = 1").
		Scan(&active, &by, &at, &reason, &s.Blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return State{}, nil
	}
	s.Active, s.By, s.At, s.Reason = active == 1, by.String, at.Int64, reason.String
	return s, err
}

type Result struct {
	SessionsRevoked int64
	InvitesPaused   int64
}

func Start(ctx context.Context, tx *sql.Tx, ownerID, keepSessionID, reason string, now time.Time) (Result, error) {
	if len(reason) == 0 || len(reason) > 200 {
		return Result{}, ErrBadReason
	}
	r, err := tx.ExecContext(ctx, `UPDATE org SET lockdown_active = 1, lockdown_by = ?, lockdown_at = ?, lockdown_reason = ?,
		lockdown_blocked = 0 WHERE id = 1 AND lockdown_active = 0`, ownerID, db.Unix(now), reason)
	if err != nil {
		return Result{}, err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return Result{}, ErrAlreadyOn
	}
	var res Result
	if res.SessionsRevoked, err = sessions.RevokeAll(ctx, tx, now, keepSessionID); err != nil {
		return res, err
	}
	res.InvitesPaused, err = invites.PauseAll(ctx, tx, now)
	return res, err
}

func Lift(ctx context.Context, tx *sql.Tx) error {
	r, err := tx.ExecContext(ctx, "UPDATE org SET lockdown_active = 0 WHERE id = 1 AND lockdown_active = 1")
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return ErrNotOn
	}
	return nil
}

// Blocked counts a refused sign-in during lockdown.
func Blocked(ctx context.Context, q db.Q) error {
	_, err := q.ExecContext(ctx, "UPDATE org SET lockdown_blocked = lockdown_blocked + 1 WHERE id = 1 AND lockdown_active = 1")
	return err
}

// Allows says whether a person with this role may sign in or act now.
func (s State) Allows(role string) bool { return !s.Active || role == "owner" }
