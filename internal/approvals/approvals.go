// Package approvals is the four-eyes engine: a sensitive action becomes a
// request that a different owner must approve (with a fresh, action-bound
// passkey check, enforced by the caller) within 24 hours.
package approvals

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"steelpass/internal/db"
	"steelpass/internal/ids"
)

const TTL = 24 * time.Hour

const (
	KindAppointAdmin  = "appoint-admin"
	KindRemoveAdmin   = "remove-admin"
	KindRevokeDevices = "revoke-all-devices"
	KindRestoreBackup = "restore-backup"
	KindChangePolicy  = "change-policy"
	KindTransfer      = "transfer-ownership"
	KindRecoverySetup = "recovery-setup"
	KindRotateDirKey  = "rotate-directory-key"
	KindDecommission  = "decommission"
)

var (
	ErrNotPending   = errors.New("this request is no longer waiting")
	ErrExpired      = errors.New("this request expired")
	ErrSelfApproval = errors.New("you can't approve your own request")
	ErrNotOwner     = errors.New("only an owner can decide")
	ErrDuplicate    = errors.New("the same request is already waiting")
	ErrNoReason     = errors.New("add a reason")
	ErrNotFound     = errors.New("request not found")
)

type Request struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Params      map[string]string `json:"params"`
	NewRoot     []byte            `json:"newRoot,omitempty"`
	RequestedBy string            `json:"requestedBy"`
	RequestedAt int64             `json:"requestedAt"`
	ExpiresAt   int64             `json:"expiresAt"`
	Status      string            `json:"status"`
	DecidedBy   string            `json:"decidedBy,omitempty"`
	DecidedAt   int64             `json:"decidedAt,omitempty"`
	Reason      string            `json:"reason,omitempty"`
}

func Create(ctx context.Context, tx *sql.Tx, kind string, params map[string]string, newRoot []byte,
	by, reason string, now time.Time) (*Request, error) {
	p, err := json.Marshal(params) // sorted keys: identical params give identical JSON
	if err != nil {
		return nil, err
	}
	var dup int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM approvals WHERE kind = ? AND params = ? AND status = 'pending' AND expires_at > ?",
		kind, string(p), db.Unix(now)).Scan(&dup); err != nil {
		return nil, err
	}
	if dup > 0 {
		return nil, ErrDuplicate
	}
	r := &Request{ID: ids.New(), Kind: kind, Params: params, NewRoot: newRoot, RequestedBy: by,
		RequestedAt: db.Unix(now), ExpiresAt: db.Unix(now.Add(TTL)), Status: "pending", Reason: reason}
	_, err = tx.ExecContext(ctx, `INSERT INTO approvals (id, kind, params, new_root, requested_by, requested_at, expires_at, status, reason)
		VALUES (?,?,?,?,?,?,?,?,?)`, r.ID, kind, string(p), newRoot, by, r.RequestedAt, r.ExpiresAt, r.Status, reason)
	return r, err
}

const cols = "id, kind, params, new_root, requested_by, requested_at, expires_at, status, COALESCE(decided_by, ''), COALESCE(decided_at, 0), reason"

func scan(r interface{ Scan(...any) error }) (*Request, error) {
	var q Request
	var p string
	err := r.Scan(&q.ID, &q.Kind, &p, &q.NewRoot, &q.RequestedBy, &q.RequestedAt, &q.ExpiresAt, &q.Status, &q.DecidedBy, &q.DecidedAt, &q.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &q, json.Unmarshal([]byte(p), &q.Params)
}

func Get(ctx context.Context, q db.Q, id string) (*Request, error) {
	return scan(q.QueryRowContext(ctx, "SELECT "+cols+" FROM approvals WHERE id = ?", id))
}

func List(ctx context.Context, q db.Q, status string) ([]*Request, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+cols+" FROM approvals WHERE (? = '' OR status = ?) ORDER BY requested_at DESC LIMIT 200", status, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Request
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ExpireDue marks every overdue pending request as expired and returns them
// so the caller can audit each one.
func ExpireDue(ctx context.Context, tx *sql.Tx, now time.Time) ([]*Request, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+cols+" FROM approvals WHERE status = 'pending' AND expires_at <= ?", db.Unix(now))
	if err != nil {
		return nil, err
	}
	var due []*Request
	for rows.Next() {
		r, err := scan(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		due = append(due, r)
	}
	_ = rows.Close()
	for _, r := range due {
		if _, err := tx.ExecContext(ctx, "UPDATE approvals SET status = 'expired', decided_at = ? WHERE id = ?", db.Unix(now), r.ID); err != nil {
			return nil, err
		}
		r.Status = "expired"
	}
	return due, rows.Err()
}

// Decide approves or rejects. The caller runs the approved action in the
// same transaction, so approval and effect commit together.
func Decide(ctx context.Context, tx *sql.Tx, id, deciderID, deciderRole string, approve bool, reason string, now time.Time) (*Request, error) {
	r, err := Get(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	switch {
	case deciderRole != "owner":
		return nil, ErrNotOwner
	case r.Status != "pending":
		return nil, ErrNotPending
	case db.Unix(now) >= r.ExpiresAt:
		return nil, ErrExpired
	case r.RequestedBy == deciderID:
		return nil, ErrSelfApproval
	case !approve && reason == "":
		return nil, ErrNoReason
	}
	status := "rejected"
	if approve {
		status = "approved"
	}
	if !approve {
		r.Reason = reason
	}
	res, err := tx.ExecContext(ctx, `UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, reason = ?
		WHERE id = ? AND status = 'pending'`, status, deciderID, db.Unix(now), r.Reason, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrNotPending
	}
	r.Status, r.DecidedBy, r.DecidedAt = status, deciderID, db.Unix(now)
	return r, nil
}
