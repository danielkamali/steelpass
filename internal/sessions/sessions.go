// Package sessions issues, checks and revokes server-side sessions.
// Tokens are 32 random bytes; only their SHA-256 is stored.
package sessions

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"steelpass/internal/db"
	"steelpass/internal/ids"
)

// Cookie names differ per listener so the two never overwrite each other
// when they share a host name (local development).
func CookieName(listener string) string {
	if listener == "mgmt" {
		return "__Host-spm"
	}
	return "__Host-sp"
}

var ErrNoSession = errors.New("no valid session")

type Session struct {
	ID        string
	UserID    string
	Listener  string
	CreatedAt int64
	LastSeen  int64
	AbsExpiry int64
	StepUpAt  int64
	DeviceID  string
	Client    string
	Network   string
}

type Meta struct {
	DeviceID string
	Client   string
	Network  string
}

func hashToken(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// Create stores a new session and returns the cookie token.
func Create(ctx context.Context, q db.Q, userID, listener string, now time.Time, absolute time.Duration, m Meta) (string, *Session, error) {
	tok := base64.RawURLEncoding.EncodeToString(ids.Token(32))
	s := &Session{ID: ids.New(), UserID: userID, Listener: listener, CreatedAt: db.Unix(now), LastSeen: db.Unix(now),
		AbsExpiry: db.Unix(now.Add(absolute)), DeviceID: m.DeviceID, Client: m.Client, Network: m.Network}
	_, err := q.ExecContext(ctx, `INSERT INTO sessions
		(id, token_hash, user_id, listener, created_at, last_seen_at, absolute_expiry, device_id, client_label, network_label)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		s.ID, hashToken(tok), userID, listener, s.CreatedAt, s.LastSeen, s.AbsExpiry, nullable(m.DeviceID), m.Client, m.Network)
	return tok, s, err
}

// Lookup finds a live session for this listener. A session past its idle
// or absolute limit is revoked on the spot.
func Lookup(ctx context.Context, q db.Q, tok, listener string, now time.Time, idle time.Duration) (*Session, error) {
	if len(tok) != 43 {
		return nil, ErrNoSession
	}
	var s Session
	var dev sql.NullString
	var step sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT id, user_id, listener, created_at, last_seen_at, absolute_expiry, stepup_at,
		device_id, client_label, network_label FROM sessions WHERE token_hash = ? AND revoked_at IS NULL`, hashToken(tok)).
		Scan(&s.ID, &s.UserID, &s.Listener, &s.CreatedAt, &s.LastSeen, &s.AbsExpiry, &step, &dev, &s.Client, &s.Network)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	s.DeviceID, s.StepUpAt = dev.String, step.Int64
	t := db.Unix(now)
	if s.Listener != listener {
		return nil, ErrNoSession
	}
	if t >= s.AbsExpiry || t-s.LastSeen >= int64(idle.Seconds()) {
		_ = Revoke(ctx, q, s.ID, now)
		return nil, ErrNoSession
	}
	return &s, nil
}

func Touch(ctx context.Context, q db.Q, id string, now time.Time) error {
	_, err := q.ExecContext(ctx, "UPDATE sessions SET last_seen_at = ? WHERE id = ?", db.Unix(now), id)
	return err
}

func MarkStepUp(ctx context.Context, q db.Q, id string, now time.Time) error {
	_, err := q.ExecContext(ctx, "UPDATE sessions SET stepup_at = ? WHERE id = ?", db.Unix(now), id)
	return err
}

// RecentStepUp says whether a passkey check happened within window.
func (s *Session) RecentStepUp(now time.Time, window time.Duration) bool {
	return s.StepUpAt > 0 && db.Unix(now)-s.StepUpAt <= int64(window.Seconds())
}

func Revoke(ctx context.Context, q db.Q, id string, now time.Time) error {
	_, err := q.ExecContext(ctx, "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", db.Unix(now), id)
	return err
}

// RevokeUser ends every session of one user and returns how many ended.
func RevokeUser(ctx context.Context, q db.Q, userID string, now time.Time, exceptID string) (int64, error) {
	r, err := q.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL`,
		db.Unix(now), userID, exceptID)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// RevokeAll ends every session in the organization except one.
func RevokeAll(ctx context.Context, q db.Q, now time.Time, exceptID string) (int64, error) {
	r, err := q.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id != ? AND revoked_at IS NULL`, db.Unix(now), exceptID)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

type Listed struct {
	ID       string `json:"id"`
	Client   string `json:"client"`
	Network  string `json:"network"`
	Started  int64  `json:"startedAt"`
	LastSeen int64  `json:"lastSeenAt"`
	Current  bool   `json:"current"`
}

func ListForUser(ctx context.Context, q db.Q, userID, currentID string, now time.Time) ([]Listed, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, client_label, network_label, created_at, last_seen_at FROM sessions
		WHERE user_id = ? AND revoked_at IS NULL AND absolute_expiry > ? ORDER BY last_seen_at DESC`, userID, db.Unix(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Listed
	for rows.Next() {
		var l Listed
		if err := rows.Scan(&l.ID, &l.Client, &l.Network, &l.Started, &l.LastSeen); err != nil {
			return nil, err
		}
		l.Current = l.ID == currentID
		out = append(out, l)
	}
	return out, rows.Err()
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
