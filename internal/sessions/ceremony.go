package sessions

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"steelpass/internal/db"
	"steelpass/internal/ids"
)

// A Ceremony is a WebAuthn challenge waiting for the browser's answer. It
// is single-use and short-lived. Kind "action" ties the challenge to one
// exact action (hash of kind and parameters): the passkey check can't be
// reused for anything else (docs/protocol.md §6).
type Ceremony struct {
	ID         string
	Kind       string
	UserID     string
	SessionID  string
	InviteID   string
	ActionHash []byte
	Data       webauthn.SessionData
}

var ErrCeremony = errors.New("passkey check expired or not found")

const ceremonyTTL = 2 * time.Minute

func SaveCeremony(ctx context.Context, q db.Q, c *Ceremony, now time.Time) (string, error) {
	b, err := json.Marshal(c.Data)
	if err != nil {
		return "", err
	}
	c.ID = ids.New()
	ttl := ceremonyTTL
	if c.Kind == "register" {
		ttl = 5 * time.Minute
	}
	_, err = q.ExecContext(ctx, `INSERT INTO ceremonies (id, kind, user_id, session_id, invite_id, action_hash, data, expires_at)
		VALUES (?,?,?,?,?,?,?,?)`, c.ID, c.Kind, nullable(c.UserID), nullable(c.SessionID), nullable(c.InviteID),
		c.ActionHash, b, db.Unix(now.Add(ttl)))
	return c.ID, err
}

// TakeCeremony consumes a ceremony. It must belong to the given session
// (when one is given) and, for action ceremonies, to the given action.
func TakeCeremony(ctx context.Context, q db.Q, id, kind, sessionID string, actionHash []byte, now time.Time) (*Ceremony, error) {
	r, err := q.ExecContext(ctx, "UPDATE ceremonies SET used_at = ? WHERE id = ? AND kind = ? AND used_at IS NULL AND expires_at > ?",
		db.Unix(now), id, kind, db.Unix(now))
	if err != nil {
		return nil, err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return nil, ErrCeremony
	}
	var c Ceremony
	var uid, sid, iid *string
	var data []byte
	err = q.QueryRowContext(ctx, "SELECT id, kind, user_id, session_id, invite_id, action_hash, data FROM ceremonies WHERE id = ?", id).
		Scan(&c.ID, &c.Kind, &uid, &sid, &iid, &c.ActionHash, &data)
	if err != nil {
		return nil, err
	}
	c.UserID, c.SessionID, c.InviteID = deref(uid), deref(sid), deref(iid)
	if c.SessionID != sessionID {
		return nil, ErrCeremony
	}
	if kind == "action" && subtle.ConstantTimeCompare(c.ActionHash, actionHash) != 1 {
		return nil, ErrCeremony
	}
	return &c, json.Unmarshal(data, &c.Data)
}

// PurgeCeremonies deletes old challenges.
func PurgeCeremonies(ctx context.Context, q db.Q, now time.Time) error {
	_, err := q.ExecContext(ctx, "DELETE FROM ceremonies WHERE expires_at < ?", db.Unix(now.Add(-time.Hour)))
	return err
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
