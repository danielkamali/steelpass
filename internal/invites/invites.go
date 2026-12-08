// Package invites handles single-use, expiring invite links. Only the
// SHA-256 of the token is stored. The token and the binding key travel in
// the URL fragment, which browsers never send to the server.
package invites

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"steelpass/internal/db"
	"steelpass/internal/ids"
)

// ErrInvalid covers unknown, used, revoked and expired links alike, so the
// response doesn't tell a guesser which one they hit.
var ErrInvalid = errors.New("invite link is not valid")

var ErrDuplicate = errors.New("this person already has an account or an open invite")

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type Invite struct {
	ID        string            `json:"id"`
	Email     string            `json:"email"`
	Role      string            `json:"role"`
	CreatedBy string            `json:"createdBy"`
	CreatedAt int64             `json:"createdAt"`
	ExpiresAt int64             `json:"expiresAt"`
	UsedAt    int64             `json:"usedAt,omitempty"`
	RevokedAt int64             `json:"revokedAt,omitempty"`
	Bootstrap bool              `json:"-"`
	SealedBK  map[string]string `json:"-"`
}

// Status is the label the invites screen shows.
func (i *Invite) Status(now time.Time) string {
	switch {
	case i.UsedAt > 0:
		return "used"
	case i.RevokedAt > 0:
		return "revoked"
	case i.ExpiresAt <= db.Unix(now):
		return "expired"
	case i.ExpiresAt-db.Unix(now) < 6*3600:
		return "soon"
	}
	return "pending"
}

func hash(tok string) []byte {
	h := sha256.Sum256([]byte(strings.ToUpper(tok)))
	return h[:]
}

var emailRe = regexp.MustCompile(`^[a-z0-9._-]+@[a-z0-9.-]+$`)

// NormalizeEmail lowercases and checks the organization's domain.
func NormalizeEmail(email, domain string) (string, bool) {
	e := strings.ToLower(strings.TrimSpace(email))
	return e, emailRe.MatchString(e) && strings.HasSuffix(e, "@"+strings.ToLower(domain))
}

// Create makes an invite and returns the one-time token (160 bits).
func Create(ctx context.Context, q db.Q, createdBy, email, role string, expiry time.Duration,
	sealedBK map[string]string, bootstrap bool, now time.Time) (string, *Invite, error) {
	if role != "member" && !(role == "owner" && bootstrap) {
		return "", nil, errors.New("invites can only make members; owners come from bootstrap")
	}
	var open int
	err := q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM users WHERE email = ? AND status != 'removed')
		+ (SELECT count(*) FROM invites WHERE email = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?)`,
		email, email, db.Unix(now)).Scan(&open)
	if err != nil {
		return "", nil, err
	}
	if open > 0 {
		return "", nil, ErrDuplicate
	}
	sb, err := json.Marshal(nonNil(sealedBK))
	if err != nil {
		return "", nil, err
	}
	tok := b32.EncodeToString(ids.Token(20))
	inv := &Invite{ID: ids.New(), Email: email, Role: role, CreatedBy: createdBy, CreatedAt: db.Unix(now),
		ExpiresAt: db.Unix(now.Add(expiry)), Bootstrap: bootstrap, SealedBK: sealedBK}
	_, err = q.ExecContext(ctx, `INSERT INTO invites (id, token_hash, email, role, created_by, created_at, expires_at, sealed_bk, is_bootstrap)
		VALUES (?,?,?,?,?,?,?,?,?)`, inv.ID, hash(tok), email, role, nullable(createdBy), inv.CreatedAt, inv.ExpiresAt, string(sb), boolInt(bootstrap))
	return tok, inv, err
}

const cols = "id, email, role, COALESCE(created_by, ''), created_at, expires_at, COALESCE(used_at, 0), COALESCE(revoked_at, 0), is_bootstrap, sealed_bk"

func scan(r interface{ Scan(...any) error }) (*Invite, error) {
	var i Invite
	var boot int
	var sb string
	if err := r.Scan(&i.ID, &i.Email, &i.Role, &i.CreatedBy, &i.CreatedAt, &i.ExpiresAt, &i.UsedAt, &i.RevokedAt, &boot, &sb); err != nil {
		return nil, err
	}
	i.Bootstrap = boot == 1
	return &i, json.Unmarshal([]byte(sb), &i.SealedBK)
}

// Find returns a usable invite for a token, or ErrInvalid.
func Find(ctx context.Context, q db.Q, tok string, now time.Time) (*Invite, error) {
	i, err := scan(q.QueryRowContext(ctx, "SELECT "+cols+" FROM invites WHERE token_hash = ?", hash(tok)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if i.Status(now) != "pending" && i.Status(now) != "soon" {
		return nil, ErrInvalid
	}
	return i, nil
}

// MarkUsed consumes the invite. The WHERE clause makes it single-use even
// if two setups race.
func MarkUsed(ctx context.Context, q db.Q, id string, now time.Time) error {
	r, err := q.ExecContext(ctx, `UPDATE invites SET used_at = ? WHERE id = ? AND used_at IS NULL
		AND revoked_at IS NULL AND expires_at > ?`, db.Unix(now), id, db.Unix(now))
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return ErrInvalid
	}
	return nil
}

func Revoke(ctx context.Context, q db.Q, id string, now time.Time) (*Invite, error) {
	r, err := q.ExecContext(ctx, "UPDATE invites SET revoked_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL", db.Unix(now), id)
	if err != nil {
		return nil, err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return nil, ErrInvalid
	}
	return scan(q.QueryRowContext(ctx, "SELECT "+cols+" FROM invites WHERE id = ?", id))
}

// PauseAll revokes every open invite (used by lockdown).
func PauseAll(ctx context.Context, q db.Q, now time.Time) (int64, error) {
	r, err := q.ExecContext(ctx, "UPDATE invites SET revoked_at = ? WHERE used_at IS NULL AND revoked_at IS NULL", db.Unix(now))
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func List(ctx context.Context, q db.Q, since time.Time) ([]*Invite, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+cols+" FROM invites WHERE created_at >= ? AND is_bootstrap = 0 ORDER BY created_at DESC", db.Unix(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Invite
	for rows.Next() {
		i, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
