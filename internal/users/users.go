// Package users reads and changes people and their passkeys.
// It knows nothing about secrets: vault contents never pass through here.
package users

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"steelpass/internal/db"
	"steelpass/internal/ids"
)

const (
	RoleMember = "member"
	RoleAdmin  = "admin"
	RoleOwner  = "owner"

	StatusSetup     = "setup_incomplete"
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusRemoved   = "removed"
)

var ErrNotFound = errors.New("user not found")

type User struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	Name     string `json:"name"`
	Title    string `json:"title"`
	Role     string `json:"role"`
	Status   string `json:"status"`
	Handle   []byte `json:"-"`
	Created  int64  `json:"createdAt"`
	LastSeen int64  `json:"lastSeenAt"`
	Network  string `json:"lastNetwork"`

	creds []webauthn.Credential
}

// webauthn.User
func (u *User) WebAuthnID() []byte                         { return u.Handle }
func (u *User) WebAuthnName() string                       { return u.Email }
func (u *User) WebAuthnDisplayName() string                { return firstNonEmpty(u.Name, u.Email) }
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.creds }

const cols = "id, email, name, title, role, status, webauthn_handle, created_at, COALESCE(last_seen_at, 0), last_network"

func scan(r interface{ Scan(...any) error }) (*User, error) {
	var u User
	err := r.Scan(&u.ID, &u.Email, &u.Name, &u.Title, &u.Role, &u.Status, &u.Handle, &u.Created, &u.LastSeen, &u.Network)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

func Get(ctx context.Context, q db.Q, id string) (*User, error) {
	return scan(q.QueryRowContext(ctx, "SELECT "+cols+" FROM users WHERE id = ?", id))
}

func GetByEmail(ctx context.Context, q db.Q, email string) (*User, error) {
	return scan(q.QueryRowContext(ctx, "SELECT "+cols+" FROM users WHERE email = ?", email))
}

// GetByHandle loads a user and their credentials for a WebAuthn ceremony.
func GetByHandle(ctx context.Context, q db.Q, handle []byte) (*User, error) {
	u, err := scan(q.QueryRowContext(ctx, "SELECT "+cols+" FROM users WHERE webauthn_handle = ?", handle))
	if err != nil {
		return nil, err
	}
	return u, u.LoadCredentials(ctx, q)
}

func (u *User) LoadCredentials(ctx context.Context, q db.Q) error {
	rows, err := q.QueryContext(ctx, "SELECT credential_json FROM passkeys WHERE user_id = ?", u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	u.creds = nil
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return err
		}
		var c webauthn.Credential
		if err := json.Unmarshal(b, &c); err != nil {
			return err
		}
		u.creds = append(u.creds, c)
	}
	return rows.Err()
}

func List(ctx context.Context, q db.Q) ([]*User, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+cols+" FROM users WHERE status != 'removed' ORDER BY name, email")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func CountOwners(ctx context.Context, q db.Q) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE role = 'owner' AND status = 'active'").Scan(&n)
	return n, err
}

// Create inserts a person who is part-way through setup. handle is the
// random WebAuthn user handle chosen when registration began.
func Create(ctx context.Context, q db.Q, id, email, name, role string, handle []byte, now time.Time) (*User, error) {
	u := &User{ID: id, Email: email, Name: name, Role: role, Status: StatusSetup, Handle: handle, Created: db.Unix(now)}
	_, err := q.ExecContext(ctx, `INSERT INTO users (id, email, name, role, status, webauthn_handle, created_at) VALUES (?,?,?,?,?,?,?)`,
		u.ID, u.Email, u.Name, u.Role, u.Status, u.Handle, u.Created)
	return u, err
}

// Draft is an unsaved user used only to start a registration ceremony.
func Draft(email, name string) *User {
	return &User{Email: email, Name: name, Handle: ids.Token(32)}
}

func SetStatus(ctx context.Context, q db.Q, id, status string) error {
	_, err := q.ExecContext(ctx, "UPDATE users SET status = ? WHERE id = ?", status, id)
	return err
}

func SetRole(ctx context.Context, q db.Q, id, role string) error {
	_, err := q.ExecContext(ctx, "UPDATE users SET role = ? WHERE id = ?", role, id)
	return err
}

func Seen(ctx context.Context, q db.Q, id, network string, now time.Time) error {
	_, err := q.ExecContext(ctx, "UPDATE users SET last_seen_at = ?, last_network = ? WHERE id = ?", db.Unix(now), network, id)
	return err
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
