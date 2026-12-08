package users

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"steelpass/internal/db"
	"steelpass/internal/ids"
)

var ErrPasskeyMinimum = errors.New("two passkeys are required")

type Passkey struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Created  int64  `json:"addedAt"`
	LastUsed int64  `json:"lastUsedAt"`
}

func AddPasskey(ctx context.Context, q db.Q, userID, name, kind string, c *webauthn.Credential, now time.Time) (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	if kind != "platform" && kind != "security-key" && kind != "phone" {
		kind = "security-key"
	}
	id := ids.New()
	_, err = q.ExecContext(ctx, `INSERT INTO passkeys (id, user_id, credential_id, credential_json, name, kind, created_at)
		VALUES (?,?,?,?,?,?,?)`, id, userID, c.ID, b, name, kind, db.Unix(now))
	return id, err
}

// UpdateCredential stores the new sign counter and flags after a login.
func UpdateCredential(ctx context.Context, q db.Q, c *webauthn.Credential, now time.Time) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, "UPDATE passkeys SET credential_json = ?, last_used_at = ? WHERE credential_id = ?", b, db.Unix(now), c.ID)
	return err
}

func CountPasskeys(ctx context.Context, q db.Q, userID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, "SELECT count(*) FROM passkeys WHERE user_id = ?", userID).Scan(&n)
	return n, err
}

func ListPasskeys(ctx context.Context, q db.Q, userID string) ([]Passkey, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, name, kind, created_at, COALESCE(last_used_at, 0) FROM passkeys
		WHERE user_id = ? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &p.Created, &p.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RemovePasskey refuses to go below the policy minimum (decision A7).
func RemovePasskey(ctx context.Context, q db.Q, userID, passkeyID string, minimum int) error {
	n, err := CountPasskeys(ctx, q, userID)
	if err != nil {
		return err
	}
	if n <= minimum {
		return ErrPasskeyMinimum
	}
	r, err := q.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ? AND user_id = ?", passkeyID, userID)
	if err != nil {
		return err
	}
	if k, _ := r.RowsAffected(); k == 0 {
		return ErrNotFound
	}
	return nil
}

func RenamePasskey(ctx context.Context, q db.Q, userID, passkeyID, name string) error {
	r, err := q.ExecContext(ctx, "UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?", name, passkeyID, userID)
	if err != nil {
		return err
	}
	if k, _ := r.RowsAffected(); k == 0 {
		return ErrNotFound
	}
	return nil
}
