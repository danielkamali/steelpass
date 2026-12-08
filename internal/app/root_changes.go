package app

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"steelpass/internal/db"
	"steelpass/internal/trust"
)

// Changes to the organization record (root statements, docs/protocol.md §4).
// A proposal is root n+1: it must point at the current head, and every change
// except recovery needs signatures from two owners of the head.

var (
	errRootPending = fail(http.StatusConflict, "root_change_pending")
	errBadRoot     = fail(http.StatusBadRequest, "statement_invalid")
)

type head struct {
	root *trust.Root
	hash []byte
	seq  uint64
}

func loadHead(ctx context.Context, q db.Q) (*head, error) {
	var st []byte
	var seq uint64
	err := q.QueryRowContext(ctx, "SELECT seq, statement FROM roots WHERE complete = 1 ORDER BY seq DESC LIMIT 1").Scan(&seq, &st)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotReady
	}
	if err != nil {
		return nil, err
	}
	r, err := trust.ParseRoot(st)
	if err != nil {
		return nil, err
	}
	return &head{root: r, hash: trust.Hash(st), seq: seq}, nil
}

// rootChangePending: one change to the organization record at a time.
func rootChangePending(ctx context.Context, q db.Q, now int64) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM roots WHERE complete = 0)
		+ (SELECT count(*) FROM approvals WHERE status = 'pending' AND expires_at > ? AND new_root IS NOT NULL)`, now).Scan(&n)
	return n > 0, err
}

// nextRoot parses a proposal and checks it follows the current head.
func nextRoot(ctx context.Context, q db.Q, statement []byte) (*trust.Root, *head, error) {
	h, err := loadHead(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	r, err := trust.ParseRoot(statement)
	if err != nil || r.Seq != h.seq+1 || !trust.Equal(r.Prev, h.hash) {
		return nil, nil, errBadRoot
	}
	return r, h, nil
}

// ownerSigned checks that userID is an owner of the head and signed statement.
func ownerSigned(h *head, userID string, statement, sig []byte) bool {
	o := h.root.Owner(userID)
	return o != nil && trust.Verify(o.SignPK, statement, sig)
}

// sameOwners reports whether two owner lists are identical.
func sameOwners(a, b []trust.Owner) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].UserID != b[i].UserID || !trust.Equal(a[i].SignPK, b[i].SignPK) {
			return false
		}
	}
	return true
}

// withOwner returns owners plus one more, sorted the way root statements are.
func withOwner(owners []trust.Owner, add trust.Owner) []trust.Owner {
	out := append([]trust.Owner(nil), owners...)
	out = append(out, add)
	for i := len(out) - 1; i > 0 && out[i].UserID < out[i-1].UserID; i-- {
		out[i], out[i-1] = out[i-1], out[i]
	}
	return out
}

func withoutOwner(owners []trust.Owner, id string) []trust.Owner {
	var out []trust.Owner
	for _, o := range owners {
		if o.UserID != id {
			out = append(out, o)
		}
	}
	return out
}

func insertRoot(ctx context.Context, tx *sql.Tx, seq uint64, statement []byte, sigs map[string][]byte, complete bool, now int64) error {
	j, err := json.Marshal(sigs) // []byte values encode as base64, like the rest of the API
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO roots (seq, statement, signatures, hash, complete, created_at) VALUES (?,?,?,?,?,?)",
		seq, statement, string(j), trust.Hash(statement), complete, now)
	return err
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}

func jsonMarshal(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }
