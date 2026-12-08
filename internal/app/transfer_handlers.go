package app

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"steelpass/internal/approvals"
	"steelpass/internal/db"
	"steelpass/internal/ids"
	"steelpass/internal/trust"
	"steelpass/internal/users"
)

// Ownership transfer (decision A8): an owner proposes root n+1 that replaces
// them with an admin; another owner approves (second signature); the admin
// accepts with their own passkey and signature; then the roles change.
const transferTTL = 48 * time.Hour

func (a *App) transferRoutes(mux *http.ServeMux) {
	m := ListenerMgmt
	mux.HandleFunc("POST /api/owner/transfer", a.auth(m, ownerRole, a.requestTransfer))
	mux.HandleFunc("GET /api/transfer", a.auth(m, adminRole, a.getTransfer))
	mux.HandleFunc("POST /api/transfer/{id}/accept", a.auth(m, adminRole, a.acceptTransfer))
	mux.HandleFunc("POST /api/transfer/{id}/cancel", a.auth(m, adminRole, a.cancelTransfer))
}

// transferShape checks a proposed root replaces `from` with `to` and changes nothing else.
func transferShape(ctx context.Context, q db.Q, r *trust.Root, h *head, from, to string) error {
	var pk []byte
	if err := q.QueryRowContext(ctx, "SELECT sign_pk FROM user_keys WHERE user_id = ?", to).Scan(&pk); err != nil {
		return errBadRoot
	}
	want := withOwner(withoutOwner(h.root.Owners, from), trust.Owner{UserID: to, SignPK: pk})
	if !sameOwners(r.Owners, want) || !trust.Equal(r.RecoveryPK, h.root.RecoveryPK) {
		return errBadRoot
	}
	return nil
}

func (a *App) requestTransfer(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		UserID    string        `json:"userId"`
		Statement []byte        `json:"statement"`
		Signature []byte        `json:"signature"`
		Reason    string        `json:"reason"`
		Passkey   *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u, err := users.Get(ctx, a.DB, in.UserID)
	if err != nil || u.Role != users.RoleAdmin || u.Status != users.StatusActive {
		return fail(http.StatusBadRequest, "transfer_target")
	}
	root, h, err := nextRoot(ctx, a.DB, in.Statement)
	if err != nil {
		return err
	}
	if err := transferShape(ctx, a.DB, root, h, c.User.ID, u.ID); err != nil {
		return err
	}
	if !ownerSigned(h, c.User.ID, in.Statement, in.Signature) {
		return errBadRoot
	}
	if err := a.requireAction(r, c, in.Passkey, "request.transfer", map[string]string{"userId": u.ID}); err != nil {
		return err
	}
	return a.newRequestWithRoot(w, r, c, approvals.KindTransfer, map[string]string{"userId": u.ID, "requesterSig": b64(in.Signature)}, in.Statement, in.Reason)
}

// executeTransfer runs when another owner approves: the record now has two
// owner signatures and waits for the new owner's acceptance.
func (a *App) executeTransfer(ctx context.Context, tx *sql.Tx, r *http.Request, c *reqCtx, req *approvals.Request, approverSig []byte) error {
	root, h, err := nextRoot(ctx, tx, req.NewRoot)
	if err != nil {
		return errConflict // the record changed since the request
	}
	if err := transferShape(ctx, tx, root, h, req.RequestedBy, req.Params["userId"]); err != nil {
		return err
	}
	reqSig := unb64(req.Params["requesterSig"])
	if !ownerSigned(h, req.RequestedBy, req.NewRoot, reqSig) {
		return errBadRoot
	}
	now := a.Now()
	if err := insertRoot(ctx, tx, root.Seq, req.NewRoot, map[string][]byte{req.RequestedBy: reqSig, c.User.ID: approverSig}, false, db.Unix(now)); err != nil {
		return err
	}
	id := ids.New()
	if _, err := tx.ExecContext(ctx, `INSERT INTO transfers (id, approval_id, from_user, to_user, root_seq, sent_at, expires_at, status)
		VALUES (?,?,?,?,?,?,?, 'pending')`, id, req.ID, req.RequestedBy, req.Params["userId"], root.Seq, db.Unix(now), db.Unix(now.Add(transferTTL))); err != nil {
		return err
	}
	return a.record(ctx, tx, r, c, "transfer.request", "user", req.Params["userId"], map[string]string{"transfer": id, "approval": req.ID})
}

type transferRow struct {
	ID        string `json:"id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Statement []byte `json:"statement"`
	SentAt    int64  `json:"sentAt"`
	ExpiresAt int64  `json:"expiresAt"`
	Status    string `json:"status"`
}

func pendingTransfer(ctx context.Context, q db.Q, now int64) (*transferRow, error) {
	var t transferRow
	err := q.QueryRowContext(ctx, `SELECT t.id, t.from_user, t.to_user, r.statement, t.sent_at, t.expires_at, t.status
		FROM transfers t JOIN roots r ON r.seq = t.root_seq AND r.complete = 0
		WHERE t.status = 'pending' AND t.expires_at > ? ORDER BY t.sent_at DESC LIMIT 1`, now).
		Scan(&t.ID, &t.From, &t.To, &t.Statement, &t.SentAt, &t.ExpiresAt, &t.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &t, err
}

// getTransfer shows a pending transfer to the two people it concerns and to owners.
func (a *App) getTransfer(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	t, err := pendingTransfer(r.Context(), a.DB, db.Unix(a.Now()))
	if err != nil {
		return err
	}
	if t != nil && c.User.Role != users.RoleOwner && t.To != c.User.ID {
		t = nil
	}
	return ok(w, map[string]any{"transfer": t})
}

func (a *App) acceptTransfer(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Signature []byte        `json:"signature"`
		Passkey   *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	ctx, now := r.Context(), a.Now()
	t, err := pendingTransfer(ctx, a.DB, db.Unix(now))
	if err != nil {
		return err
	}
	if t == nil || t.ID != r.PathValue("id") || t.To != c.User.ID {
		return errNotFound
	}
	pk, err := signPK(ctx, a.DB, c.User.ID)
	if err != nil {
		return err
	}
	if !trust.Verify(pk, t.Statement, in.Signature) {
		return errBadRoot
	}
	if err := a.requireAction(r, c, in.Passkey, "transfer.accept", map[string]string{"id": t.ID}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		root, _, err := nextRoot(ctx, tx, t.Statement)
		if err != nil {
			return errConflict
		}
		var sigsJSON string
		if err := tx.QueryRowContext(ctx, "SELECT signatures FROM roots WHERE seq = ? AND complete = 0", root.Seq).Scan(&sigsJSON); err != nil {
			return errConflict
		}
		sigs := map[string][]byte{}
		if err := jsonUnmarshal(sigsJSON, &sigs); err != nil {
			return err
		}
		sigs[c.User.ID] = in.Signature
		j, err := jsonMarshal(sigs)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE roots SET signatures = ?, complete = 1 WHERE seq = ?", j, root.Seq); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE transfers SET status = 'accepted' WHERE id = ?", t.ID); err != nil {
			return err
		}
		if err := users.SetRole(ctx, tx, t.To, users.RoleOwner); err != nil {
			return err
		}
		if err := users.SetRole(ctx, tx, t.From, users.RoleAdmin); err != nil {
			return err
		}
		if err := a.record(ctx, tx, r, c, "transfer.accept", "user", t.From, map[string]string{"transfer": t.ID}); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "root.update", "root", strconv.FormatUint(root.Seq, 10), map[string]string{"kind": "transfer"})
	}, w)
}

func (a *App) cancelTransfer(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in proofIn
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	ctx := r.Context()
	t, err := pendingTransfer(ctx, a.DB, db.Unix(a.Now()))
	if err != nil {
		return err
	}
	// The requester, the other owners, or the person it was offered to may cancel.
	if t == nil || t.ID != r.PathValue("id") || (c.User.Role != users.RoleOwner && t.To != c.User.ID) {
		return errNotFound
	}
	if err := a.requireAction(r, c, in.Passkey, "transfer.cancel", map[string]string{"id": t.ID}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		if err := dropTransfer(ctx, tx, t.ID, "cancelled"); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "transfer.cancel", "user", t.To, map[string]string{"transfer": t.ID})
	}, w)
}

// dropTransfer ends a pending transfer and removes its unfinished record.
func dropTransfer(ctx context.Context, tx *sql.Tx, id, status string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM roots WHERE complete = 0 AND seq = (SELECT root_seq FROM transfers WHERE id = ?)", id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE transfers SET status = ? WHERE id = ?", status, id)
	return err
}

// expireTransfers runs from housekeeping.
func expireTransfers(ctx context.Context, tx *sql.Tx, now int64) ([]string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id FROM transfers WHERE status = 'pending' AND expires_at <= ?", now)
	if err != nil {
		return nil, err
	}
	var due []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		due = append(due, id)
	}
	_ = rows.Close()
	for _, id := range due {
		if err := dropTransfer(ctx, tx, id, "expired"); err != nil {
			return nil, err
		}
	}
	return due, rows.Err()
}
