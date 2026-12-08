package app

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"steelpass/internal/db"
	"steelpass/internal/ids"
	"steelpass/internal/sessions"
	"steelpass/internal/trust"
	"steelpass/internal/users"
)

// Vault routes move ciphertext only. Sharing and rotation: share_handlers.go.
func (a *App) vaultRoutes(mux *http.ServeMux) {
	p := ListenerPublic
	mux.HandleFunc("GET /api/folders", a.auth(p, anyRole, a.listFolders))
	mux.HandleFunc("POST /api/folders", a.auth(p, anyRole, a.createFolder))
	mux.HandleFunc("GET /api/folders/{id}/entries", a.auth(p, anyRole, a.listEntries))
	mux.HandleFunc("PUT /api/folders/{id}/entries/{eid}", a.auth(p, anyRole, a.putEntry))
	mux.HandleFunc("DELETE /api/folders/{id}/entries/{eid}", a.auth(p, anyRole, a.deleteEntry))
	mux.HandleFunc("GET /api/folders/{id}/entries/{eid}/secret", a.auth(p, anyRole, a.getSecret))
}

// memberRole returns the caller's role in a folder. Folders you aren't in
// look exactly like folders that don't exist.
func memberRole(ctx context.Context, q db.Q, folderID, userID string) (string, error) {
	var role string
	err := q.QueryRowContext(ctx, "SELECT role FROM folder_members WHERE folder_id = ? AND user_id = ?", folderID, userID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errNotFound
	}
	return role, err
}

type folderRow struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	OwnerID    string `json:"ownerId"`
	CreatorID  string `json:"creatorId"`
	Role       string `json:"role"`
	KeyVersion int64  `json:"keyVersion"`
	Revision   int64  `json:"revision"`
	Pending    bool   `json:"rotationPending"`
	Created    int64  `json:"createdAt"`
	LastActive int64  `json:"lastActivityAt"`
	GenesisSig []byte `json:"genesisSig"`
	Members    int    `json:"members"`
	Entries    int    `json:"passwords"`
	Sealed     []byte `json:"sealed"`
	WrappedBy  string `json:"wrappedBy"`
	WrapSig    []byte `json:"wrapSig"`
}

func (a *App) listFolders(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	rows, err := a.DB.QueryContext(r.Context(), `SELECT f.id, f.name, f.owner_id, f.creator_id, m.role, f.key_version, f.revision, f.rotation_pending,
		f.created_at, f.last_activity_at, f.genesis_sig,
		(SELECT count(*) FROM folder_members x WHERE x.folder_id = f.id), (SELECT count(*) FROM entries e WHERE e.folder_id = f.id),
		k.sealed, k.wrapped_by, k.wrap_sig
		FROM folders f JOIN folder_members m ON m.folder_id = f.id AND m.user_id = ?
		LEFT JOIN wrapped_keys k ON k.folder_id = f.id AND k.user_id = m.user_id AND k.key_version = f.key_version
		ORDER BY f.name`, c.User.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []folderRow{}
	for rows.Next() {
		var f folderRow
		var by sql.NullString
		if err := rows.Scan(&f.ID, &f.Name, &f.OwnerID, &f.CreatorID, &f.Role, &f.KeyVersion, &f.Revision, &f.Pending, &f.Created, &f.LastActive,
			&f.GenesisSig, &f.Members, &f.Entries, &f.Sealed, &by, &f.WrapSig); err != nil {
			return err
		}
		f.WrappedBy = by.String
		out = append(out, f)
	}
	return ok(w, map[string]any{"folders": out})
}

func (a *App) createFolder(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		GenesisSig []byte `json:"genesisSig"`
		Sealed     []byte `json:"sealed"`
		WrapSig    []byte `json:"wrapSig"`
	}
	if err := decode(w, r, 16<<10, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if !ids.Valid(in.ID) || len(in.Name) < 2 || len(in.Name) > 40 || len(in.GenesisSig) != 64 || len(in.Sealed) != 80 || len(in.WrapSig) != 64 {
		return errBadRequest
	}
	ctx, now := r.Context(), a.Now()
	return a.tx(r, func(tx *sql.Tx) error {
		pk, err := signPK(ctx, tx, c.User.ID)
		if err != nil {
			return err
		}
		if !trust.Verify(pk, trust.GenesisMessage(in.ID, c.User.ID), in.GenesisSig) ||
			!trust.Verify(pk, trust.WrapMessage(in.ID, 1, c.User.ID, in.Sealed), in.WrapSig) {
			return fail(http.StatusBadRequest, "signature_invalid")
		}
		var dup int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM folders WHERE owner_id = ? AND lower(name) = lower(?)", c.User.ID, in.Name).Scan(&dup); err != nil {
			return err
		}
		if dup > 0 {
			return fail(http.StatusConflict, "folder_duplicate")
		}
		t := db.Unix(now)
		if _, err := tx.ExecContext(ctx, `INSERT INTO folders (id, name, owner_id, creator_id, created_at, last_activity_at, genesis_sig)
			VALUES (?,?,?,?,?,?,?)`, in.ID, in.Name, c.User.ID, c.User.ID, t, t, in.GenesisSig); err != nil {
			return errConflict
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO folder_members (folder_id, user_id, role, added_at) VALUES (?,?,'owner',?)", in.ID, c.User.ID, t); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO wrapped_keys (folder_id, user_id, key_version, sealed, wrapped_by, wrap_sig)
			VALUES (?,?,1,?,?,?)`, in.ID, c.User.ID, in.Sealed, c.User.ID, in.WrapSig); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "folder.create", "folder", in.ID, nil)
	}, w)
}

func (a *App) listEntries(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx, fid := r.Context(), r.PathValue("id")
	if _, err := memberRole(ctx, a.DB, fid, c.User.ID); err != nil {
		return err
	}
	rows, err := a.DB.QueryContext(ctx, `SELECT id, key_version, revision, summary_ct, updated_at, updated_by FROM entries
		WHERE folder_id = ? ORDER BY updated_at DESC`, fid)
	if err != nil {
		return err
	}
	defer rows.Close()
	type entry struct {
		ID         string `json:"id"`
		KeyVersion int64  `json:"keyVersion"`
		Revision   int64  `json:"revision"`
		Summary    []byte `json:"summary"`
		Updated    int64  `json:"updatedAt"`
		UpdatedBy  string `json:"updatedBy"`
	}
	out := []entry{}
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.ID, &e.KeyVersion, &e.Revision, &e.Summary, &e.Updated, &e.UpdatedBy); err != nil {
			return err
		}
		out = append(out, e)
	}
	return ok(w, map[string]any{"entries": out})
}

// Ciphertext is version(1) ‖ nonce(24) ‖ AEAD(padded JSON, 64-byte blocks) ‖ tag(16).
func validCiphertext(b []byte, max int) bool {
	return len(b) >= 1+24+64+16 && len(b) <= max && b[0] == 0x01 && (len(b)-1-24-16)%64 == 0
}

// writableFolder checks the caller may change entries in this folder now.
func writableFolder(ctx context.Context, tx *sql.Tx, fid, userID string, keyVersion int64) error {
	role, err := memberRole(ctx, tx, fid, userID)
	if err != nil {
		return err
	}
	if role == "viewer" {
		return errForbidden
	}
	var current int64
	var pending int
	if err := tx.QueryRowContext(ctx, "SELECT key_version, rotation_pending FROM folders WHERE id = ?", fid).Scan(&current, &pending); err != nil {
		return err
	}
	if pending == 1 {
		return fail(http.StatusConflict, "rotation_pending")
	}
	if keyVersion != current {
		return fail(http.StatusConflict, "stale_key_version")
	}
	return nil
}

func (a *App) putEntry(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		KeyVersion       int64  `json:"keyVersion"`
		ExpectedRevision int64  `json:"expectedRevision"`
		Summary          []byte `json:"summary"`
		Secret           []byte `json:"secret"`
	}
	if err := decode(w, r, 160<<10, &in); err != nil {
		return err
	}
	fid, eid := r.PathValue("id"), r.PathValue("eid")
	if !ids.Valid(eid) || !validCiphertext(in.Summary, 16<<10) || !validCiphertext(in.Secret, 64<<10) {
		return errBadRequest
	}
	ctx, now := r.Context(), a.Now()
	return a.tx(r, func(tx *sql.Tx) error {
		if err := writableFolder(ctx, tx, fid, c.User.ID, in.KeyVersion); err != nil {
			return err
		}
		t := db.Unix(now)
		action := "entry.create"
		if in.ExpectedRevision == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO entries (id, folder_id, key_version, revision, summary_ct, secret_ct, updated_at, updated_by)
				VALUES (?,?,?,1,?,?,?,?)`, eid, fid, in.KeyVersion, in.Summary, in.Secret, t, c.User.ID); err != nil {
				return errConflict
			}
		} else {
			res, err := tx.ExecContext(ctx, `UPDATE entries SET summary_ct = ?, secret_ct = ?, key_version = ?, revision = revision + 1,
				updated_at = ?, updated_by = ? WHERE id = ? AND folder_id = ? AND revision = ?`,
				in.Summary, in.Secret, in.KeyVersion, t, c.User.ID, eid, fid, in.ExpectedRevision)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errConflict
			}
			action = "entry.edit"
		}
		if _, err := tx.ExecContext(ctx, "UPDATE folders SET revision = revision + 1, last_activity_at = ? WHERE id = ?", t, fid); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, action, "entry", eid, map[string]string{"folder": fid})
	}, w)
}

func (a *App) deleteEntry(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	fid, eid := r.PathValue("id"), r.PathValue("eid")
	ctx := r.Context()
	return a.tx(r, func(tx *sql.Tx) error {
		var kv int64
		if err := tx.QueryRowContext(ctx, "SELECT key_version FROM folders WHERE id = ?", fid).Scan(&kv); err != nil {
			return errNotFound
		}
		if err := writableFolder(ctx, tx, fid, c.User.ID, kv); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, "DELETE FROM entries WHERE id = ? AND folder_id = ?", eid, fid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errNotFound
		}
		if _, err := tx.ExecContext(ctx, "UPDATE folders SET revision = revision + 1, last_activity_at = ? WHERE id = ?", db.Unix(a.Now()), fid); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "entry.delete", "entry", eid, map[string]string{"folder": fid})
	}, w)
}

// getSecret releases the password-and-notes ciphertext only within 5
// minutes of a passkey check, and logs each release (decision A3).
func (a *App) getSecret(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	purpose := r.URL.Query().Get("purpose")
	if purpose != "reveal" && purpose != "copy" {
		return errBadRequest
	}
	ctx, fid, eid := r.Context(), r.PathValue("id"), r.PathValue("eid")
	if _, err := memberRole(ctx, a.DB, fid, c.User.ID); err != nil {
		return err
	}
	if !c.Sess.RecentStepUp(a.Now(), stepUpWindow) {
		return errStepUp
	}
	var secret []byte
	var kv int64
	if err := a.DB.QueryRowContext(ctx, "SELECT secret_ct, key_version FROM entries WHERE id = ? AND folder_id = ?", eid, fid).Scan(&secret, &kv); err != nil {
		return errNotFound
	}
	if err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		return a.record(ctx, tx, r, c, "entry."+purpose, "entry", eid, map[string]string{"folder": fid})
	}); err != nil {
		return err
	}
	return ok(w, map[string]any{"secret": secret, "keyVersion": kv})
}

// removeUserTx ends a person's access (docs/protocol.md §5.9, decision P2).
// It returns the folders that now wait for a remaining member to rotate.
func removeUserTx(r *http.Request, tx *sql.Tx, userID string, now time.Time) ([]string, error) {
	ctx, t := r.Context(), db.Unix(now)
	if err := users.SetStatus(ctx, tx, userID, users.StatusRemoved); err != nil {
		return nil, err
	}
	if _, err := sessions.RevokeUser(ctx, tx, userID, now, ""); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM passkeys WHERE user_id = ?", userID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM user_keys WHERE user_id = ?", userID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", t, userID); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT m.folder_id, m.role, (SELECT count(*) FROM folder_members x WHERE x.folder_id = m.folder_id)
		FROM folder_members m WHERE m.user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	type membership struct {
		folder, role string
		members      int
	}
	var ms []membership
	for rows.Next() {
		var m membership
		if err := rows.Scan(&m.folder, &m.role, &m.members); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ms = append(ms, m)
	}
	_ = rows.Close()
	var pending []string
	for _, m := range ms {
		if m.members == 1 { // nobody else can open it: delete it with its entries
			if _, err := tx.ExecContext(ctx, "DELETE FROM folders WHERE id = ?", m.folder); err != nil {
				return nil, err
			}
			continue
		}
		if m.role == "owner" {
			if err := handOver(ctx, tx, m.folder, userID); err != nil {
				return nil, err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM wrapped_keys WHERE folder_id = ? AND user_id = ?", m.folder, userID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM folder_members WHERE folder_id = ? AND user_id = ?", m.folder, userID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE folders SET rotation_pending = 1, last_activity_at = ? WHERE id = ?", t, m.folder); err != nil {
			return nil, err
		}
		pending = append(pending, m.folder)
	}
	return pending, nil
}

// handOver gives a folder to its longest-standing editor, else viewer (P2).
func handOver(ctx context.Context, tx *sql.Tx, folderID, leaving string) error {
	var next string
	err := tx.QueryRowContext(ctx, `SELECT user_id FROM folder_members WHERE folder_id = ? AND user_id != ?
		ORDER BY CASE role WHEN 'editor' THEN 0 ELSE 1 END, added_at LIMIT 1`, folderID, leaving).Scan(&next)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE folder_members SET role = 'owner' WHERE folder_id = ? AND user_id = ?", folderID, next); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE folders SET owner_id = ? WHERE id = ?", next, folderID)
	return err
}
