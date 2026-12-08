package app

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strings"

	"steelpass/internal/db"
	"steelpass/internal/ids"
	"steelpass/internal/trust"
	"steelpass/internal/users"
)

func (a *App) shareRoutes(mux *http.ServeMux) {
	p := ListenerPublic
	mux.HandleFunc("GET /api/folders/{id}/members", a.auth(p, anyRole, a.listMembers))
	mux.HandleFunc("PATCH /api/folders/{id}", a.auth(p, anyRole, a.renameFolder))
	mux.HandleFunc("POST /api/folders/{id}/members", a.auth(p, anyRole, a.shareFolder))
	mux.HandleFunc("PATCH /api/folders/{id}/members/{uid}", a.auth(p, anyRole, a.changeMemberRole))
	mux.HandleFunc("POST /api/folders/{id}/rotate", a.auth(p, anyRole, a.rotateFolder))
	mux.HandleFunc("GET /api/folders/{id}/rotation-input", a.auth(p, anyRole, a.rotationInput))
}

func (a *App) listMembers(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx, fid := r.Context(), r.PathValue("id")
	if _, err := memberRole(ctx, a.DB, fid, c.User.ID); err != nil {
		return err
	}
	rows, err := a.DB.QueryContext(ctx, "SELECT user_id, role, added_at FROM folder_members WHERE folder_id = ? ORDER BY added_at", fid)
	if err != nil {
		return err
	}
	defer rows.Close()
	type member struct {
		UserID string `json:"userId"`
		Role   string `json:"role"`
		Added  int64  `json:"addedAt"`
	}
	out := []member{}
	for rows.Next() {
		var m member
		if err := rows.Scan(&m.UserID, &m.Role, &m.Added); err != nil {
			return err
		}
		out = append(out, m)
	}
	return ok(w, map[string]any{"members": out})
}

type folderState struct {
	keyVersion, revision int64
	pending              bool
}

func loadFolder(ctx context.Context, q db.Q, fid string) (folderState, error) {
	var f folderState
	err := q.QueryRowContext(ctx, "SELECT key_version, revision, rotation_pending FROM folders WHERE id = ?", fid).Scan(&f.keyVersion, &f.revision, &f.pending)
	if err != nil {
		return f, errNotFound
	}
	return f, nil
}

// shareFolder adds a person with a key wrapped and signed by the folder
// owner (docs/protocol.md §5.7). The person must have an owner-signed
// directory entry, which is what the owner's device verified.
func (a *App) shareFolder(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		UserID     string `json:"userId"`
		Role       string `json:"role"`
		KeyVersion int64  `json:"keyVersion"`
		Sealed     []byte `json:"sealed"`
		WrapSig    []byte `json:"wrapSig"`
	}
	if err := decode(w, r, 8<<10, &in); err != nil {
		return err
	}
	if (in.Role != "editor" && in.Role != "viewer") || len(in.Sealed) != 80 {
		return errBadRequest
	}
	ctx, fid := r.Context(), r.PathValue("id")
	return a.tx(r, func(tx *sql.Tx) error {
		if role, err := memberRole(ctx, tx, fid, c.User.ID); err != nil {
			return err
		} else if role != "owner" {
			return errForbidden
		}
		f, err := loadFolder(ctx, tx, fid)
		if err != nil {
			return err
		}
		if f.pending {
			return fail(http.StatusConflict, "rotation_pending")
		}
		if in.KeyVersion != f.keyVersion {
			return fail(http.StatusConflict, "stale_key_version")
		}
		u, err := users.Get(ctx, tx, in.UserID)
		if err != nil || u.Status != users.StatusActive {
			return errNotFound
		}
		var signed int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM directory WHERE user_id = ? AND statement IS NOT NULL", u.ID).Scan(&signed); err != nil {
			return err
		}
		if signed == 0 {
			return fail(http.StatusConflict, "directory_unsigned")
		}
		pk, err := signPK(ctx, tx, c.User.ID)
		if err != nil {
			return err
		}
		if !trust.Verify(pk, trust.WrapMessage(fid, in.KeyVersion, u.ID, in.Sealed), in.WrapSig) {
			return fail(http.StatusBadRequest, "signature_invalid")
		}
		t := db.Unix(a.Now())
		if _, err := tx.ExecContext(ctx, "INSERT INTO folder_members (folder_id, user_id, role, added_at) VALUES (?,?,?,?)", fid, u.ID, in.Role, t); err != nil {
			return errConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO wrapped_keys (folder_id, user_id, key_version, sealed, wrapped_by, wrap_sig)
			VALUES (?,?,?,?,?,?)`, fid, u.ID, in.KeyVersion, in.Sealed, c.User.ID, in.WrapSig); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE folders SET last_activity_at = ? WHERE id = ?", t, fid); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "folder.share", "folder", fid, map[string]string{"to": u.ID, "role": in.Role})
	}, w)
}

func (a *App) changeMemberRole(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Role string `json:"role"`
	}
	if err := decode(w, r, 1<<10, &in); err != nil {
		return err
	}
	if in.Role != "editor" && in.Role != "viewer" {
		return errBadRequest
	}
	ctx, fid, uid := r.Context(), r.PathValue("id"), r.PathValue("uid")
	return a.tx(r, func(tx *sql.Tx) error {
		if role, err := memberRole(ctx, tx, fid, c.User.ID); err != nil {
			return err
		} else if role != "owner" {
			return errForbidden
		}
		res, err := tx.ExecContext(ctx, "UPDATE folder_members SET role = ? WHERE folder_id = ? AND user_id = ? AND role != 'owner'", in.Role, fid, uid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errNotFound
		}
		return a.record(ctx, tx, r, c, "folder.role", "folder", fid, map[string]string{"user": uid, "role": in.Role})
	}, w)
}

type rotateIn struct {
	FromVersion      int64    `json:"fromVersion"`
	ExpectedRevision int64    `json:"expectedRevision"`
	RemoveUserIDs    []string `json:"removeUserIds"`
	Entries          []struct {
		ID      string `json:"id"`
		Summary []byte `json:"summary"`
		Secret  []byte `json:"secret"`
	} `json:"entries"`
	Wraps []struct {
		UserID  string `json:"userId"`
		Sealed  []byte `json:"sealed"`
		WrapSig []byte `json:"wrapSig"`
	} `json:"wraps"`
}

// rotateFolder swaps in a whole re-encrypted folder at once (§5.8–5.9). The
// server accepts it only if it covers exactly the current entries and
// exactly the remaining members, at the current version and revision, with
// every wrap signed by the caller. Otherwise nothing changes.
func (a *App) rotateFolder(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in rotateIn
	if err := decode(w, r, 8<<20, &in); err != nil {
		return err
	}
	if !c.Sess.RecentStepUp(a.Now(), stepUpWindow) {
		return errStepUp // removing access and rotating keys is a sensitive action
	}
	ctx, fid := r.Context(), r.PathValue("id")
	newVersion := in.FromVersion + 1
	return a.tx(r, func(tx *sql.Tx) error {
		myRole, err := memberRole(ctx, tx, fid, c.User.ID)
		if err != nil {
			return err
		}
		if myRole == "viewer" || (len(in.RemoveUserIDs) > 0 && myRole != "owner") {
			return errForbidden
		}
		f, err := loadFolder(ctx, tx, fid)
		if err != nil {
			return err
		}
		if in.FromVersion != f.keyVersion || in.ExpectedRevision != f.revision {
			return fail(http.StatusConflict, "folder_changed")
		}
		members, err := folderMembers(ctx, tx, fid)
		if err != nil {
			return err
		}
		for _, id := range in.RemoveUserIDs {
			role, isMember := members[id]
			if !isMember || role == "owner" {
				return errBadRequest
			}
			delete(members, id)
		}
		if err := sameEntrySet(ctx, tx, fid, &in); err != nil {
			return err
		}
		pk, err := signPK(ctx, tx, c.User.ID)
		if err != nil {
			return err
		}
		if len(in.Wraps) != len(members) {
			return fail(http.StatusBadRequest, "wraps_mismatch")
		}
		seen := map[string]bool{}
		for _, wr := range in.Wraps {
			if _, ok := members[wr.UserID]; !ok || seen[wr.UserID] || len(wr.Sealed) != 80 {
				return fail(http.StatusBadRequest, "wraps_mismatch")
			}
			seen[wr.UserID] = true
			if !trust.Verify(pk, trust.WrapMessage(fid, newVersion, wr.UserID, wr.Sealed), wr.WrapSig) {
				return fail(http.StatusBadRequest, "signature_invalid")
			}
		}
		return a.applyRotation(ctx, tx, r, c, fid, newVersion, &in)
	}, w)
}

func folderMembers(ctx context.Context, tx *sql.Tx, fid string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT user_id, role FROM folder_members WHERE folder_id = ?", fid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, role string
		if err := rows.Scan(&id, &role); err != nil {
			return nil, err
		}
		out[id] = role
	}
	return out, rows.Err()
}

func sameEntrySet(ctx context.Context, tx *sql.Tx, fid string, in *rotateIn) error {
	rows, err := tx.QueryContext(ctx, "SELECT id FROM entries WHERE folder_id = ? ORDER BY id", fid)
	if err != nil {
		return err
	}
	var current []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		current = append(current, id)
	}
	_ = rows.Close()
	var given []string
	for _, e := range in.Entries {
		if !ids.Valid(e.ID) || !validCiphertext(e.Summary, 16<<10) || !validCiphertext(e.Secret, 64<<10) {
			return errBadRequest
		}
		given = append(given, e.ID)
	}
	slices.Sort(given)
	if !slices.Equal(current, given) {
		return fail(http.StatusConflict, "entries_mismatch")
	}
	return rows.Err()
}

func (a *App) applyRotation(ctx context.Context, tx *sql.Tx, r *http.Request, c *reqCtx, fid string, newVersion int64, in *rotateIn) error {
	t := db.Unix(a.Now())
	for _, id := range in.RemoveUserIDs {
		if _, err := tx.ExecContext(ctx, "DELETE FROM folder_members WHERE folder_id = ? AND user_id = ?", fid, id); err != nil {
			return err
		}
		if err := a.record(ctx, tx, r, c, "folder.revoke", "folder", fid, map[string]string{"user": id}); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM wrapped_keys WHERE folder_id = ?", fid); err != nil {
		return err
	}
	for _, wr := range in.Wraps {
		if _, err := tx.ExecContext(ctx, `INSERT INTO wrapped_keys (folder_id, user_id, key_version, sealed, wrapped_by, wrap_sig)
			VALUES (?,?,?,?,?,?)`, fid, wr.UserID, newVersion, wr.Sealed, c.User.ID, wr.WrapSig); err != nil {
			return err
		}
	}
	for _, e := range in.Entries {
		if _, err := tx.ExecContext(ctx, `UPDATE entries SET summary_ct = ?, secret_ct = ?, key_version = ?, revision = revision + 1
			WHERE id = ? AND folder_id = ?`, e.Summary, e.Secret, newVersion, e.ID, fid); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE folders SET key_version = ?, revision = revision + 1, rotation_pending = 0,
		last_activity_at = ? WHERE id = ?`, newVersion, t, fid); err != nil {
		return err
	}
	return a.record(ctx, tx, r, c, "folder.rotate", "folder", fid, map[string]string{"keyVersion": itoa(int(newVersion)),
		"entries": itoa(len(in.Entries)), "removed": itoa(len(in.RemoveUserIDs))})
}

// rotationInput returns every entry with both ciphertext parts, for the
// device that re-encrypts the folder. Owners and editors only, after a
// recent passkey check; logged once instead of once per entry.
func (a *App) rotationInput(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx, fid := r.Context(), r.PathValue("id")
	role, err := memberRole(ctx, a.DB, fid, c.User.ID)
	if err != nil {
		return err
	}
	if role == "viewer" {
		return errForbidden
	}
	if !c.Sess.RecentStepUp(a.Now(), stepUpWindow) {
		return errStepUp
	}
	f, err := loadFolder(ctx, a.DB, fid)
	if err != nil {
		return err
	}
	rows, err := a.DB.QueryContext(ctx, "SELECT id, key_version, summary_ct, secret_ct FROM entries WHERE folder_id = ? ORDER BY id", fid)
	if err != nil {
		return err
	}
	defer rows.Close()
	type entry struct {
		ID         string `json:"id"`
		KeyVersion int64  `json:"keyVersion"`
		Summary    []byte `json:"summary"`
		Secret     []byte `json:"secret"`
	}
	out := []entry{}
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.ID, &e.KeyVersion, &e.Summary, &e.Secret); err != nil {
			return err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		return a.record(ctx, tx, r, c, "folder.rotate_prepare", "folder", fid, map[string]string{"entries": itoa(len(out))})
	}); err != nil {
		return err
	}
	return ok(w, map[string]any{"keyVersion": f.keyVersion, "revision": f.revision, "entries": out})
}

func (a *App) renameFolder(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(w, r, 1<<10, &in); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if len(name) < 2 || len(name) > 40 {
		return fail(http.StatusBadRequest, "folder_name")
	}
	ctx, fid := r.Context(), r.PathValue("id")
	return a.tx(r, func(tx *sql.Tx) error {
		if role, err := memberRole(ctx, tx, fid, c.User.ID); err != nil {
			return err
		} else if role != "owner" {
			return errForbidden
		}
		var dup int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM folders WHERE owner_id = ? AND lower(name) = lower(?) AND id != ?", c.User.ID, name, fid).Scan(&dup); err != nil {
			return err
		}
		if dup > 0 {
			return fail(http.StatusConflict, "folder_duplicate")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE folders SET name = ?, last_activity_at = ? WHERE id = ?", name, db.Unix(a.Now()), fid); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "folder.rename", "folder", fid, nil)
	}, w)
}
