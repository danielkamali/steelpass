package app

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"steelpass/internal/approvals"
	"steelpass/internal/audit"
	"steelpass/internal/db"
	"steelpass/internal/devices"
	"steelpass/internal/invites"
	"steelpass/internal/sessions"
	"steelpass/internal/users"
)

// Management routes for admins and owners. None of them can return entry
// ciphertext, let alone plaintext.
func (a *App) adminRoutes(mux *http.ServeMux) {
	m := ListenerMgmt
	mux.HandleFunc("GET /api/admin/users", a.auth(m, adminRole, a.adminUsers))
	mux.HandleFunc("GET /api/admin/users/{id}", a.auth(m, adminRole, a.adminUser))
	mux.HandleFunc("POST /api/admin/users/{id}/suspend", a.auth(m, adminRole, a.suspendUser))
	mux.HandleFunc("POST /api/admin/users/{id}/force-signout", a.auth(m, adminRole, a.forceSignout))
	mux.HandleFunc("POST /api/admin/users/{id}/remove", a.auth(m, adminRole, a.removeUser))
	mux.HandleFunc("POST /api/admin/users/{id}/revoke-devices", a.auth(m, adminRole, a.requestRevokeDevices))
	mux.HandleFunc("GET /api/admin/invites", a.auth(m, adminRole, a.listInvites))
	mux.HandleFunc("POST /api/admin/invites", a.auth(m, adminRole, a.createInvite))
	mux.HandleFunc("POST /api/admin/invites/{id}/revoke", a.auth(m, adminRole, a.revokeInvite))
	mux.HandleFunc("GET /api/admin/devices", a.auth(m, adminRole, a.listDevices))
	mux.HandleFunc("POST /api/admin/devices", a.auth(m, adminRole, a.enrollDevice))
	mux.HandleFunc("POST /api/admin/devices/{id}/revoke", a.auth(m, adminRole, a.revokeDevice))
	mux.HandleFunc("GET /api/admin/folders", a.auth(m, adminRole, a.adminFolders))
	mux.HandleFunc("GET /api/admin/audit", a.auth(m, adminRole, a.auditList))
	mux.HandleFunc("POST /api/admin/audit/verify", a.auth(m, adminRole, a.auditVerify))
	mux.HandleFunc("GET /api/admin/audit/export", a.auth(m, adminRole, a.auditExport))
}

type personRow struct {
	*users.User
	Passkeys int  `json:"passkeys"`
	Devices  int  `json:"devices"`
	Locked   bool `json:"locked"`
}

func (a *App) person(r *http.Request, u *users.User) (personRow, error) {
	ctx := r.Context()
	p := personRow{User: u}
	if err := a.DB.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM passkeys WHERE user_id = ?),
		(SELECT count(*) FROM devices WHERE user_id = ? AND revoked_at IS NULL)`, u.ID, u.ID).Scan(&p.Passkeys, &p.Devices); err != nil {
		return p, err
	}
	locked, _, err := sessions.Locked(ctx, a.DB, "user:"+u.ID, a.Now())
	p.Locked = locked
	return p, err
}

func (a *App) adminUsers(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	list, err := users.List(r.Context(), a.DB)
	if err != nil {
		return err
	}
	out := make([]personRow, 0, len(list))
	for _, u := range list {
		p, err := a.person(r, u)
		if err != nil {
			return err
		}
		out = append(out, p)
	}
	return ok(w, map[string]any{"people": out})
}

func (a *App) adminUser(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx := r.Context()
	u, err := users.Get(ctx, a.DB, r.PathValue("id"))
	if err != nil {
		return err
	}
	p, err := a.person(r, u)
	if err != nil {
		return err
	}
	devs, err := a.devices(r, u.ID)
	if err != nil {
		return err
	}
	sess, err := sessions.ListForUser(ctx, a.DB, u.ID, "", a.Now())
	if err != nil {
		return err
	}
	recent, err := audit.List(ctx, a.DB, audit.Filter{ActorID: u.ID, Limit: 5})
	if err != nil {
		return err
	}
	// Folder names are metadata (A2); contents are never visible here.
	rows, err := a.DB.QueryContext(ctx, "SELECT f.name FROM folders f JOIN folder_members m ON m.folder_id = f.id WHERE m.user_id = ? ORDER BY f.name", u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	folders := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		folders = append(folders, n)
	}
	return ok(w, map[string]any{"person": p, "devices": devs, "sessions": sess, "recent": recent, "folders": folders})
}

// target loads the person an admin action is about and applies the rule:
// admins act on members; owners act on members and admins; nobody acts on
// an owner here (owners change only through transfer).
func (a *App) target(r *http.Request, c *reqCtx) (*users.User, error) {
	u, err := users.Get(r.Context(), a.DB, r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	switch {
	case u.Status == users.StatusRemoved, u.ID == c.User.ID, u.Role == users.RoleOwner:
		return nil, errForbidden
	case u.Role == users.RoleAdmin && c.User.Role != users.RoleOwner:
		return nil, errForbidden
	}
	return u, nil
}

type proofIn struct {
	Passkey *passkeyProof `json:"passkey"`
}

func (a *App) suspendUser(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in proofIn
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	u, err := a.target(r, c)
	if err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "user.suspend", map[string]string{"id": u.ID}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		if err := users.SetStatus(r.Context(), tx, u.ID, users.StatusSuspended); err != nil {
			return err
		}
		if _, err := sessions.RevokeUser(r.Context(), tx, u.ID, a.Now(), ""); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "user.suspend", "user", u.ID, nil)
	}, w)
}

func (a *App) forceSignout(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in proofIn
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	u, err := a.target(r, c)
	if err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "user.force_signout", map[string]string{"id": u.ID}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		n, err := sessions.RevokeUser(r.Context(), tx, u.ID, a.Now(), "")
		if err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "user.force_signout", "user", u.ID, map[string]string{"ended": itoa(int(n))})
	}, w)
}

// removeUser (decisions A4, P2): access ends now; shared folders the person
// was in are locked for writes until a remaining member's device rotates
// the key. Admins can only remove members; an admin must first be demoted
// through a remove-admin approval.
func (a *App) removeUser(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in proofIn
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	u, err := a.target(r, c)
	if err != nil {
		return err
	}
	if u.Role != users.RoleMember {
		return errForbidden
	}
	if err := a.requireAction(r, c, in.Passkey, "user.remove", map[string]string{"id": u.ID}); err != nil {
		return err
	}
	var pending []string
	err = db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		var err error
		if pending, err = removeUserTx(r, tx, u.ID, a.Now()); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "user.remove", "user", u.ID,
			map[string]string{"foldersPendingRotation": itoa(len(pending))})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"foldersPendingRotation": pending})
}

func (a *App) requestRevokeDevices(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Passkey *passkeyProof `json:"passkey"`
		Reason  string        `json:"reason"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	u, err := a.target(r, c)
	if err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "request.revoke_all", map[string]string{"userId": u.ID}); err != nil {
		return err
	}
	return a.newRequest(w, r, c, approvals.KindRevokeDevices, map[string]string{"userId": u.ID}, in.Reason)
}

func (a *App) listInvites(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	now := a.Now()
	list, err := invites.List(r.Context(), a.DB, now.Add(-30*24*time.Hour))
	if err != nil {
		return err
	}
	type row struct {
		*invites.Invite
		Status string `json:"status"`
	}
	out := make([]row, 0, len(list))
	for _, i := range list {
		out = append(out, row{i, i.Status(now)})
	}
	return ok(w, map[string]any{"invites": out})
}

// createInvite stores the invite with the binding key sealed to each owner
// (docs/protocol.md §4). The client built the link; the server never sees bk.
func (a *App) createInvite(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Email    string            `json:"email"`
		Expiry   string            `json:"expiry"`
		SealedBK map[string]string `json:"sealedBk"`
		Replaces string            `json:"replaces"` // "New link" revokes the old invite in the same step (A15)
	}
	if err := decode(w, r, 16<<10, &in); err != nil {
		return err
	}
	ctx, now := r.Context(), a.Now()
	email, valid := invites.NormalizeEmail(in.Email, a.Cfg.EmailDomain)
	if !valid {
		return fail(http.StatusBadRequest, "email_invalid")
	}
	expiry, err := time.ParseDuration(in.Expiry)
	if err != nil || expiry <= 0 || expiry > c.Policy.InviteExpiry {
		return fail(http.StatusBadRequest, "expiry_invalid")
	}
	if err := a.checkSealedBK(r, in.SealedBK); err != nil {
		return err
	}
	var tokID string
	var tok string
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if in.Replaces != "" {
			old, err := invites.Revoke(ctx, tx, in.Replaces, now)
			if err != nil {
				return err
			}
			if old.Email != email {
				return errBadRequest
			}
		}
		var inv *invites.Invite
		var err error
		tok, inv, err = invites.Create(ctx, tx, c.User.ID, email, users.RoleMember, expiry, in.SealedBK, false, now)
		if err != nil {
			return err
		}
		tokID = inv.ID
		action := "invite.create"
		if in.Replaces != "" {
			action = "invite.renew"
		}
		return a.record(ctx, tx, r, c, action, "invite", inv.ID, map[string]string{"email": email})
	})
	if err != nil {
		return err
	}
	// The token is returned once so the creating client can put it in the
	// link's fragment. It is never stored or logged in clear.
	return ok(w, map[string]string{"id": tokID, "token": tok})
}

// checkSealedBK requires one sealed binding key per active owner, so every
// owner can later check the new person's keys before signing them.
func (a *App) checkSealedBK(r *http.Request, sealed map[string]string) error {
	rows, err := a.DB.QueryContext(r.Context(), "SELECT id FROM users WHERE role = 'owner' AND status = 'active'")
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		b, err := base64.StdEncoding.DecodeString(sealed[id])
		if err != nil || len(b) != 32+48 { // crypto_box_seal overhead (48) + 32-byte key
			return fail(http.StatusBadRequest, "sealed_key_missing")
		}
		n++
	}
	if n != len(sealed) {
		return fail(http.StatusBadRequest, "sealed_key_missing")
	}
	return rows.Err()
}

func (a *App) revokeInvite(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	id := r.PathValue("id")
	return a.tx(r, func(tx *sql.Tx) error {
		if _, err := invites.Revoke(r.Context(), tx, id, a.Now()); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "invite.revoke", "invite", id, nil)
	}, w)
}

type deviceRow struct {
	ID       string `json:"id"`
	UserID   string `json:"ownerId"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Enrolled int64  `json:"enrolledAt"`
	LastSeen int64  `json:"lastSeenAt"`
	Revoked  int64  `json:"revokedAt"`
	Health   string `json:"health"`
	CertFP   string `json:"certSha256"`
}

func (a *App) listDevices(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	out, err := a.devices(r, "")
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"devices": out})
}

// devices lists enrolled devices, for one person or (userID "") everyone.
func (a *App) devices(r *http.Request, userID string) ([]deviceRow, error) {
	rows, err := a.DB.QueryContext(r.Context(), `SELECT id, user_id, name, platform, enrolled_at, COALESCE(last_seen_at, 0),
		COALESCE(revoked_at, 0), cert_sha256 FROM devices WHERE ? = '' OR user_id = ? ORDER BY enrolled_at DESC`, userID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := db.Unix(a.Now())
	out := []deviceRow{}
	for rows.Next() {
		var d deviceRow
		if err := rows.Scan(&d.ID, &d.UserID, &d.Name, &d.Platform, &d.Enrolled, &d.LastSeen, &d.Revoked, &d.CertFP); err != nil {
			return nil, err
		}
		switch { // only facts the app can know (decision A5)
		case d.Revoked > 0:
			d.Health = "revoked"
		case d.LastSeen > 0 && now-d.LastSeen > 60*86400, d.LastSeen == 0 && now-d.Enrolled > 60*86400:
			d.Health = "not-seen-60d"
		case now-d.Enrolled < 7*86400:
			d.Health = "new"
		default:
			d.Health = "healthy"
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// enrollDevice registers a client-certificate fingerprint for a person.
func (a *App) enrollDevice(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		UserID      string        `json:"userId"`
		Name        string        `json:"name"`
		Platform    string        `json:"platform"`
		Fingerprint string        `json:"fingerprint"`
		Passkey     *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if devices.Normalize(in.Fingerprint) == "" {
		return errBadRequest
	}
	if _, err := users.Get(r.Context(), a.DB, in.UserID); err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "device.enroll", map[string]string{"userId": in.UserID, "fingerprint": in.Fingerprint}); err != nil {
		return err
	}
	var id string
	err := db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		var err error
		if id, err = devices.Enroll(r.Context(), tx, in.UserID, in.Name, in.Platform, in.Fingerprint, a.Now()); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "device.enroll", "device", id, map[string]string{"owner": in.UserID})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"id": id})
}

func (a *App) revokeDevice(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in proofIn
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := a.requireAction(r, c, in.Passkey, "device.revoke", map[string]string{"id": id}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		ctx, now := r.Context(), a.Now()
		res, err := tx.ExecContext(ctx, "UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", db.Unix(now), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errNotFound
		}
		if _, err := tx.ExecContext(ctx, "UPDATE sessions SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL", db.Unix(now), id); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "device.revoke", "device", id, nil)
	}, w)
}

// adminFolders shows names and counts only (decision A2: names are metadata).
func (a *App) adminFolders(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	rows, err := a.DB.QueryContext(r.Context(), `SELECT f.id, f.name, f.owner_id, f.created_at, f.last_activity_at, f.key_version,
		f.rotation_pending, (SELECT count(*) FROM folder_members m WHERE m.folder_id = f.id),
		(SELECT count(*) FROM entries e WHERE e.folder_id = f.id) FROM folders f ORDER BY f.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		OwnerID    string `json:"ownerId"`
		Created    int64  `json:"createdAt"`
		LastActive int64  `json:"lastActivityAt"`
		KeyVersion int64  `json:"keyVersion"`
		Pending    bool   `json:"rotationPending"`
		Members    int    `json:"members"`
		Entries    int    `json:"passwords"`
	}
	var out []row
	for rows.Next() {
		var f row
		if err := rows.Scan(&f.ID, &f.Name, &f.OwnerID, &f.Created, &f.LastActive, &f.KeyVersion, &f.Pending, &f.Members, &f.Entries); err != nil {
			return err
		}
		out = append(out, f)
	}
	return ok(w, map[string]any{"folders": out})
}

func (a *App) auditList(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	q := r.URL.Query()
	from, to := dateRange(r)
	before := int64(0)
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return errBadRequest
		}
		before = n
	}
	rows, err := audit.List(r.Context(), a.DB, audit.Filter{ActorID: q.Get("actor"), Device: q.Get("device"), Prefix: q.Get("action"), From: from, To: to, Before: before, Limit: 200})
	if err != nil {
		return err
	}
	total, head, lastVerify, err := auditSummary(r.Context(), a.DB)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"events": rows, "total": total, "head": head, "lastVerify": lastVerify})
}

func (a *App) auditVerify(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	n, head, verr := audit.Verify(r.Context(), a.DB)
	result := "ok"
	if verr != nil {
		result = verr.Error()
	}
	err := db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		return a.record(r.Context(), tx, r, c, "audit.verify", "audit", "", map[string]string{"result": result, "events": itoa(int(n))})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"ok": verr == nil, "events": n, "head": head, "result": result})
}

func (a *App) auditExport(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	if err := db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		return a.record(r.Context(), tx, r, c, "audit.export", "audit", "", nil)
	}); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	return audit.Export(r.Context(), a.DB, w, a.AuditKey)
}
