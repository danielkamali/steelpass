package app

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"steelpass/internal/audit"
	"steelpass/internal/db"
	"steelpass/internal/lockdown"
	"steelpass/internal/sessions"
	"steelpass/internal/users"
)

func (a *App) meRoutes(mux *http.ServeMux, l string) {
	setupOK := authOpts{allowSetup: true, allowNotReady: true}
	mux.HandleFunc("GET /api/me", a.auth(l, setupOK, a.me))
	mux.HandleFunc("GET /api/me/keys", a.auth(l, setupOK, a.myKeys))
	mux.HandleFunc("PUT /api/me/keys/master-password", a.auth(l, anyRole, a.changeMasterPassword))
	mux.HandleFunc("POST /api/me/unlock-event", a.auth(l, setupOK, a.unlockEvent))
	mux.HandleFunc("GET /api/me/passkeys", a.auth(l, setupOK, a.listPasskeys))
	mux.HandleFunc("POST /api/me/passkeys/begin", a.auth(l, setupOK, a.addPasskeyBegin))
	mux.HandleFunc("POST /api/me/passkeys/finish", a.auth(l, setupOK, a.addPasskeyFinish))
	mux.HandleFunc("PATCH /api/me/passkeys/{id}", a.auth(l, anyRole, a.renamePasskey))
	mux.HandleFunc("DELETE /api/me/passkeys/{id}", a.auth(l, anyRole, a.removePasskey))
	mux.HandleFunc("GET /api/me/sessions", a.auth(l, anyRole, a.listSessions))
	mux.HandleFunc("DELETE /api/me/sessions/{id}", a.auth(l, anyRole, a.endSession))
	mux.HandleFunc("POST /api/me/sessions/end-all", a.auth(l, anyRole, a.endAllSessions))
	mux.HandleFunc("GET /api/me/activity", a.auth(l, anyRole, a.myActivity))
}

func (a *App) me(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx := r.Context()
	ld, err := lockdown.Get(ctx, a.DB)
	if err != nil {
		return err
	}
	ready, err := orgReady(ctx, a.DB)
	if err != nil {
		return err
	}
	n, err := users.CountPasskeys(ctx, a.DB, c.User.ID)
	if err != nil {
		return err
	}
	var rec *recoveryRequest
	if c.User.Role != users.RoleMember {
		if rec, err = activeRecovery(ctx, a.DB); err != nil {
			return err
		}
	}
	var share int
	_ = a.DB.QueryRowContext(ctx, "SELECT count(*) FROM custodians WHERE user_id = ? AND sealed_share IS NOT NULL", c.User.ID).Scan(&share)
	mgmtOrigin := "" // members aren't told where the admin console is (D47)
	if c.User.Role != users.RoleMember {
		mgmtOrigin = a.Cfg.MgmtOrigin()
	}
	return ok(w, map[string]any{
		"recovery": rec, "decommissionAt": decommissionAt(ctx, a.DB), "custodianShareWaiting": share > 0,
		"user": c.User, "passkeys": n, "orgReady": ready, "org": a.Cfg.OrgName, "host": a.Cfg.PublicHost,
		"lockdown": ld, "device": c.Device, "listener": c.Listener,
		"publicOrigin": a.Cfg.PublicOrigin(), "mgmtOrigin": mgmtOrigin, "emailDomain": a.Cfg.EmailDomain,
		"policy": map[string]any{"passkeysMin": c.Policy.PasskeysMin, "idleSeconds": int(c.Policy.SessionIdle.Seconds()),
			"clipboardSeconds": int(c.Policy.ClipboardClear.Seconds())},
	})
}

func (a *App) myKeys(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var k keyBundle
	err := a.DB.QueryRowContext(r.Context(), `SELECT box_pk, sign_pk, wrapped_mp, salt_mp, kdf_ops, kdf_mem,
		wrapped_rc, salt_rc, rc_ops, rc_mem FROM user_keys WHERE user_id = ?`, c.User.ID).
		Scan(&k.BoxPK, &k.SignPK, &k.WrappedMP, &k.SaltMP, &k.KdfOps, &k.KdfMem, &k.WrappedRC, &k.SaltRC, &k.RcOps, &k.RcMem)
	if err != nil {
		return err
	}
	return ok(w, k)
}

// unlockEvent records what the client reports about unlocking. A modified
// client can skip this (decision A13); it is a record, not a control.
func (a *App) unlockEvent(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		OK bool `json:"ok"`
	}
	if err := decode(w, r, 256, &in); err != nil {
		return err
	}
	if !a.unlockLimit.Allow("unlock:"+c.User.ID, a.Now()) {
		return errRateLimited
	}
	action := "vault.unlock"
	if !in.OK {
		action = "vault.unlock_fail"
	}
	return a.tx(r, func(tx *sql.Tx) error { return a.record(r.Context(), tx, r, c, action, "user", c.User.ID, nil) }, w)
}

func (a *App) listPasskeys(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	list, err := users.ListPasskeys(r.Context(), a.DB, c.User.ID)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"passkeys": list, "minimum": c.Policy.PasskeysMin})
}

func (a *App) addPasskeyBegin(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx := r.Context()
	if err := c.User.LoadCredentials(ctx, a.DB); err != nil {
		return err
	}
	opts, data, err := a.Passkeys.BeginRegistration(c.User, a.origin(c.Listener))
	if err != nil {
		return err
	}
	id, err := sessions.SaveCeremony(ctx, a.DB, &sessions.Ceremony{Kind: "register", UserID: c.User.ID, SessionID: c.Sess.ID, Data: *data}, a.Now())
	if err != nil {
		return err
	}
	return ok(w, ceremonyReply{id, opts})
}

func (a *App) addPasskeyFinish(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx, now := r.Context(), a.Now()
	var in struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
		Name       string          `json:"name"`
		Kind       string          `json:"kind"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 60 {
		return errBadRequest
	}
	cer, err := sessions.TakeCeremony(ctx, a.DB, in.Ceremony, "register", c.Sess.ID, nil, now)
	if err != nil {
		return err
	}
	if err := c.User.LoadCredentials(ctx, a.DB); err != nil {
		return err
	}
	cred, err := a.Passkeys.FinishRegistration(c.User, cer.Data, in.Credential)
	if err != nil {
		return errPasskey
	}
	var count int
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if _, err := users.AddPasskey(ctx, tx, c.User.ID, in.Name, in.Kind, cred, now); err != nil {
			return err
		}
		if count, err = users.CountPasskeys(ctx, tx, c.User.ID); err != nil {
			return err
		}
		if c.User.Status == users.StatusSetup && count >= c.Policy.PasskeysMin {
			if err := users.SetStatus(ctx, tx, c.User.ID, users.StatusActive); err != nil {
				return err
			}
		}
		return a.record(ctx, tx, r, c, "passkey.add", "user", c.User.ID, map[string]string{"count": itoa(count)})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"passkeys": count, "setupComplete": count >= c.Policy.PasskeysMin})
}

func (a *App) renamePasskey(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(w, r, 1<<10, &in); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 60 {
		return errBadRequest
	}
	return a.tx(r, func(tx *sql.Tx) error {
		if err := users.RenamePasskey(r.Context(), tx, c.User.ID, r.PathValue("id"), name); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "passkey.rename", "passkey", r.PathValue("id"), nil)
	}, w)
}

func (a *App) removePasskey(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Passkey *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := a.requireAction(r, c, in.Passkey, "passkey.remove", map[string]string{"id": id}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		if err := users.RemovePasskey(r.Context(), tx, c.User.ID, id, c.Policy.PasskeysMin); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "passkey.remove", "passkey", id, nil)
	}, w)
}

func (a *App) listSessions(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	list, err := sessions.ListForUser(r.Context(), a.DB, c.User.ID, c.Sess.ID, a.Now())
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"sessions": list})
}

func (a *App) endSession(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	id := r.PathValue("id")
	return a.tx(r, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(r.Context(), "UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
			db.Unix(a.Now()), id, c.User.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errNotFound
		}
		return a.record(r.Context(), tx, r, c, "session.end", "session", id, nil)
	}, w)
}

func (a *App) endAllSessions(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Passkey *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "session.end_all", map[string]string{}); err != nil {
		return err
	}
	var n int64
	err := db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		var err error
		if n, err = sessions.RevokeUser(r.Context(), tx, c.User.ID, a.Now(), c.Sess.ID); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "session.end_all", "user", c.User.ID, map[string]string{"ended": itoa(int(n))})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]int64{"ended": n})
}

func (a *App) myActivity(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	from, to := dateRange(r)
	rows, err := audit.List(r.Context(), a.DB, audit.Filter{ActorID: c.User.ID, From: from, To: to, Limit: 500})
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"events": rows})
}

// dateRange reads ?from=YYYY-MM-DD&to=YYYY-MM-DD (to is inclusive).
func dateRange(r *http.Request) (int64, int64) {
	var from, to int64
	if t, err := time.Parse(time.DateOnly, r.URL.Query().Get("from")); err == nil {
		from = t.Unix()
	}
	if t, err := time.Parse(time.DateOnly, r.URL.Query().Get("to")); err == nil {
		to = t.Add(24*time.Hour - time.Second).Unix()
	}
	return from, to
}

// tx runs fn in a transaction and replies {"ok": true} on success.
func (a *App) tx(r *http.Request, fn func(tx *sql.Tx) error, w http.ResponseWriter) error {
	if err := db.Tx(r.Context(), a.DB, fn); err != nil {
		return err
	}
	return ok(w, nil)
}

func itoa(n int) string { return strconv.Itoa(n) }

// changeMasterPassword stores the same key bundle re-sealed under a new
// master password (docs/protocol.md §5.10). The keys don't change, so
// nothing else is re-encrypted. Needs an action-bound passkey check.
func (a *App) changeMasterPassword(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		WrappedMP []byte        `json:"wrappedMp"`
		SaltMP    []byte        `json:"saltMp"`
		KdfOps    int64         `json:"kdfOps"`
		KdfMem    int64         `json:"kdfMem"`
		Passkey   *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if len(in.WrappedMP) != wrappedBundleLen || len(in.SaltMP) != 16 || in.KdfOps < minOps || in.KdfMem < minMem || in.KdfOps > 16 || in.KdfMem > 1<<30 {
		return errBadRequest
	}
	if err := a.requireAction(r, c, in.Passkey, "mp.change", map[string]string{}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(), "UPDATE user_keys SET wrapped_mp = ?, salt_mp = ?, kdf_ops = ?, kdf_mem = ?, updated_at = ? WHERE user_id = ?",
			in.WrappedMP, in.SaltMP, in.KdfOps, in.KdfMem, db.Unix(a.Now()), c.User.ID); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "mp.change", "user", c.User.ID, nil)
	}, w)
}
