package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"net/http"
	"strings"

	"steelpass/internal/approvals"
	"steelpass/internal/db"
	"steelpass/internal/ids"
	"steelpass/internal/lockdown"
	"steelpass/internal/policy"
	"steelpass/internal/sessions"
	"steelpass/internal/users"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func (a *App) ownerRoutes(mux *http.ServeMux) {
	m := ListenerMgmt
	mux.HandleFunc("GET /api/owner/approvals", a.auth(m, ownerRole, a.listApprovals))
	mux.HandleFunc("POST /api/owner/approvals/{id}/approve", a.auth(m, ownerRole, a.approve))
	mux.HandleFunc("POST /api/owner/approvals/{id}/reject", a.auth(m, ownerRole, a.reject))
	mux.HandleFunc("POST /api/owner/admins/appoint", a.auth(m, ownerRole, a.roleRequest("request.appoint", approvals.KindAppointAdmin)))
	mux.HandleFunc("POST /api/owner/admins/remove", a.auth(m, ownerRole, a.roleRequest("request.remove_admin", approvals.KindRemoveAdmin)))
	mux.HandleFunc("GET /api/owner/policy", a.auth(m, ownerRole, a.getPolicy))
	mux.HandleFunc("POST /api/owner/policy", a.auth(m, ownerRole, a.requestPolicy))
	mux.HandleFunc("POST /api/owner/lockdown/start", a.auth(m, ownerRole, a.lockdownStart))
	mux.HandleFunc("POST /api/owner/restore", a.auth(m, ownerRole, a.requestRestore))
	mux.HandleFunc("POST /api/owner/lockdown/lift", a.auth(m, ownerRole, a.lockdownLift))
}

// Kinds whose execution exists in this phase. The rest arrive with their
// flows (transfer, recovery, restore, directory key, decommission).
var executable = map[string]bool{
	approvals.KindAppointAdmin: true, approvals.KindRemoveAdmin: true,
	approvals.KindRevokeDevices: true, approvals.KindChangePolicy: true,
	approvals.KindRestoreBackup: true, approvals.KindTransfer: true, approvals.KindRecoverySetup: true,
	approvals.KindDecommission: true,
}

// newRequest files a four-eyes request. Only revoke-all-devices may come
// from an admin; everything else is owner-only. With fewer than two active
// owners nobody could approve, so requests are refused.
func (a *App) newRequest(w http.ResponseWriter, r *http.Request, c *reqCtx, kind string, params map[string]string, reason string) error {
	return a.newRequestWithRoot(w, r, c, kind, params, nil, reason)
}

// newRequestWithRoot files a request that may carry a proposed organization
// record (signed by the requester; the approver signs it on approval).
func (a *App) newRequestWithRoot(w http.ResponseWriter, r *http.Request, c *reqCtx, kind string, params map[string]string, newRoot []byte, reason string) error {
	if !executable[kind] {
		return errNotYet
	}
	if kind != approvals.KindRevokeDevices && c.User.Role != users.RoleOwner {
		return errForbidden
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 {
		return approvals.ErrNoReason
	}
	ctx := r.Context()
	if n, err := users.CountOwners(ctx, a.DB); err != nil {
		return err
	} else if n < 2 {
		return fail(http.StatusConflict, "second_owner_required")
	}
	var req *approvals.Request
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		var err error
		if newRoot != nil {
			if pending, err := rootChangePending(ctx, tx, db.Unix(a.Now())); err != nil {
				return err
			} else if pending {
				return errRootPending
			}
		}
		if req, err = approvals.Create(ctx, tx, kind, params, newRoot, c.User.ID, reason, a.Now()); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "approval.request", "approval", req.ID, map[string]string{"kind": kind})
	})
	if err != nil {
		return err
	}
	return ok(w, req)
}

func (a *App) listApprovals(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	list, err := approvals.List(r.Context(), a.DB, r.URL.Query().Get("status"))
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"requests": list})
}

func (a *App) approve(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Passkey       *passkeyProof `json:"passkey"`
		RootSignature []byte        `json:"rootSignature"` // the approver's signature on a proposed organization record
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	ctx := r.Context()
	// Fail fast on self-approval before spending the passkey check.
	if req, err := approvals.Get(ctx, a.DB, id); err != nil {
		return err
	} else if req.RequestedBy == c.User.ID {
		return approvals.ErrSelfApproval
	}
	if err := a.requireAction(r, c, in.Passkey, "approval.approve", map[string]string{"id": id}); err != nil {
		return err
	}
	var out map[string]string
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		req, err := approvals.Decide(ctx, tx, id, c.User.ID, c.User.Role, true, "", a.Now())
		if err != nil {
			return err
		}
		if err := a.record(ctx, tx, r, c, "approval.approve", "approval", id, map[string]string{"kind": req.Kind}); err != nil {
			return err
		}
		if req.NewRoot != nil {
			h, err := loadHead(ctx, tx)
			if err != nil {
				return err
			}
			if !ownerSigned(h, c.User.ID, req.NewRoot, in.RootSignature) {
				return errBadRoot
			}
		}
		out, err = a.execute(ctx, tx, r, c, req, in.RootSignature)
		return err
	})
	if err != nil {
		return err
	}
	if out == nil {
		return ok(w, nil)
	}
	return ok(w, out) // a restore token is shown once, to the approver only
}

func (a *App) reject(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(w, r, 4<<10, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	return a.tx(r, func(tx *sql.Tx) error {
		req, err := approvals.Decide(r.Context(), tx, id, c.User.ID, c.User.Role, false, strings.TrimSpace(in.Reason), a.Now())
		if err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "approval.reject", "approval", id, map[string]string{"kind": req.Kind})
	}, w)
}

// execute runs an approved request inside the approval's transaction.
func (a *App) execute(ctx context.Context, tx *sql.Tx, r *http.Request, c *reqCtx, req *approvals.Request, rootSig []byte) (map[string]string, error) {
	now := a.Now()
	switch req.Kind {
	case approvals.KindTransfer:
		return nil, a.executeTransfer(ctx, tx, r, c, req, rootSig)
	case approvals.KindRecoverySetup:
		return nil, a.executeRecoverySetup(ctx, tx, r, c, req, rootSig)
	case approvals.KindDecommission:
		if _, err := tx.ExecContext(ctx, "UPDATE org SET decommission_at = ? WHERE id = 1", db.Unix(now.Add(decommissionHold))); err != nil {
			return nil, err
		}
		return nil, a.record(ctx, tx, r, c, "org.decommission_request", "org", "", map[string]string{"step": "approved", "approval": req.ID})
	case approvals.KindRestoreBackup:
		tok := b32.EncodeToString(ids.Token(20))
		h := sha256.Sum256([]byte(tok))
		if _, err := tx.ExecContext(ctx, "INSERT INTO restore_tokens (token_hash, approval_id, file, created_at) VALUES (?,?,?,?)",
			h[:], req.ID, req.Params["file"], db.Unix(now)); err != nil {
			return nil, err
		}
		if err := a.record(ctx, tx, r, c, "backup.restore", "backup", req.Params["file"], map[string]string{"step": "token issued", "approval": req.ID}); err != nil {
			return nil, err
		}
		return map[string]string{"restoreToken": tok, "file": req.Params["file"]}, nil
	case approvals.KindAppointAdmin, approvals.KindRemoveAdmin:
		u, err := users.Get(ctx, tx, req.Params["userId"])
		if err != nil {
			return nil, err
		}
		from, to := users.RoleMember, users.RoleAdmin
		if req.Kind == approvals.KindRemoveAdmin {
			from, to = users.RoleAdmin, users.RoleMember
		}
		if u.Role != from || u.Status != users.StatusActive {
			return nil, errConflict
		}
		if err := users.SetRole(ctx, tx, u.ID, to); err != nil {
			return nil, err
		}
		if to == users.RoleMember { // management sessions end with the role
			if _, err := tx.ExecContext(ctx, "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND listener = 'mgmt' AND revoked_at IS NULL",
				db.Unix(now), u.ID); err != nil {
				return nil, err
			}
		}
		return nil, a.record(ctx, tx, r, c, "user.role", "user", u.ID, map[string]string{"from": from, "to": to, "approval": req.ID})
	case approvals.KindRevokeDevices:
		u, err := users.Get(ctx, tx, req.Params["userId"])
		if err != nil {
			return nil, err
		}
		if u.Role == users.RoleOwner {
			return nil, errForbidden
		}
		res, err := tx.ExecContext(ctx, "UPDATE devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", db.Unix(now), u.ID)
		if err != nil {
			return nil, err
		}
		n, _ := res.RowsAffected()
		if _, err := sessions.RevokeUser(ctx, tx, u.ID, now, ""); err != nil {
			return nil, err
		}
		return nil, a.record(ctx, tx, r, c, "device.revoke_all", "user", u.ID, map[string]string{"devices": itoa(int(n)), "approval": req.ID})
	case approvals.KindChangePolicy:
		if err := policy.Set(ctx, tx, req.Params["key"], req.Params["value"]); err != nil {
			return nil, err
		}
		return nil, a.record(ctx, tx, r, c, "policy.change", "policy", req.Params["key"],
			map[string]string{"value": req.Params["value"], "approval": req.ID})
	}
	return nil, errNotYet
}

func (a *App) roleRequest(action, kind string) authedFunc {
	return func(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
		var in struct {
			UserID  string        `json:"userId"`
			Reason  string        `json:"reason"`
			Passkey *passkeyProof `json:"passkey"`
		}
		if err := decode(w, r, 64<<10, &in); err != nil {
			return err
		}
		u, err := users.Get(r.Context(), a.DB, in.UserID)
		if err != nil {
			return err
		}
		want := users.RoleMember
		if kind == approvals.KindRemoveAdmin {
			want = users.RoleAdmin
		}
		if u.Role != want || u.Status != users.StatusActive {
			return errConflict
		}
		if err := a.requireAction(r, c, in.Passkey, action, map[string]string{"userId": u.ID}); err != nil {
			return err
		}
		return a.newRequest(w, r, c, kind, map[string]string{"userId": u.ID}, in.Reason)
	}
}

func (a *App) getPolicy(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	raw, err := policy.Raw(r.Context(), a.DB)
	if err != nil {
		return err
	}
	pending, err := approvals.List(r.Context(), a.DB, "pending")
	if err != nil {
		return err
	}
	type setting struct {
		Value   string   `json:"value"`
		Allowed []string `json:"allowed"`
		Pending string   `json:"pendingRequestId,omitempty"`
	}
	out := map[string]setting{}
	for k, s := range policy.Settings {
		out[k] = setting{Value: raw[k], Allowed: s.Allowed}
	}
	for _, p := range pending {
		if p.Kind == approvals.KindChangePolicy {
			s := out[p.Params["key"]]
			s.Pending = p.ID
			out[p.Params["key"]] = s
		}
	}
	return ok(w, map[string]any{"settings": out})
}

func (a *App) requestPolicy(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Key     string        `json:"key"`
		Value   string        `json:"value"`
		Reason  string        `json:"reason"`
		Passkey *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := policy.Validate(in.Key, in.Value); err != nil {
		return err
	}
	params := map[string]string{"key": in.Key, "value": in.Value}
	if err := a.requireAction(r, c, in.Passkey, "request.policy", params); err != nil {
		return err
	}
	return a.newRequest(w, r, c, approvals.KindChangePolicy, params, in.Reason)
}

// Lockdown needs one owner and a passkey, not four eyes: speed matters (§7).
func (a *App) lockdownStart(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Reason  string        `json:"reason"`
		Passkey *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "lockdown.start", map[string]string{"reason": in.Reason}); err != nil {
		return err
	}
	var res lockdown.Result
	err := db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		var err error
		if res, err = lockdown.Start(r.Context(), tx, c.User.ID, c.Sess.ID, in.Reason, a.Now()); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "lockdown.start", "org", "", map[string]string{"reason": in.Reason,
			"sessionsRevoked": itoa(int(res.SessionsRevoked)), "invitesPaused": itoa(int(res.InvitesPaused))})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]int64{"sessionsRevoked": res.SessionsRevoked, "invitesPaused": res.InvitesPaused})
}

func (a *App) lockdownLift(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in proofIn
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "lockdown.lift", map[string]string{}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		if err := lockdown.Lift(r.Context(), tx); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "lockdown.lift", "org", "", nil)
	}, w)
}

// requestRestore asks to restore a recorded backup. Once another owner
// approves, they get a one-time token for "steelpass restore" (decision B6).
func (a *App) requestRestore(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		File    string        `json:"file"`
		Reason  string        `json:"reason"`
		Passkey *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	var n int
	if err := a.DB.QueryRowContext(r.Context(), "SELECT count(*) FROM backups WHERE file = ? AND result = 'ok' AND kind != 'restore-test'", in.File).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return errNotFound
	}
	if err := a.requireAction(r, c, in.Passkey, "request.restore", map[string]string{"file": in.File}); err != nil {
		return err
	}
	return a.newRequest(w, r, c, approvals.KindRestoreBackup, map[string]string{"file": in.File}, in.Reason)
}
