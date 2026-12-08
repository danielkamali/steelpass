package app

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"steelpass/internal/approvals"
	"steelpass/internal/audit"
	"steelpass/internal/db"
	"steelpass/internal/enc"
	"steelpass/internal/ids"
	"steelpass/internal/invites"
	"steelpass/internal/ratelimit"
	"steelpass/internal/trust"
)

// Recovery (docs/protocol.md §10): a 2-of-3 split recovery key that can add
// one owner to the organization record when no owner can sign in. It never
// decrypts anything. Use starts on an unauthenticated page that exists only
// on the management listener, behind the WireGuard allowlist.

const (
	recoveryNotice   = 15 * time.Minute
	decommissionHold = 7 * 24 * time.Hour
)

var (
	recoveryLimit = ratelimit.New(5, 24*time.Hour)
	drills        = struct {
		sync.Mutex
		m map[string]drillNonce
	}{m: map[string]drillNonce{}}
)

type drillNonce struct {
	nonce []byte
	exp   time.Time
}

func (a *App) recoveryRoutes(mux *http.ServeMux) {
	m := ListenerMgmt
	mux.HandleFunc("GET /api/owner/recovery", a.auth(m, ownerRole, a.recoveryState))
	mux.HandleFunc("POST /api/owner/recovery/setup", a.auth(m, ownerRole, a.requestRecoverySetup))
	mux.HandleFunc("POST /api/owner/recovery/drill/begin", a.auth(m, ownerRole, a.drillBegin))
	mux.HandleFunc("POST /api/owner/recovery/drill/finish", a.auth(m, ownerRole, a.drillFinish))
	mux.HandleFunc("POST /api/admin/recovery/cancel", a.auth(m, adminRole, a.cancelRecovery))
	mux.HandleFunc("POST /api/owner/decommission", a.auth(m, ownerRole, a.requestDecommission))
	mux.HandleFunc("POST /api/owner/decommission/cancel", a.auth(m, ownerRole, a.cancelDecommission))
	// Unauthenticated: the people using these have no working owner sign-in.
	mux.HandleFunc("POST /api/recovery/start", a.h(a.recoveryStart))
	mux.HandleFunc("GET /api/recovery/{id}", a.h(a.recoveryStatus))
	mux.HandleFunc("POST /api/recovery/{id}/invite", a.h(a.recoveryInvite))
	mux.HandleFunc("POST /api/recovery/{id}/complete", a.h(a.recoveryComplete))
}

// Custodians collect and confirm their share in the member area.
func (a *App) custodianRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/me/recovery-share", a.auth(ListenerPublic, anyRole, a.myShare))
	mux.HandleFunc("POST /api/me/recovery-share/confirm", a.auth(ListenerPublic, anyRole, a.confirmShare))
}

type custodianIn struct {
	UserID      string `json:"userId"`
	Sealed      []byte `json:"sealed"`
	Fingerprint string `json:"fingerprint"`
}

func normFP(s string) string { return strings.ToUpper(strings.Join(strings.Fields(s), " ")) }

func (a *App) requestRecoverySetup(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Statement  []byte        `json:"statement"`
		Signature  []byte        `json:"signature"`
		Custodians []custodianIn `json:"custodians"`
		Reason     string        `json:"reason"`
		Passkey    *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	ctx := r.Context()
	root, h, err := nextRoot(ctx, a.DB, in.Statement)
	if err != nil {
		return err
	}
	if !sameOwners(root.Owners, h.root.Owners) || len(root.RecoveryPK) != 32 || trust.Equal(root.RecoveryPK, h.root.RecoveryPK) ||
		!ownerSigned(h, c.User.ID, in.Statement, in.Signature) {
		return errBadRoot
	}
	if len(in.Custodians) != 3 {
		return fail(http.StatusBadRequest, "custodians_invalid")
	}
	seen := map[string]bool{}
	for _, cu := range in.Custodians {
		var signed int
		_ = a.DB.QueryRowContext(ctx, `SELECT count(*) FROM users u JOIN directory d ON d.user_id = u.id
			WHERE u.id = ? AND u.status = 'active' AND d.statement IS NOT NULL`, cu.UserID).Scan(&signed)
		if signed != 1 || seen[cu.UserID] || len(cu.Sealed) != 33+48 || len(normFP(cu.Fingerprint)) != 19 {
			return fail(http.StatusBadRequest, "custodians_invalid")
		}
		seen[cu.UserID] = true
	}
	if err := a.requireAction(r, c, in.Passkey, "request.recovery", map[string]string{}); err != nil {
		return err
	}
	cj, err := json.Marshal(in.Custodians)
	if err != nil {
		return err
	}
	return a.newRequestWithRoot(w, r, c, approvals.KindRecoverySetup, map[string]string{"custodians": string(cj), "requesterSig": b64(in.Signature)}, in.Statement, in.Reason)
}

func (a *App) executeRecoverySetup(ctx context.Context, tx *sql.Tx, r *http.Request, c *reqCtx, req *approvals.Request, approverSig []byte) error {
	root, h, err := nextRoot(ctx, tx, req.NewRoot)
	if err != nil {
		return errConflict
	}
	reqSig := unb64(req.Params["requesterSig"])
	if !sameOwners(root.Owners, h.root.Owners) || len(root.RecoveryPK) != 32 || !ownerSigned(h, req.RequestedBy, req.NewRoot, reqSig) {
		return errBadRoot
	}
	var cs []custodianIn
	if err := json.Unmarshal([]byte(req.Params["custodians"]), &cs); err != nil {
		return err
	}
	now := db.Unix(a.Now())
	if err := insertRoot(ctx, tx, root.Seq, req.NewRoot, map[string][]byte{req.RequestedBy: reqSig, c.User.ID: approverSig}, true, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM custodians"); err != nil {
		return err
	}
	fps := map[string]string{}
	for i, cu := range cs {
		if _, err := tx.ExecContext(ctx, "INSERT INTO custodians (user_id, share_no, sealed_share) VALUES (?,?,?)", cu.UserID, i+1, cu.Sealed); err != nil {
			return err
		}
		fps[cu.UserID] = normFP(cu.Fingerprint)
	}
	fj, _ := json.Marshal(fps)
	if _, err := tx.ExecContext(ctx, `INSERT INTO recovery (id, share_fingerprints, created_at) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET share_fingerprints = excluded.share_fingerprints, created_at = excluded.created_at,
		last_drill_at = NULL, last_drill_result = NULL, active_request_id = NULL`, string(fj), now); err != nil {
		return err
	}
	if err := a.record(ctx, tx, r, c, "recovery.setup", "org", "", map[string]string{"approval": req.ID}); err != nil {
		return err
	}
	return a.record(ctx, tx, r, c, "root.update", "root", strconv.FormatUint(root.Seq, 10), map[string]string{"kind": "recovery-setup"})
}

func (a *App) recoveryState(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx := r.Context()
	h, err := loadHead(ctx, a.DB)
	if err != nil {
		return err
	}
	out := map[string]any{"active": len(h.root.RecoveryPK) == 32, "recoveryPk": h.root.RecoveryPK}
	var created, drillAt sql.NullInt64
	var drillRes sql.NullString
	_ = a.DB.QueryRowContext(ctx, "SELECT created_at, last_drill_at, last_drill_result FROM recovery WHERE id = 1").Scan(&created, &drillAt, &drillRes)
	out["createdAt"], out["lastDrillAt"], out["lastDrillResult"] = created.Int64, drillAt.Int64, drillRes.String
	rows, err := a.DB.QueryContext(ctx, "SELECT user_id, share_no, COALESCE(confirmed_at, 0) FROM custodians ORDER BY share_no")
	if err != nil {
		return err
	}
	defer rows.Close()
	type cust struct {
		UserID    string `json:"userId"`
		ShareNo   int    `json:"shareNo"`
		Confirmed int64  `json:"confirmedAt"`
	}
	list := []cust{}
	for rows.Next() {
		var x cust
		if err := rows.Scan(&x.UserID, &x.ShareNo, &x.Confirmed); err != nil {
			return err
		}
		list = append(list, x)
	}
	out["custodians"] = list
	used, _ := count(ctx, a.DB, "SELECT count(*) FROM audit_events WHERE action = 'recovery.complete'")
	out["used"] = used
	out["request"], err = activeRecovery(ctx, a.DB)
	if err != nil {
		return err
	}
	return ok(w, out)
}

// ---- custodians ----

func (a *App) myShare(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var sealed []byte
	var no int
	err := a.DB.QueryRowContext(r.Context(), "SELECT sealed_share, share_no FROM custodians WHERE user_id = ? AND sealed_share IS NOT NULL", c.User.ID).Scan(&sealed, &no)
	if errors.Is(err, sql.ErrNoRows) {
		return ok(w, map[string]any{"share": nil})
	}
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"share": map[string]any{"sealed": sealed, "shareNo": no}})
}

// confirmShare: the custodian typed the share's fingerprint from what they
// wrote down. Only then is the sealed copy deleted from the server.
func (a *App) confirmShare(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(w, r, 1<<10, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var fj string
	if err := a.DB.QueryRowContext(ctx, "SELECT share_fingerprints FROM recovery WHERE id = 1").Scan(&fj); err != nil {
		return errNotFound
	}
	fps := map[string]string{}
	_ = json.Unmarshal([]byte(fj), &fps)
	want := fps[c.User.ID]
	if want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(normFP(in.Fingerprint))) != 1 {
		return fail(http.StatusBadRequest, "fingerprint_mismatch")
	}
	return a.tx(r, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE custodians SET sealed_share = NULL, confirmed_at = ? WHERE user_id = ? AND sealed_share IS NOT NULL", db.Unix(a.Now()), c.User.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errNotFound
		}
		return a.record(ctx, tx, r, c, "recovery.setup", "user", c.User.ID, map[string]string{"step": "custodian confirmed"})
	}, w)
}

// ---- drills: the rebuilt key signs a fresh challenge ----

func drillMessage(nonce []byte) []byte { return enc.New("sp1-recovery-drill").Bytes(nonce).Out() }

func (a *App) drillBegin(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	n := ids.Token(32)
	drills.Lock()
	drills.m[c.Sess.ID] = drillNonce{n, a.Now().Add(15 * time.Minute)}
	drills.Unlock()
	return ok(w, map[string]any{"challenge": drillMessage(n)})
}

func (a *App) drillFinish(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Signature []byte `json:"signature"`
	}
	if err := decode(w, r, 4<<10, &in); err != nil {
		return err
	}
	drills.Lock()
	d, okN := drills.m[c.Sess.ID]
	delete(drills.m, c.Sess.ID)
	drills.Unlock()
	if !okN || a.Now().After(d.exp) {
		return fail(http.StatusConflict, "drill_expired")
	}
	h, err := loadHead(r.Context(), a.DB)
	if err != nil {
		return err
	}
	result := "failed"
	if len(h.root.RecoveryPK) == 32 && trust.Verify(h.root.RecoveryPK, drillMessage(d.nonce), in.Signature) {
		result = "passed"
	}
	err = db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(), "UPDATE recovery SET last_drill_at = ?, last_drill_result = ? WHERE id = 1", db.Unix(a.Now()), result); err != nil {
			return err
		}
		return a.record(r.Context(), tx, r, c, "recovery.drill", "org", "", map[string]string{"result": result})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"result": result})
}

// ---- using recovery ----

type recoveryRequest struct {
	ID          string `json:"id"`
	StartedAt   int64  `json:"startedAt"`
	NoticeUntil int64  `json:"noticeUntil"`
	Reason      string `json:"reason"`
	InviteID    string `json:"-"`
}

func activeRecovery(ctx context.Context, q db.Q) (*recoveryRequest, error) {
	var x recoveryRequest
	var inv sql.NullString
	err := q.QueryRowContext(ctx, `SELECT id, started_at, notice_until, reason, invite_id FROM recovery_requests
		WHERE cancelled_at IS NULL AND completed_at IS NULL ORDER BY started_at DESC LIMIT 1`).Scan(&x.ID, &x.StartedAt, &x.NoticeUntil, &x.Reason, &inv)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	x.InviteID = inv.String
	return &x, err
}

// recoveryEvent audits actions taken on the unauthenticated recovery page.
func (a *App) recoveryEvent(ctx context.Context, tx *sql.Tx, r *http.Request, action, id string, detail map[string]string) error {
	_, err := audit.Append(ctx, tx, a.Now(), audit.Event{ActorID: "anonymous", ActorLabel: "recovery page", Action: action,
		TargetType: "recovery", TargetID: id, Device: clientLabel(r), Network: a.network(r), Detail: detail})
	return err
}

func (a *App) recoveryStart(w http.ResponseWriter, r *http.Request) error {
	if !recoveryLimit.Allow("rec:"+clientIP(r).String(), a.Now()) {
		return errRateLimited
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(w, r, 1<<10, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 200 {
		return approvals.ErrNoReason
	}
	ctx, now := r.Context(), a.Now()
	h, err := loadHead(ctx, a.DB)
	if err != nil {
		return err
	}
	if len(h.root.RecoveryPK) != 32 {
		return fail(http.StatusConflict, "recovery_not_set_up")
	}
	if cur, err := activeRecovery(ctx, a.DB); err != nil {
		return err
	} else if cur != nil {
		return ok(w, cur)
	}
	x := recoveryRequest{ID: ids.New(), StartedAt: db.Unix(now), NoticeUntil: db.Unix(now.Add(recoveryNotice)), Reason: in.Reason}
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO recovery_requests (id, reason, started_at, notice_until) VALUES (?,?,?,?)", x.ID, x.Reason, x.StartedAt, x.NoticeUntil); err != nil {
			return err
		}
		return a.recoveryEvent(ctx, tx, r, "recovery.start", x.ID, map[string]string{"reason": x.Reason})
	})
	if err != nil {
		return err
	}
	return ok(w, x)
}

func (a *App) readyRecovery(r *http.Request, id string) (*recoveryRequest, error) {
	x, err := activeRecovery(r.Context(), a.DB)
	if err != nil {
		return nil, err
	}
	if x == nil || x.ID != id {
		return nil, errNotFound
	}
	if db.Unix(a.Now()) < x.NoticeUntil {
		return nil, fail(http.StatusConflict, "recovery_notice")
	}
	return x, nil
}

func (a *App) recoveryStatus(w http.ResponseWriter, r *http.Request) error {
	if !a.inviteLimit.Allow("recstat:"+clientIP(r).String(), a.Now()) {
		return errRateLimited
	}
	x, err := activeRecovery(r.Context(), a.DB)
	if err != nil {
		return err
	}
	if x == nil || x.ID != r.PathValue("id") {
		return errNotFound
	}
	roots, err := loadRoots(r.Context(), a.DB)
	if err != nil {
		return err
	}
	var newOwner string
	if x.InviteID != "" {
		// Only once setup is finished (two passkeys): before that, completing would fail.
		_ = a.DB.QueryRowContext(r.Context(), `SELECT d.user_id FROM directory d JOIN users u ON u.id = d.user_id
			WHERE d.invite_id = ? AND u.status = 'active'`, x.InviteID).Scan(&newOwner)
	}
	var box, sign []byte
	var email string
	if newOwner != "" {
		_ = a.DB.QueryRowContext(r.Context(), "SELECT k.box_pk, k.sign_pk, u.email FROM user_keys k JOIN users u ON u.id = k.user_id WHERE k.user_id = ?", newOwner).Scan(&box, &sign, &email)
	}
	var mac []byte
	_ = a.DB.QueryRowContext(r.Context(), "SELECT invite_mac FROM directory WHERE user_id = ?", newOwner).Scan(&mac)
	return ok(w, map[string]any{"request": x, "ready": db.Unix(a.Now()) >= x.NoticeUntil, "roots": roots, "org": a.Cfg.OrgName,
		"emailDomain": a.Cfg.EmailDomain, "publicOrigin": a.Cfg.PublicOrigin(),
		"newOwner": map[string]any{"userId": newOwner, "email": email, "boxPk": box, "signPk": sign, "inviteMac": mac}})
}

// recoveryInvite: the rebuilt key authorizes one owner invite for this request.
func (a *App) recoveryInvite(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Email     string `json:"email"`
		BKHash    []byte `json:"bkHash"`
		Signature []byte `json:"signature"`
	}
	if err := decode(w, r, 4<<10, &in); err != nil {
		return err
	}
	x, err := a.readyRecovery(r, r.PathValue("id"))
	if err != nil {
		return err
	}
	ctx, now := r.Context(), a.Now()
	email, valid := invites.NormalizeEmail(in.Email, a.Cfg.EmailDomain)
	if !valid || len(in.BKHash) != 32 || x.InviteID != "" {
		return errBadRequest
	}
	h, err := loadHead(ctx, a.DB)
	if err != nil {
		return err
	}
	msg := enc.New("sp1-recovery-invite").Str(x.ID).Str(email).Bytes(in.BKHash).Out()
	if !trust.Verify(h.root.RecoveryPK, msg, in.Signature) {
		_ = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
			return a.recoveryEvent(ctx, tx, r, "auth.fail", x.ID, map[string]string{"reason": "recovery signature rejected"})
		})
		return errPasskey
	}
	var tok string
	err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		t, inv, err := invites.Create(ctx, tx, "", email, "owner", time.Hour, nil, true, now)
		if err != nil {
			return err
		}
		tok = t
		if _, err := tx.ExecContext(ctx, "UPDATE recovery_requests SET invite_id = ? WHERE id = ?", inv.ID, x.ID); err != nil {
			return err
		}
		return a.recoveryEvent(ctx, tx, r, "invite.create", inv.ID, map[string]string{"role": "owner", "recovery": x.ID})
	})
	if err != nil {
		return err
	}
	return ok(w, map[string]string{"token": tok})
}

// recoveryComplete: the rebuilt key signs root n+1 adding the new owner and
// clearing itself (a new ceremony is needed afterwards).
func (a *App) recoveryComplete(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Statement []byte `json:"statement"`
		Signature []byte `json:"signature"`
	}
	if err := decode(w, r, 16<<10, &in); err != nil {
		return err
	}
	x, err := a.readyRecovery(r, r.PathValue("id"))
	if err != nil {
		return err
	}
	ctx, now := r.Context(), a.Now()
	var newOwner string
	var pk []byte
	if x.InviteID == "" || a.DB.QueryRowContext(ctx, `SELECT d.user_id, k.sign_pk FROM directory d JOIN user_keys k ON k.user_id = d.user_id
		JOIN users u ON u.id = d.user_id WHERE d.invite_id = ? AND u.status = 'active'`, x.InviteID).Scan(&newOwner, &pk) != nil {
		return fail(http.StatusConflict, "new_owner_not_ready")
	}
	return a.tx(r, func(tx *sql.Tx) error {
		root, h, err := nextRoot(ctx, tx, in.Statement)
		if err != nil {
			return err
		}
		want := withOwner(h.root.Owners, trust.Owner{UserID: newOwner, SignPK: pk})
		if !sameOwners(root.Owners, want) || len(root.RecoveryPK) != 0 || len(h.root.RecoveryPK) != 32 || !trust.Verify(h.root.RecoveryPK, in.Statement, in.Signature) {
			return errBadRoot
		}
		if err := insertRoot(ctx, tx, root.Seq, in.Statement, map[string][]byte{"recovery": in.Signature}, true, db.Unix(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE recovery_requests SET completed_at = ? WHERE id = ?", db.Unix(now), x.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM custodians"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE recovery SET share_fingerprints = '{}', created_at = NULL, last_drill_at = NULL, last_drill_result = NULL WHERE id = 1"); err != nil {
			return err
		}
		if err := a.recoveryEvent(ctx, tx, r, "recovery.complete", x.ID, map[string]string{"newOwner": newOwner}); err != nil {
			return err
		}
		return a.recoveryEvent(ctx, tx, r, "root.update", strconv.FormatUint(root.Seq, 10), map[string]string{"kind": "recovery"})
	}, w)
}

func (a *App) cancelRecovery(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx := r.Context()
	x, err := activeRecovery(ctx, a.DB)
	if err != nil {
		return err
	}
	if x == nil {
		return errNotFound
	}
	return a.tx(r, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE recovery_requests SET cancelled_at = ? WHERE id = ?", db.Unix(a.Now()), x.ID); err != nil {
			return err
		}
		if x.InviteID != "" {
			_, _ = invites.Revoke(ctx, tx, x.InviteID, a.Now())
		}
		return a.record(ctx, tx, r, c, "recovery.cancel", "recovery", x.ID, nil)
	}, w)
}

// ---- decommission ----

func (a *App) requestDecommission(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Reason  string        `json:"reason"`
		Passkey *passkeyProof `json:"passkey"`
	}
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "request.decommission", map[string]string{}); err != nil {
		return err
	}
	return a.newRequest(w, r, c, approvals.KindDecommission, map[string]string{}, in.Reason)
}

func (a *App) cancelDecommission(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in proofIn
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := a.requireAction(r, c, in.Passkey, "decommission.cancel", map[string]string{}); err != nil {
		return err
	}
	return a.tx(r, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(r.Context(), "UPDATE org SET decommission_at = NULL WHERE id = 1 AND decommission_at > ?", db.Unix(a.Now()))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errNotFound
		}
		return a.record(r.Context(), tx, r, c, "org.decommission_cancel", "org", "", nil)
	}, w)
}

// decommissionAt returns the scheduled shutdown time, or 0.
func decommissionAt(ctx context.Context, q db.Q) int64 {
	var t sql.NullInt64
	_ = q.QueryRowContext(ctx, "SELECT decommission_at FROM org WHERE id = 1").Scan(&t)
	return t.Int64
}
