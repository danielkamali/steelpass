package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"steelpass/internal/audit"
	"steelpass/internal/db"
	"steelpass/internal/enc"
	"steelpass/internal/lockdown"
	"steelpass/internal/policy"
	"steelpass/internal/sessions"
	"steelpass/internal/users"
)

// stepUpWindow is how long a passkey check unlocks reveal and copy (A3).
const stepUpWindow = 5 * time.Minute

func (a *App) origin(listener string) string {
	if listener == ListenerMgmt {
		return a.Cfg.MgmtOrigin()
	}
	return a.Cfg.PublicOrigin()
}

func (a *App) authRoutes(mux *http.ServeMux, l string) {
	// For the sign-in page: org name and which area this origin serves.
	mux.HandleFunc("GET /api/info", a.h(func(w http.ResponseWriter, _ *http.Request) error {
		return ok(w, map[string]string{"org": a.Cfg.OrgName, "listener": l})
	}))
	mux.HandleFunc("POST /api/auth/login/begin", a.h(a.loginBegin(l)))
	mux.HandleFunc("POST /api/auth/login/finish", a.h(a.loginFinish(l)))
	mux.HandleFunc("POST /api/auth/signout", a.auth(l, authOpts{allowSetup: true, allowNotReady: true}, a.signout))
	mux.HandleFunc("POST /api/auth/stepup/begin", a.auth(l, anyRole, a.stepUpBegin("stepup", nil)))
	mux.HandleFunc("POST /api/auth/stepup/finish", a.auth(l, anyRole, a.stepUpFinish))
	mux.HandleFunc("POST /api/auth/action/begin", a.auth(l, authOpts{allowSetup: true, allowNotReady: true}, a.actionBegin))
}

type ceremonyReply struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

type passkeyProof struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
}

// loginAllowed limits sign-in attempts. On the public listener Cloudflare
// Access has already verified who is asking, so the tight limit counts each
// person's passkey attempts (finish) and a loose one per IP stops floods: an
// office of 50 behind one address can all sign in at nine (decision D46).
// The management listener has no Access identity; there each person has
// their own WireGuard address, so the tight limit stays per IP.
func (a *App) loginAllowed(r *http.Request, now time.Time, attempt bool) bool {
	ip := clientIP(r).String()
	if cl := accessClaims(r); cl != nil && cl.Email != "" {
		if attempt && !a.authLimit.Allow("login:id:"+strings.ToLower(cl.Email), now) {
			return false
		}
		return a.authIPLimit.Allow("login:ip:"+ip, now)
	}
	return a.authLimit.Allow("login:"+ip, now)
}

func (a *App) loginBegin(l string) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if !a.loginAllowed(r, a.Now(), false) {
			return errRateLimited
		}
		opts, data, err := a.Passkeys.BeginLogin(nil, a.origin(l))
		if err != nil {
			return err
		}
		id, err := sessions.SaveCeremony(r.Context(), a.DB, &sessions.Ceremony{Kind: "login", Data: *data}, a.Now())
		if err != nil {
			return err
		}
		return ok(w, ceremonyReply{id, opts})
	}
}

func (a *App) loginFinish(l string) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx, now := r.Context(), a.Now()
		if !a.loginAllowed(r, now, true) {
			return errRateLimited
		}
		var in passkeyProof
		if err := decode(w, r, 64<<10, &in); err != nil {
			return err
		}
		cer, err := sessions.TakeCeremony(ctx, a.DB, in.Ceremony, "login", "", nil, now)
		if err != nil {
			return err
		}
		u, cred, err := a.Passkeys.FinishLogin(nil, cer.Data, in.Credential, func(h []byte) (*users.User, error) {
			return users.GetByHandle(ctx, a.DB, h)
		})
		if err != nil {
			return a.signInFailed(r, u, "passkey assertion rejected")
		}
		if locked, _, err := sessions.Locked(ctx, a.DB, "user:"+u.ID, now); err != nil {
			return err
		} else if locked {
			return a.signInFailed(r, nil, "account locked")
		}
		if u.Status != users.StatusActive && u.Status != users.StatusSetup {
			return a.signInFailed(r, u, "account "+u.Status)
		}
		if l == ListenerPublic {
			if cl := accessClaims(r); cl == nil || !strings.EqualFold(cl.Email, u.Email) {
				return a.signInFailed(r, u, "access identity does not match")
			}
		}
		if at := decommissionAt(ctx, a.DB); at > 0 && db.Unix(now) >= at {
			return fail(http.StatusGone, "decommissioned")
		}
		ld, err := lockdown.Get(ctx, a.DB)
		if err != nil {
			return err
		}
		if !ld.Allows(u.Role) {
			return a.blockedByLockdown(r, u)
		}
		if l == ListenerMgmt && u.Role == users.RoleMember {
			return a.adminOnly(r, u) // the admin console is for Admins and Owners (D47)
		}
		pol, err := policy.Load(ctx, a.DB)
		if err != nil {
			return err
		}
		deviceID, device := "", ""
		if l == ListenerPublic {
			if deviceID, device, err = a.checkDevice(ctx, r, u.ID, pol); err != nil {
				return err
			}
		}
		var tok string
		err = db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
			var s *sessions.Session
			tok, s, err = sessions.Create(ctx, tx, u.ID, l, now, pol.SessionAbsolute,
				sessions.Meta{DeviceID: deviceID, Client: firstNonEmpty(device, clientLabel(r)), Network: a.network(r)})
			if err != nil {
				return err
			}
			if err := users.UpdateCredential(ctx, tx, cred, now); err != nil {
				return err
			}
			if err := sessions.Succeed(ctx, tx, "user:"+u.ID); err != nil {
				return err
			}
			if err := users.Seen(ctx, tx, u.ID, a.network(r), now); err != nil {
				return err
			}
			_, err = audit.Append(ctx, tx, now, audit.Event{ActorID: u.ID, ActorLabel: label(u), Action: "auth.signin",
				TargetType: "session", TargetID: s.ID, Device: firstNonEmpty(device, clientLabel(r)), Network: a.network(r),
				Detail: map[string]string{"listener": l}})
			return err
		})
		if err != nil {
			return err
		}
		setSessionCookie(w, l, tok)
		return ok(w, map[string]any{"user": u, "setupComplete": u.Status == users.StatusActive})
	}
}

// signInFailed records the failure, counts it against the account when we
// know which one, and always returns the same generic error.
func (a *App) signInFailed(r *http.Request, u *users.User, reason string) error {
	ctx, now := r.Context(), a.Now()
	actor, lbl := "anonymous", "unknown"
	if u != nil {
		actor, lbl = u.ID, label(u)
	}
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		ev := audit.Event{ActorID: actor, ActorLabel: lbl, Action: "auth.fail", TargetType: "user", TargetID: actor,
			Device: clientLabel(r), Network: a.network(r), Detail: map[string]string{"reason": reason}}
		if _, err := audit.Append(ctx, tx, now, ev); err != nil {
			return err
		}
		if u == nil {
			return nil
		}
		locked, err := sessions.Fail(ctx, tx, "user:"+u.ID, now)
		if err != nil || !locked {
			return err
		}
		ev.Action, ev.Detail = "auth.lockout", map[string]string{"reason": "5 failures in 10 minutes"}
		_, err = audit.Append(ctx, tx, now, ev)
		return err
	})
	if err != nil {
		return err
	}
	return errPasskey
}

func (a *App) blockedByLockdown(r *http.Request, u *users.User) error {
	ctx, now := r.Context(), a.Now()
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if err := lockdown.Blocked(ctx, tx); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, now, audit.Event{ActorID: u.ID, ActorLabel: label(u), Action: "lockdown.blocked",
			TargetType: "user", TargetID: u.ID, Device: clientLabel(r), Network: a.network(r)})
		return err
	})
	if err != nil {
		return err
	}
	return errLockdown
}

// adminOnly refuses a member at management sign-in and audits it. It is
// not a failed sign-in (the passkey was good), so it doesn't count toward
// lockout.
func (a *App) adminOnly(r *http.Request, u *users.User) error {
	ctx, now := r.Context(), a.Now()
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		_, err := audit.Append(ctx, tx, now, audit.Event{ActorID: u.ID, ActorLabel: label(u), Action: "auth.denied",
			TargetType: "user", TargetID: u.ID, Device: clientLabel(r), Network: a.network(r),
			Detail: map[string]string{"reason": "admin console is for Admins and Owners"}})
		return err
	})
	if err != nil {
		return err
	}
	return errAdminOnly
}

func (a *App) signout(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx, now := r.Context(), a.Now()
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if err := sessions.Revoke(ctx, tx, c.Sess.ID, now); err != nil {
			return err
		}
		return a.record(ctx, tx, r, c, "auth.signout", "session", c.Sess.ID, nil)
	})
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: sessions.CookieName(c.Listener), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return ok(w, nil)
}

// stepUpBegin starts a passkey check for an already signed-in person.
func (a *App) stepUpBegin(kind string, hash []byte) authedFunc {
	return func(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
		ctx := r.Context()
		if err := c.User.LoadCredentials(ctx, a.DB); err != nil {
			return err
		}
		opts, data, err := a.Passkeys.BeginLogin(c.User, a.origin(c.Listener))
		if err != nil {
			return err
		}
		id, err := sessions.SaveCeremony(ctx, a.DB, &sessions.Ceremony{Kind: kind, UserID: c.User.ID, SessionID: c.Sess.ID,
			ActionHash: hash, Data: *data}, a.Now())
		if err != nil {
			return err
		}
		return ok(w, ceremonyReply{id, opts})
	}
}

func (a *App) stepUpFinish(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in passkeyProof
	if err := decode(w, r, 64<<10, &in); err != nil {
		return err
	}
	if err := a.checkPasskey(r, c, "stepup", in, nil); err != nil {
		return err
	}
	return ok(w, map[string]int64{"validUntil": db.Unix(a.Now().Add(stepUpWindow))})
}

// Actions that need an action-bound passkey check, and the parameters that
// are bound into the challenge (in this order).
var boundActions = map[string][]string{
	"lockdown.start":       {"reason"},
	"lockdown.lift":        {},
	"approval.approve":     {"id"},
	"user.suspend":         {"id"},
	"user.force_signout":   {"id"},
	"user.remove":          {"id"},
	"passkey.remove":       {"id"},
	"session.end_all":      {},
	"device.enroll":        {"userId", "fingerprint"},
	"device.revoke":        {"id"},
	"request.revoke_all":   {"userId"},
	"request.appoint":      {"userId"},
	"request.remove_admin": {"userId"},
	"request.policy":       {"key", "value"},
	"mp.change":            {},
	"request.restore":      {"file"},
	"request.transfer":     {"userId"},
	"transfer.accept":      {"id"},
	"transfer.cancel":      {"id"},
	"request.recovery":     {},
	"recovery.drill":       {},
	"request.decommission": {},
	"decommission.cancel":  {},
}

func actionHash(action string, params map[string]string) []byte {
	b := enc.New("sp1-action").Str(action)
	for _, k := range boundActions[action] {
		b.Str(k).Str(params[k])
	}
	h := sha256.Sum256(b.Out())
	return h[:]
}

func (a *App) actionBegin(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	var in struct {
		Action string            `json:"action"`
		Params map[string]string `json:"params"`
	}
	if err := decode(w, r, 8<<10, &in); err != nil {
		return err
	}
	keys, known := boundActions[in.Action]
	if !known || len(in.Params) != len(keys) {
		return errBadRequest
	}
	for _, k := range keys {
		if _, ok := in.Params[k]; !ok {
			return errBadRequest
		}
	}
	return a.stepUpBegin("action", actionHash(in.Action, in.Params))(w, r, c)
}

// checkPasskey consumes a ceremony and verifies the assertion. For kind
// "action" the ceremony must have been started for exactly this action.
// It commits on its own, so a used challenge stays used even if the action
// then fails.
func (a *App) checkPasskey(r *http.Request, c *reqCtx, kind string, in passkeyProof, hash []byte) error {
	ctx, now := r.Context(), a.Now()
	cer, err := sessions.TakeCeremony(ctx, a.DB, in.Ceremony, kind, c.Sess.ID, hash, now)
	if err != nil {
		return err
	}
	if err := c.User.LoadCredentials(ctx, a.DB); err != nil {
		return err
	}
	_, cred, err := a.Passkeys.FinishLogin(c.User, cer.Data, in.Credential, nil)
	if err != nil {
		return errPasskey
	}
	return db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		if err := users.UpdateCredential(ctx, tx, cred, now); err != nil {
			return err
		}
		if err := sessions.MarkStepUp(ctx, tx, c.Sess.ID, now); err != nil {
			return err
		}
		c.Sess.StepUpAt = db.Unix(now)
		return a.record(ctx, tx, r, c, "auth.reauth", "session", c.Sess.ID, map[string]string{"kind": kind})
	})
}

// requireAction verifies the action-bound passkey proof sent with a request.
func (a *App) requireAction(r *http.Request, c *reqCtx, proof *passkeyProof, action string, params map[string]string) error {
	if proof == nil || proof.Ceremony == "" {
		return errStepUp
	}
	return a.checkPasskey(r, c, "action", *proof, actionHash(action, params))
}

func setSessionCookie(w http.ResponseWriter, listener, tok string) {
	http.SetCookie(w, &http.Cookie{Name: sessions.CookieName(listener), Value: tok, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode})
}

// record appends an audit event for the signed-in person.
func (a *App) record(ctx context.Context, tx *sql.Tx, r *http.Request, c *reqCtx, action, ttype, tid string, detail map[string]string) error {
	_, err := audit.Append(ctx, tx, a.Now(), audit.Event{ActorID: c.User.ID, ActorLabel: label(c.User), Action: action,
		TargetType: ttype, TargetID: tid, Device: firstNonEmpty(c.Device, c.Sess.Client), Network: a.network(r), Detail: detail})
	return err
}

func label(u *users.User) string { return firstNonEmpty(u.Name, u.Email) }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
