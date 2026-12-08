package app

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"

	"steelpass/internal/db"
	"steelpass/internal/devices"
	"steelpass/internal/lockdown"
	"steelpass/internal/policy"
	"steelpass/internal/sessions"
	"steelpass/internal/users"
)

// reqCtx is what an authenticated handler gets.
type reqCtx struct {
	Listener string
	Sess     *sessions.Session
	User     *users.User
	Policy   policy.Policy
	Device   string // enrolled device name, or "" on the management listener
}

type authOpts struct {
	allowSetup    bool     // people still registering their second passkey
	allowNotReady bool     // before the founding owners finish bootstrap
	roles         []string // empty = any role
}

type authedFunc func(w http.ResponseWriter, r *http.Request, c *reqCtx) error

var (
	anyRole   = authOpts{}
	adminRole = authOpts{roles: []string{users.RoleAdmin, users.RoleOwner}}
	ownerRole = authOpts{roles: []string{users.RoleOwner}}
)

// auth is the middleware order from docs/protocol.md §7: session → user
// status → lockdown → org ready → Access identity → device → role.
func (a *App) auth(listener string, o authOpts, fn authedFunc) http.HandlerFunc {
	return a.h(func(w http.ResponseWriter, r *http.Request) error {
		ctx, now := r.Context(), a.Now()
		pol, err := policy.Load(ctx, a.DB)
		if err != nil {
			return err
		}
		cookie, err := r.Cookie(sessions.CookieName(listener))
		if err != nil {
			return errUnauthorized
		}
		s, err := sessions.Lookup(ctx, a.DB, cookie.Value, listener, now, pol.SessionIdle)
		if err != nil {
			return err
		}
		u, err := users.Get(ctx, a.DB, s.UserID)
		if err != nil {
			return errUnauthorized
		}
		switch {
		case u.Status == users.StatusActive:
		case u.Status == users.StatusSetup && o.allowSetup:
		case u.Status == users.StatusSetup:
			return errSetupIncomplete // keep the session: they still need it to add a passkey
		default:
			_ = sessions.Revoke(ctx, a.DB, s.ID, now)
			return errUnauthorized
		}
		if at := decommissionAt(ctx, a.DB); at > 0 && db.Unix(now) >= at {
			return fail(http.StatusGone, "decommissioned") // after the 7-day hold nothing works; run steelpass destroy
		}
		ld, err := lockdown.Get(ctx, a.DB)
		if err != nil {
			return err
		}
		if !ld.Allows(u.Role) {
			_ = sessions.Revoke(ctx, a.DB, s.ID, now)
			return errLockdown
		}
		if listener == ListenerMgmt && u.Role == users.RoleMember {
			// Demoted while signed in to the admin console: end that session (D47).
			_ = sessions.Revoke(ctx, a.DB, s.ID, now)
			return errAdminOnly
		}
		if !o.allowNotReady {
			if ready, err := orgReady(ctx, a.DB); err != nil {
				return err
			} else if !ready {
				return errNotReady
			}
		}
		c := &reqCtx{Listener: listener, Sess: s, User: u, Policy: pol}
		if listener == ListenerPublic {
			if cl := accessClaims(r); cl == nil || !strings.EqualFold(cl.Email, u.Email) {
				return errForbidden
			}
			var devID string
			if devID, c.Device, err = a.checkDevice(ctx, r, u.ID, pol); err != nil {
				return err
			}
			if s.DeviceID != "" && devID != s.DeviceID {
				return errUnauthorized // a session stays on the device it started on
			}
		}
		if len(o.roles) > 0 && !slices.Contains(o.roles, u.Role) {
			return errForbidden
		}
		if err := sessions.Touch(ctx, a.DB, s.ID, now); err != nil {
			return err
		}
		return fn(w, r, c)
	})
}

// checkDevice enforces "Require enrolled device" (decision A5). The
// certificate fingerprint header is set by Cloudflare after mTLS; it is
// trustworthy only because the request carried a valid Access token.
func (a *App) checkDevice(ctx context.Context, r *http.Request, userID string, pol policy.Policy) (id, name string, err error) {
	fp := devices.Normalize(r.Header.Get(a.Cfg.DeviceCertHeader))
	if a.Cfg.DeviceCertHeader == "" {
		fp = ""
	}
	err = a.DB.QueryRowContext(ctx, `SELECT id, name FROM devices WHERE user_id = ? AND cert_sha256 = ? AND revoked_at IS NULL`,
		userID, fp).Scan(&id, &name)
	switch {
	case err == nil:
		_, err = a.DB.ExecContext(ctx, "UPDATE devices SET last_seen_at = ? WHERE id = ?", db.Unix(a.Now()), id)
		return id, name, err
	case !errors.Is(err, sql.ErrNoRows):
		return "", "", err
	case pol.RequireDevice:
		return "", "", &apiError{Status: http.StatusForbidden, Code: "device_not_enrolled", Extra: map[string]string{"deviceId": devices.Short(fp)}}
	}
	return "", "", nil
}

func orgReady(ctx context.Context, q db.Q) (bool, error) {
	var ready int
	err := q.QueryRowContext(ctx, "SELECT ready FROM org WHERE id = 1").Scan(&ready)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ready == 1, err
}
