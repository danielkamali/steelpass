// Package app wires the HTTP API: two listeners, the middleware chain, and
// handlers. Domain rules live in the other internal packages; handlers check
// who may do what and record every action in the audit log.
package app

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"steelpass/internal/approvals"
	"steelpass/internal/audit"
	"steelpass/internal/cfaccess"
	"steelpass/internal/config"
	"steelpass/internal/db"
	"steelpass/internal/ratelimit"
	"steelpass/internal/sessions"
)

const (
	ListenerPublic = "public"
	ListenerMgmt   = "mgmt"
)

// AccessVerifier checks Cloudflare Access tokens (cfaccess.Verifier in production).
type AccessVerifier interface {
	Verify(token string, now time.Time) (*cfaccess.Claims, error)
}

type App struct {
	Cfg      *config.Config
	DB       *sql.DB
	Access   AccessVerifier
	Passkeys Passkeys
	AuditKey ed25519.PrivateKey
	Static   fs.FS // built frontend; nil in API tests
	Now      func() time.Time
	Log      *slog.Logger

	authLimit       *ratelimit.Limiter // per person (public) or per IP (management)
	authIPLimit     *ratelimit.Limiter // per IP on the public listener, against floods
	inviteLimit     *ratelimit.Limiter // all invite requests per address
	inviteFailLimit *ratelimit.Limiter // wrong or dead links per address
	unlockLimit     *ratelimit.Limiter
}

func New(cfg *config.Config, d *sql.DB, access AccessVerifier, pk Passkeys, auditKey ed25519.PrivateKey, log *slog.Logger) *App {
	return &App{Cfg: cfg, DB: d, Access: access, Passkeys: pk, AuditKey: auditKey, Now: time.Now, Log: log,
		authLimit:       ratelimit.New(10, time.Minute),
		authIPLimit:     ratelimit.New(300, time.Minute),
		inviteLimit:     ratelimit.New(120, time.Hour),
		inviteFailLimit: ratelimit.New(5, time.Hour),
		unlockLimit:     ratelimit.New(20, time.Minute),
	}
}

// PublicHandler serves member traffic arriving through cloudflared.
func (a *App) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	a.authRoutes(mux, ListenerPublic)
	a.setupRoutes(mux)
	a.meRoutes(mux, ListenerPublic)
	a.vaultRoutes(mux)
	a.shareRoutes(mux)
	a.custodianRoutes(mux)
	a.trustRoutes(mux, ListenerPublic)
	a.static(mux)
	mux.HandleFunc("/", notFound)
	return a.headers(a.cloudflare(a.csrf(ListenerPublic, mux)))
}

// MgmtHandler serves the management area over WireGuard (decision B2/P1).
func (a *App) MgmtHandler() http.Handler {
	mux := http.NewServeMux()
	a.authRoutes(mux, ListenerMgmt)
	a.meRoutes(mux, ListenerMgmt)
	a.adminRoutes(mux)
	a.ownerRoutes(mux)
	a.dashboardRoutes(mux)
	a.transferRoutes(mux)
	a.recoveryRoutes(mux)
	a.trustRoutes(mux, ListenerMgmt)
	a.static(mux)
	mux.HandleFunc("/", notFound)
	return a.headers(a.allowlist(a.csrf(ListenerMgmt, mux)))
}

// Background runs housekeeping once a minute until ctx ends.
func (a *App) Background(ctx context.Context, reload func() error) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		a.housekeeping(ctx, reload)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *App) housekeeping(ctx context.Context, reload func() error) {
	now := a.Now()
	if reload != nil {
		if err := reload(); err != nil {
			a.Log.Error("reload access keys", "err", err)
		}
	}
	err := db.Tx(ctx, a.DB, func(tx *sql.Tx) error {
		due, err := approvals.ExpireDue(ctx, tx, now)
		if err != nil {
			return err
		}
		for _, r := range due {
			if _, err := audit.Append(ctx, tx, now, audit.Event{ActorID: "system", ActorLabel: "system",
				Action: "approval.expire", TargetType: "approval", TargetID: r.ID, Device: "server", Network: "Loopback",
				Detail: map[string]string{"kind": r.Kind}}); err != nil {
				return err
			}
		}
		expired, err := expireTransfers(ctx, tx, db.Unix(now))
		if err != nil {
			return err
		}
		for _, id := range expired {
			if _, err := audit.Append(ctx, tx, now, audit.Event{ActorID: "system", ActorLabel: "system",
				Action: "transfer.cancel", TargetType: "transfer", TargetID: id, Device: "server", Network: "Loopback",
				Detail: map[string]string{"reason": "expired"}}); err != nil {
				return err
			}
		}
		return sessions.PurgeCeremonies(ctx, tx, now)
	})
	if err != nil {
		a.Log.Error("housekeeping", "err", err)
	}
}
