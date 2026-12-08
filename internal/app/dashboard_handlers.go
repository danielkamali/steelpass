package app

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"steelpass/internal/audit"
	"steelpass/internal/backup"
	"steelpass/internal/db"
	"steelpass/internal/lockdown"
)

// Version is set at build time (-ldflags "-X steelpass/internal/app.Version=…").
var Version = "dev"

var started = time.Now()

func (a *App) dashboardRoutes(mux *http.ServeMux) {
	m := ListenerMgmt
	mux.HandleFunc("GET /api/admin/dashboard", a.auth(m, adminRole, a.dashboard))
	mux.HandleFunc("GET /api/admin/health", a.auth(m, adminRole, a.health))
	mux.HandleFunc("POST /api/admin/backup", a.auth(m, adminRole, a.backupNow))
	mux.HandleFunc("GET /api/owner/lockdown", a.auth(m, ownerRole, a.lockdownStats))
}

// auditSummary: event count, head hash and the last verify result recorded.
func auditSummary(ctx context.Context, q db.Q) (int64, []byte, map[string]any, error) {
	var n int64
	var head []byte
	err := q.QueryRowContext(ctx, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&n, &head)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil, err
	}
	rows, err := audit.List(ctx, q, audit.Filter{Prefix: "audit.verify", Limit: 1})
	if err != nil {
		return 0, nil, nil, err
	}
	var last map[string]any
	if len(rows) > 0 {
		last = map[string]any{"at": rows[0].At, "result": rows[0].Detail["result"], "events": rows[0].Detail["events"]}
	}
	return n, head, last, nil
}

func count(ctx context.Context, q db.Q, query string, args ...any) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}

type dayCount struct {
	Day  int64 `json:"day"` // Unix time of local midnight
	OK   int64 `json:"ok"`
	Fail int64 `json:"fail"`
}

// dashboard returns the numbers on the management dashboard. Everything is
// metadata; nothing here comes from a vault.
func (a *App) dashboard(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx, now := r.Context(), a.Now()
	t := db.Unix(now)
	q := func(query string, args ...any) int64 {
		n, err := count(ctx, a.DB, query, args...)
		if err != nil {
			a.Log.Error("dashboard count", "err", err)
		}
		return n
	}
	out := map[string]any{
		"people":           q("SELECT count(*) FROM users WHERE status != 'removed'"),
		"devices":          q("SELECT count(*) FROM devices WHERE revoked_at IS NULL"),
		"devicesStale":     q("SELECT count(*) FROM devices WHERE revoked_at IS NULL AND COALESCE(last_seen_at, enrolled_at) < ?", t-60*86400),
		"pendingInvites":   q("SELECT count(*) FROM invites WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ? AND is_bootstrap = 0", t),
		"invitesSoon":      q("SELECT count(*) FROM invites WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ? AND expires_at <= ? AND is_bootstrap = 0", t, t+86400),
		"failed24h":        q("SELECT count(*) FROM audit_events WHERE action = 'auth.fail' AND at > ?", t-86400),
		"failed14d":        q("SELECT count(*) FROM audit_events WHERE action = 'auth.fail' AND at > ?", t-14*86400),
		"onePasskey":       q("SELECT count(*) FROM users u WHERE u.status = 'active' AND (SELECT count(*) FROM passkeys p WHERE p.user_id = u.id) < 2"),
		"approvalsWaiting": q("SELECT count(*) FROM approvals WHERE status = 'pending' AND expires_at > ? AND requested_by != ?", t, c.User.ID),
		"rotationPending":  q("SELECT count(*) FROM folders WHERE rotation_pending = 1"),
	}
	total, head, lastVerify, err := auditSummary(ctx, a.DB)
	if err != nil {
		return err
	}
	out["auditEvents"], out["auditHead"], out["lastVerify"] = total, head, lastVerify
	var lastBackup sql.NullInt64
	var lastBytes sql.NullInt64
	_ = a.DB.QueryRowContext(ctx, "SELECT started_at, bytes FROM backups WHERE kind != 'restore-test' AND result = 'ok' ORDER BY started_at DESC LIMIT 1").Scan(&lastBackup, &lastBytes)
	out["lastBackup"] = map[string]int64{"at": lastBackup.Int64, "bytes": lastBytes.Int64}

	// Sign-ins per local day for the last 14 days.
	loc := time.Local
	midnight := time.Date(now.In(loc).Year(), now.In(loc).Month(), now.In(loc).Day(), 0, 0, 0, 0, loc)
	days := make([]dayCount, 14)
	for i := range days {
		start := midnight.AddDate(0, 0, i-13)
		end := start.AddDate(0, 0, 1)
		days[i] = dayCount{Day: start.Unix(),
			OK:   q("SELECT count(*) FROM audit_events WHERE action = 'auth.signin' AND at >= ? AND at < ?", start.Unix(), end.Unix()),
			Fail: q("SELECT count(*) FROM audit_events WHERE action = 'auth.fail' AND at >= ? AND at < ?", start.Unix(), end.Unix())}
	}
	out["signins"] = days
	recent, err := audit.List(ctx, a.DB, audit.Filter{Limit: 5})
	if err != nil {
		return err
	}
	out["recent"] = recent
	return ok(w, out)
}

// health is the Backups and health screen. Backup history and restore tests
// fill in with the phase 6 backup commands.
func (a *App) health(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx := r.Context()
	dbBytes := int64(0)
	for _, suffix := range []string{"", "-wal"} {
		if st, err := os.Stat(filepath.Join(a.Cfg.DataDir, "steelpass.db"+suffix)); err == nil {
			dbBytes += st.Size()
		}
	}
	rows, err := a.DB.QueryContext(ctx, "SELECT started_at, kind, file, COALESCE(bytes, 0), result, note FROM backups ORDER BY started_at DESC, rowid DESC LIMIT 30")
	if err != nil {
		return err
	}
	defer rows.Close()
	type backup struct {
		At     int64  `json:"at"`
		Kind   string `json:"kind"`
		File   string `json:"file"`
		Bytes  int64  `json:"bytes"`
		Result string `json:"result"`
		Note   string `json:"note"`
	}
	hist := []backup{}
	for rows.Next() {
		var b backup
		if err := rows.Scan(&b.At, &b.Kind, &b.File, &b.Bytes, &b.Result, &b.Note); err != nil {
			return err
		}
		hist = append(hist, b)
	}
	_, _, lastVerify, err := auditSummary(ctx, a.DB)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{
		"version": Version, "startedAt": started.Unix(), "databaseBytes": dbBytes, "backups": hist, "lastVerify": lastVerify,
		"backupsConfigured": a.Cfg.BackupRecipient != "", "tunnel": a.tunnelStatus(ctx),
	})
}

// tunnelStatus asks cloudflared's metrics endpoint on loopback (decision B1).
// It is the app's only network request, and only to 127.0.0.1.
func (a *App) tunnelStatus(ctx context.Context) map[string]string {
	addr := a.Cfg.CloudflaredMetrics
	if addr == "" {
		return map[string]string{"status": "unknown", "detail": "cloudflared metrics address not configured"}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/ready", nil)
	if err != nil {
		return map[string]string{"status": "unknown", "detail": "bad metrics address"}
	}
	if host, _, err := splitHost(addr); err != nil || !isLoopback(host) {
		return map[string]string{"status": "unknown", "detail": "metrics address must be loopback"}
	}
	res, err := http.DefaultClient.Do(req) // #nosec G107 -- loopback address from config, checked above
	if err != nil {
		return map[string]string{"status": "down", "detail": "cloudflared is not answering"}
	}
	_ = res.Body.Close()
	if res.StatusCode == http.StatusOK {
		return map[string]string{"status": "healthy", "detail": "connected to Cloudflare"}
	}
	return map[string]string{"status": "degraded", "detail": "cloudflared reports not ready"}
}

func (a *App) lockdownStats(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	ctx, t := r.Context(), db.Unix(a.Now())
	ld, err := lockdown.Get(ctx, a.DB)
	if err != nil {
		return err
	}
	sess, _ := count(ctx, a.DB, "SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND absolute_expiry > ? AND id != ?", t, c.Sess.ID)
	devs, _ := count(ctx, a.DB, "SELECT count(DISTINCT COALESCE(device_id, id)) FROM sessions WHERE revoked_at IS NULL AND absolute_expiry > ? AND id != ?", t, c.Sess.ID)
	people, _ := count(ctx, a.DB, "SELECT count(*) FROM users WHERE status = 'active' AND role != 'owner'")
	owners, _ := count(ctx, a.DB, "SELECT count(*) FROM users WHERE status = 'active' AND role = 'owner'")
	inv, _ := count(ctx, a.DB, "SELECT count(*) FROM invites WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ?", t)
	return ok(w, map[string]any{"state": ld, "sessions": sess, "devices": devs, "people": people, "owners": owners, "invites": inv})
}

func splitHost(hostport string) (string, string, error) { return net.SplitHostPort(hostport) }

func isLoopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// backupNow makes an encrypted backup right away. The server has only the
// age recipient (public key), so this can't be used to read a backup.
func (a *App) backupNow(w http.ResponseWriter, r *http.Request, c *reqCtx) error {
	if a.Cfg.BackupRecipient == "" || a.Cfg.BackupDir == "" {
		return fail(http.StatusConflict, "backup_not_configured")
	}
	if err := db.Tx(r.Context(), a.DB, func(tx *sql.Tx) error {
		return a.record(r.Context(), tx, r, c, "backup.start", "backup", "", map[string]string{"kind": "manual"})
	}); err != nil {
		return err
	}
	res, err := backup.Create(r.Context(), a.DB, a.Cfg.DataDir, a.Cfg.BackupDir, a.Cfg.BackupRecipient, "manual", a.Now())
	if err != nil {
		a.Log.Error("backup failed", "err", err)
		return fail(http.StatusInternalServerError, "backup_failed")
	}
	return ok(w, map[string]any{"file": res.File, "bytes": res.Bytes})
}
