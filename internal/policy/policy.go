// Package policy holds organization settings that owners change through
// four-eyes approval. Only the listed values are accepted.
package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"steelpass/internal/db"
)

type setting struct {
	Allowed []string
	Default string
}

// Settings mirrors the design's policy screen, with decisions A6 and A7
// applied (8 h / 15 min defaults; no "1 passkey" option).
var Settings = map[string]setting{
	"passkeys_min":     {[]string{"2", "3"}, "2"},
	"session_absolute": {[]string{"8h", "12h", "24h"}, "8h"},
	"session_idle":     {[]string{"5m", "10m", "15m", "30m"}, "15m"},
	"invite_expiry":    {[]string{"24h", "72h", "168h"}, "24h"},
	"clipboard_clear":  {[]string{"15s", "30s", "60s"}, "30s"},
	"require_device":   {[]string{"on", "off"}, "on"},
}

type Policy struct {
	PasskeysMin     int
	SessionAbsolute time.Duration
	SessionIdle     time.Duration
	InviteExpiry    time.Duration
	ClipboardClear  time.Duration
	RequireDevice   bool
}

var ErrNotAllowed = errors.New("value not allowed for this setting")

func Validate(key, value string) error {
	s, ok := Settings[key]
	if !ok || !slices.Contains(s.Allowed, value) {
		return ErrNotAllowed
	}
	return nil
}

// Set writes one setting. Callers must have gone through approvals.
func Set(ctx context.Context, q db.Q, key, value string) error {
	if err := Validate(key, value); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT INTO policy (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func Raw(ctx context.Context, q db.Q) (map[string]string, error) {
	out := map[string]string{}
	for k, s := range Settings {
		out[k] = s.Default
	}
	rows, err := q.QueryContext(ctx, "SELECT key, value FROM policy")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if Validate(k, v) == nil {
			out[k] = v
		}
	}
	return out, rows.Err()
}

func Load(ctx context.Context, q db.Q) (Policy, error) {
	m, err := Raw(ctx, q)
	if err != nil {
		return Policy{}, err
	}
	p := Policy{RequireDevice: m["require_device"] == "on"}
	if _, err := fmt.Sscan(m["passkeys_min"], &p.PasskeysMin); err != nil {
		return Policy{}, err
	}
	for _, d := range []struct {
		key string
		dst *time.Duration
	}{{"session_absolute", &p.SessionAbsolute}, {"session_idle", &p.SessionIdle},
		{"invite_expiry", &p.InviteExpiry}, {"clipboard_clear", &p.ClipboardClear}} {
		if *d.dst, err = time.ParseDuration(m[d.key]); err != nil {
			return Policy{}, err
		}
	}
	return p, nil
}
