// Package devices records enrolled devices: client-certificate fingerprints
// that Cloudflare checked with mTLS (decision A5).
package devices

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"steelpass/internal/audit"
	"steelpass/internal/db"
	"steelpass/internal/ids"
)

var (
	ErrFingerprint = errors.New("not a SHA-256 certificate fingerprint")
	ErrDuplicate   = errors.New("this certificate is already enrolled")
	ErrName        = errors.New("device name needs 2 to 60 characters")
	ErrOrgReady    = errors.New("the organization is set up; enroll devices from Management, Devices")
	ErrNotOwner    = errors.New("the server command only enrolls founding owners")
)

// Normalize turns "AB:CD:..." or "abcd..." into 64 lowercase hex characters,
// or "" if it isn't a SHA-256 fingerprint.
func Normalize(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}

// Short is the device ID shown on the "device not enrolled" screen.
func Short(fp string) string {
	if len(fp) < 16 {
		return ""
	}
	u := strings.ToUpper(fp[:16])
	return u[0:4] + "-" + u[4:8] + "-" + u[8:12] + "-" + u[12:16]
}

// FingerprintPEM returns the SHA-256 of the first certificate in a PEM file,
// which is what Cloudflare reports for an mTLS client certificate.
func FingerprintPEM(b []byte) (string, error) {
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return "", ErrFingerprint
		}
		if blk.Type == "CERTIFICATE" {
			sum := sha256.Sum256(blk.Bytes)
			return hex.EncodeToString(sum[:]), nil
		}
	}
}

// Enroll stores a device for a person.
func Enroll(ctx context.Context, q db.Q, userID, name, platform, fp string, now time.Time) (string, error) {
	name = strings.TrimSpace(name)
	if len(name) < 2 || len(name) > 60 || len(platform) > 40 {
		return "", ErrName
	}
	if Normalize(fp) == "" {
		return "", ErrFingerprint
	}
	var n int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM devices WHERE cert_sha256 = ?", Normalize(fp)).Scan(&n); err != nil {
		return "", err
	}
	if n > 0 {
		return "", ErrDuplicate
	}
	id := ids.New()
	_, err := q.ExecContext(ctx, `INSERT INTO devices (id, user_id, name, platform, cert_sha256, enrolled_at) VALUES (?,?,?,?,?,?)`,
		id, userID, name, platform, Normalize(fp), db.Unix(now))
	return id, err
}

// EnrollFoundingOwner is the server-side bootstrap path: before the
// organization is ready no admin exists to enroll devices, so the
// operator enrolls the founding owners' devices from the server. Once
// the organization is ready this refuses, and enrollment goes through
// Management with an admin's passkey.
func EnrollFoundingOwner(ctx context.Context, tx *sql.Tx, email, name, platform, fp string, now time.Time) (string, error) {
	var ready int
	if err := tx.QueryRowContext(ctx, "SELECT ready FROM org WHERE id = 1").Scan(&ready); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", errors.New("run bootstrap first")
		}
		return "", err
	}
	if ready == 1 {
		return "", ErrOrgReady
	}
	var userID, role, status string
	err := tx.QueryRowContext(ctx, "SELECT id, role, status FROM users WHERE email = ?", strings.ToLower(strings.TrimSpace(email))).
		Scan(&userID, &role, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("no account with that email yet; the owner must finish the first setup step (master password and first passkey)")
	}
	if err != nil {
		return "", err
	}
	if role != "owner" || status == "removed" || status == "suspended" {
		return "", ErrNotOwner
	}
	id, err := Enroll(ctx, tx, userID, name, platform, fp, now)
	if err != nil {
		return "", err
	}
	_, err = audit.Append(ctx, tx, now, audit.Event{ActorID: "system", ActorLabel: "server command", Action: "device.enroll",
		TargetType: "device", TargetID: id, Device: "server", Network: "Loopback",
		Detail: map[string]string{"owner": userID, "path": "bootstrap"}})
	return id, err
}
