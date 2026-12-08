// Package backup makes age-encrypted snapshots of the database, tests that
// they restore, and restores one after an approved request (decision B6).
// The server only ever holds the age *recipient* (public key). Decrypting
// needs the identity file, which the operator keeps offline and passes to
// restore-test or restore when running them.
package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"

	"steelpass/internal/audit"
	"steelpass/internal/db"
	"steelpass/internal/ids"
)

const Retention = 30 * 24 * time.Hour

var nameRe = regexp.MustCompile(`^steelpass-\d{8}T\d{6}Z\.db\.age$`)

type Result struct {
	File   string
	Bytes  int64
	SHA256 string
}

func event(action, id string, detail map[string]string) audit.Event {
	return audit.Event{ActorID: "system", ActorLabel: "backup", Action: action, TargetType: "backup", TargetID: id, Device: "server", Network: "Loopback", Detail: detail}
}

func record(ctx context.Context, d *sql.DB, now time.Time, kind, file string, n int64, sum, result, note string, ev audit.Event) error {
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO backups (id, started_at, kind, file, bytes, sha256, result, note) VALUES (?,?,?,?,?,?,?,?)`,
			ids.New(), db.Unix(now), kind, file, n, sum, result, note); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, now, ev)
		return err
	})
}

// Create snapshots the database, encrypts it to the recipient, records the
// result (success or failure) and prunes backups older than Retention.
func Create(ctx context.Context, d *sql.DB, dataDir, dir, recipient, kind string, now time.Time) (*Result, error) {
	res, err := create(ctx, d, dataDir, dir, recipient, now)
	if err != nil {
		_ = record(ctx, d, now, kind, "", 0, "", "failed", trim(err.Error()), event("backup.fail", "", map[string]string{"error": trim(err.Error())}))
		return nil, err
	}
	err = record(ctx, d, now, kind, res.File, res.Bytes, res.SHA256, "ok", "", event("backup.complete", res.File,
		map[string]string{"bytes": fmt.Sprint(res.Bytes), "sha256": res.SHA256}))
	if err != nil {
		return nil, err
	}
	return res, prune(dir, now)
}

func create(ctx context.Context, d *sql.DB, dataDir, dir, recipient string, now time.Time) (*Result, error) {
	// Post-quantum hybrid recipients only (age1pq1…): backups are long-lived,
	// and a recording made today shouldn't open to a future quantum computer.
	rcps, err := age.ParsePostQuantumRecipients(strings.NewReader(strings.TrimSpace(recipient)))
	if err != nil || len(rcps) != 1 {
		return nil, errors.New("backup_recipient must be one post-quantum age public key (age1pq1…, from age-keygen 1.4 or later)")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	snap := filepath.Join(dataDir, ".snapshot-"+ids.New()+".db")
	defer os.Remove(snap)
	// VACUUM INTO writes a consistent copy while the server keeps running.
	if _, err := d.ExecContext(ctx, "VACUUM INTO ?", snap); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	if err := os.Chmod(snap, 0o600); err != nil {
		return nil, err
	}
	name := "steelpass-" + now.UTC().Format("20060102T150405Z") + ".db.age"
	final := filepath.Join(dir, name)
	tmp := final + ".partial"
	in, err := os.Open(snap) // #nosec G304 -- path built above
	if err != nil {
		return nil, err
	}
	defer in.Close()
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	w, err := age.Encrypt(out, rcps...)
	if err == nil {
		_, err = io.Copy(w, io.TeeReader(in, h))
	}
	if err == nil {
		err = w.Close()
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return nil, err
	}
	st, err := os.Stat(final)
	if err != nil {
		return nil, err
	}
	return &Result{File: name, Bytes: st.Size(), SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func prune(dir string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !nameRe.MatchString(e.Name()) {
			continue
		}
		if now.Sub(info.ModTime()) > Retention {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// Decrypt writes the plaintext snapshot of file to dst (mode 0600) and
// returns its SHA-256. identities come from the operator's identity file.
func Decrypt(dir, file string, identities []age.Identity, dst string) (string, error) {
	if !nameRe.MatchString(file) {
		return "", errors.New("not a SteelPass backup file name")
	}
	in, err := os.Open(filepath.Join(dir, file)) // #nosec G304 -- name checked against nameRe
	if err != nil {
		return "", err
	}
	defer in.Close()
	r, err := age.Decrypt(in, identities...)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- caller-chosen temp path
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return hex.EncodeToString(h.Sum(nil)), err
}

func ReadIdentities(path string) ([]age.Identity, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied identity file
	if err != nil {
		return nil, err
	}
	return age.ParseIdentities(bytes.NewReader(b))
}

// Check opens a restored snapshot and runs SQLite's integrity check and the
// audit chain verification. It returns the number of audit events.
func Check(ctx context.Context, path string) (int64, error) {
	d, err := db.Open(ctx, path)
	if err != nil {
		return 0, err
	}
	defer d.Close()
	var res string
	if err := d.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&res); err != nil {
		return 0, err
	}
	if res != "ok" {
		return 0, fmt.Errorf("integrity check: %s", res)
	}
	n, _, err := audit.Verify(ctx, d)
	return n, err
}

// Latest returns the newest successful backup recorded in the database.
func Latest(ctx context.Context, q db.Q) (file, sum string, err error) {
	err = q.QueryRowContext(ctx, "SELECT file, sha256 FROM backups WHERE result = 'ok' AND kind != 'restore-test' ORDER BY started_at DESC LIMIT 1").Scan(&file, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", errors.New("no backups recorded yet")
	}
	return file, sum, err
}

// Expected returns the recorded SHA-256 of a backup file.
func Expected(ctx context.Context, q db.Q, file string) (string, error) {
	var sum string
	err := q.QueryRowContext(ctx, "SELECT sha256 FROM backups WHERE file = ? AND result = 'ok'", file).Scan(&sum)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("this backup is not recorded as successful")
	}
	return sum, err
}

// RestoreTest decrypts a backup into a private temporary directory, checks
// its hash, integrity and audit chain, records the result, and deletes the
// copy. Live data is never touched.
func RestoreTest(ctx context.Context, d *sql.DB, dataDir, dir, file string, ids []age.Identity, now time.Time) error {
	var want string
	var err error
	if file == "" {
		file, want, err = Latest(ctx, d)
	} else {
		want, err = Expected(ctx, d, file)
	}
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(dataDir, ".restore-test-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	n, err := func() (int64, error) {
		path := filepath.Join(tmpDir, "restored.db")
		got, err := Decrypt(dir, file, ids, path)
		if err != nil {
			return 0, err
		}
		if got != want {
			return 0, errors.New("checksum mismatch")
		}
		return Check(ctx, path)
	}()
	result, note := "ok", fmt.Sprintf("%s restored, %d audit events verified", file, n)
	if err != nil {
		result, note = "failed", trim(err.Error())
	}
	if rerr := record(ctx, d, now, "restore-test", file, 0, want, result, note, event("restore.test", file, map[string]string{"result": result})); rerr != nil {
		return rerr
	}
	return err
}

func trim(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
