package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"steelpass/internal/audit"
	"steelpass/internal/backup"
	"steelpass/internal/db"
)

// steelpass backup -config FILE  (run by the systemd timer)
func backupCmd(args []string) error {
	cfg, d, err := open("backup", args, nil)
	if err != nil {
		return err
	}
	defer d.Close()
	if cfg.BackupRecipient == "" || cfg.BackupDir == "" {
		return errors.New("set backup_recipient (age1…) and backup_dir in the config")
	}
	res, err := backup.Create(context.Background(), d, cfg.DataDir, cfg.BackupDir, cfg.BackupRecipient, "scheduled", time.Now())
	if err != nil {
		return err
	}
	fmt.Printf("backup %s (%d bytes, snapshot sha256 %s)\n", res.File, res.Bytes, res.SHA256)
	return nil
}

// steelpass restore-test -config FILE -identity KEYFILE [-backup NAME]
// Decrypts into a temporary directory, checks, records the result, deletes the copy.
func restoreTestCmd(args []string) error {
	var identity, file string
	cfg, d, err := open("restore-test", args, func(fs *flag.FlagSet) {
		fs.StringVar(&identity, "identity", "", "age identity file (keep it offline; it is not stored)")
		fs.StringVar(&file, "backup", "", "backup file name (default: newest)")
	})
	if err != nil {
		return err
	}
	defer d.Close()
	ids, err := backup.ReadIdentities(identity)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	if err := backup.RestoreTest(context.Background(), d, cfg.DataDir, cfg.BackupDir, file, ids, time.Now()); err != nil {
		return fmt.Errorf("restore test FAILED: %w", err)
	}
	fmt.Println("restore test passed")
	return nil
}

// steelpass restore -config FILE -backup NAME -identity KEYFILE -token TOKEN
// Needs an approved restore request (its one-time token) and a stopped server.
// The current database is kept as steelpass.db.pre-restore-<time>.
func restoreCmd(args []string) error {
	var identity, file, token string
	cfg, d, err := open("restore", args, func(fs *flag.FlagSet) {
		fs.StringVar(&identity, "identity", "", "age identity file")
		fs.StringVar(&file, "backup", "", "backup file name from the approved request")
		fs.StringVar(&token, "token", "", "one-time token shown to the approving Owner")
	})
	if err != nil {
		return err
	}
	unlock, err := db.Lock(cfg.DataDir)
	if err != nil {
		_ = d.Close()
		return err
	}
	defer unlock()
	ctx, now := context.Background(), time.Now()
	ids, err := backup.ReadIdentities(identity)
	if err != nil {
		_ = d.Close()
		return fmt.Errorf("identity: %w", err)
	}
	h := sha256.Sum256([]byte(token))
	var approval string
	err = d.QueryRowContext(ctx, `SELECT approval_id FROM restore_tokens WHERE token_hash = ? AND file = ? AND used_at IS NULL AND created_at > ?`,
		h[:], file, db.Unix(now.Add(-24*time.Hour))).Scan(&approval)
	if err != nil {
		_ = d.Close()
		return errors.New("token is not valid for this backup (used, older than 24 hours, or for another file)")
	}
	want, err := backup.Expected(ctx, d, file)
	if err != nil {
		_ = d.Close()
		return err
	}
	restored := filepath.Join(cfg.DataDir, ".restore-"+now.UTC().Format("20060102T150405Z")+".db")
	got, err := backup.Decrypt(cfg.BackupDir, file, ids, restored)
	if err == nil && got != want {
		err = errors.New("checksum mismatch")
	}
	var events int64
	if err == nil {
		events, err = backup.Check(ctx, restored)
	}
	if err != nil {
		_ = os.Remove(restored)
		_ = d.Close()
		return fmt.Errorf("backup failed its checks, nothing changed: %w", err)
	}
	// Spend the token and record the restore in the database being replaced.
	err = db.Tx(ctx, d, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE restore_tokens SET used_at = ? WHERE token_hash = ?", db.Unix(now), h[:]); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, now, audit.Event{ActorID: "system", ActorLabel: "restore", Action: "backup.restore", TargetType: "backup", TargetID: file,
			Device: "server", Network: "Loopback", Detail: map[string]string{"step": "replaced", "approval": approval}})
		return err
	})
	_ = d.Close()
	if err != nil {
		_ = os.Remove(restored)
		return err
	}
	live := filepath.Join(cfg.DataDir, "steelpass.db")
	aside := live + ".pre-restore-" + now.UTC().Format("20060102T150405Z")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(live + suffix); err == nil {
			if err := os.Rename(live+suffix, aside+suffix); err != nil {
				return err
			}
		}
	}
	if err := os.Rename(restored, live); err != nil {
		return err
	}
	nd, err := db.Open(ctx, live)
	if err != nil {
		return err
	}
	defer nd.Close()
	err = db.Tx(ctx, nd, func(tx *sql.Tx) error {
		_, err := audit.Append(ctx, tx, now, audit.Event{ActorID: "system", ActorLabel: "restore", Action: "backup.restore", TargetType: "backup", TargetID: file,
			Device: "server", Network: "Loopback", Detail: map[string]string{"step": "restored", "approval": approval, "previous": filepath.Base(aside)}})
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("restored %s (%d audit events verified). Previous database kept as %s. Start the service again.\n", file, events, filepath.Base(aside))
	return nil
}
