package backup

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"

	"steelpass/internal/audit"
	"steelpass/internal/db"
)

func setup(t *testing.T) (*sql.DB, string, string, *age.HybridIdentity) {
	t.Helper()
	dir := t.TempDir()
	d, err := db.Open(context.Background(), filepath.Join(dir, "steelpass.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	_ = db.Tx(context.Background(), d, func(tx *sql.Tx) error {
		_, err := audit.Append(context.Background(), tx, time.Now(), audit.Event{ActorID: "system", ActorLabel: "t", Action: "org.bootstrap"})
		return err
	})
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return d, dir, filepath.Join(dir, "backups"), id
}

func lastTest(t *testing.T, d *sql.DB) (string, string) {
	var result, note string
	if err := d.QueryRow("SELECT result, note FROM backups WHERE kind = 'restore-test' ORDER BY rowid DESC LIMIT 1").Scan(&result, &note); err != nil {
		t.Fatal(err)
	}
	return result, note
}

func TestBackupAndRestoreTest(t *testing.T) {
	d, dataDir, dir, id := setup(t)
	ctx, now := context.Background(), time.Now()
	res, err := Create(ctx, d, dataDir, dir, id.Recipient().String(), "manual", now)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, res.File))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("backup file mode %o", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, res.File))
	if string(raw[:21]) != "age-encryption.org/v1" {
		t.Fatal("backup is not age-encrypted")
	}
	if left, _ := filepath.Glob(filepath.Join(dataDir, ".snapshot-*")); len(left) != 0 {
		t.Fatal("unencrypted snapshot left behind")
	}
	if err := RestoreTest(ctx, d, dataDir, dir, "", []age.Identity{id}, now); err != nil {
		t.Fatal(err)
	}
	if r, note := lastTest(t, d); r != "ok" {
		t.Fatal(note)
	}
	if left, _ := filepath.Glob(filepath.Join(dataDir, ".restore-test-*")); len(left) != 0 {
		t.Fatal("restored copy left behind")
	}
}

func TestRestoreTestFailures(t *testing.T) {
	d, dataDir, dir, id := setup(t)
	ctx, now := context.Background(), time.Now()
	res, err := Create(ctx, d, dataDir, dir, id.Recipient().String(), "manual", now)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := age.GenerateHybridIdentity()
	if err := RestoreTest(ctx, d, dataDir, dir, res.File, []age.Identity{other}, now); err == nil {
		t.Fatal("wrong identity accepted")
	}
	if r, _ := lastTest(t, d); r != "failed" {
		t.Fatal("failure not recorded")
	}
	// Flip a byte in the ciphertext: age's authentication must catch it.
	p := filepath.Join(dir, res.File)
	b, _ := os.ReadFile(p)
	b[len(b)-20] ^= 1
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreTest(ctx, d, dataDir, dir, res.File, []age.Identity{id}, now); err == nil {
		t.Fatal("tampered backup passed")
	}
	if _, err := Create(ctx, d, dataDir, dir, "not-a-key", "manual", now); err == nil {
		t.Fatal("bad recipient accepted")
	}
	//lint:ignore SA1019 deliberately a classic key: it must be refused
	classic, _ := age.GenerateX25519Identity()
	if _, err := Create(ctx, d, dataDir, dir, classic.Recipient().String(), "manual", now); err == nil {
		t.Fatal("non-post-quantum recipient accepted")
	}
	var failed int
	_ = d.QueryRow("SELECT count(*) FROM backups WHERE kind = 'manual' AND result = 'failed'").Scan(&failed)
	if failed != 2 {
		t.Fatal("failed backup not recorded")
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "steelpass-20250101T000000Z.db.age")
	keep := filepath.Join(dir, "steelpass-20991231T000000Z.db.age")
	other := filepath.Join(dir, "notes.txt")
	for _, f := range []string{old, keep, other} {
		_ = os.WriteFile(f, []byte("x"), 0o600)
	}
	past := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(old, past, past)
	_ = os.Chtimes(other, past, past)
	if err := prune(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]bool{old: false, keep: true, other: true} {
		if _, err := os.Stat(f); (err == nil) != want {
			t.Errorf("%s exists=%v, want %v", filepath.Base(f), err == nil, want)
		}
	}
}

func TestLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	unlock, err := db.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Lock(dir); err == nil {
		t.Fatal("second lock succeeded")
	}
	unlock()
	again, err := db.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
