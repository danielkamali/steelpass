package devices

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"steelpass/internal/db"
)

var now = time.Unix(1_765_000_000, 0)

func setup(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	for _, q := range []string{
		"INSERT INTO org (id, name, created_at) VALUES (1, 'Org', 0)",
		"INSERT INTO users (id, email, role, status, webauthn_handle, created_at) VALUES ('o1', 'owner@example.org', 'owner', 'setup_incomplete', x'01', 0)",
		"INSERT INTO users (id, email, role, status, webauthn_handle, created_at) VALUES ('m1', 'member@example.org', 'member', 'active', x'02', 0)",
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func enroll(d *sql.DB, email, fp string) error {
	ctx := context.Background()
	return db.Tx(ctx, d, func(tx *sql.Tx) error {
		_, err := EnrollFoundingOwner(ctx, tx, email, "Owner laptop", "macOS", fp, now)
		return err
	})
}

var fp1 = strings.Repeat("ab", 32)

func TestFoundingOwnerEnrollment(t *testing.T) {
	d := setup(t)
	if err := enroll(d, "Owner@Example.org", strings.ToUpper(fp1)); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = d.QueryRow("SELECT count(*) FROM audit_events WHERE action = 'device.enroll' AND actor_id = 'system'").Scan(&n)
	if n != 1 {
		t.Fatal("enrollment not audited")
	}
	if err := enroll(d, "owner@example.org", fp1); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("same certificate enrolled twice: %v", err)
	}
}

func TestOnlyOwnersAndOnlyBeforeReady(t *testing.T) {
	d := setup(t)
	if err := enroll(d, "member@example.org", fp1); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("member enrolled from the server: %v", err)
	}
	if err := enroll(d, "nobody@example.org", fp1); err == nil {
		t.Fatal("unknown email accepted")
	}
	if _, err := d.Exec("UPDATE org SET ready = 1"); err != nil {
		t.Fatal(err)
	}
	if err := enroll(d, "owner@example.org", fp1); !errors.Is(err, ErrOrgReady) {
		t.Fatalf("server enrollment allowed after setup: %v", err)
	}
}

func TestFingerprints(t *testing.T) {
	if Normalize("AB:"+strings.Repeat("CD", 31)) != "ab"+strings.Repeat("cd", 31) {
		t.Fatal("colon form not normalized")
	}
	for _, bad := range []string{"", "abcd", strings.Repeat("zz", 32), strings.Repeat("ab", 33)} {
		if Normalize(bad) != "" {
			t.Errorf("%q accepted", bad)
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1}})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	got, err := FingerprintPEM(append(keyPEM, certPEM...))
	want := sha256.Sum256(der)
	if err != nil || got != hex.EncodeToString(want[:]) {
		t.Fatalf("fingerprint %s, %v", got, err)
	}
	if _, err := FingerprintPEM([]byte("not pem")); err == nil {
		t.Fatal("garbage accepted")
	}
}
