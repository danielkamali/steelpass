package audit_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"steelpass/internal/audit"
	"steelpass/internal/db"
)

func open(t *testing.T) *sql.DB {
	t.Helper()
	d, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func add(t *testing.T, d *sql.DB, n int) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < n; i++ {
		err := db.Tx(ctx, d, func(tx *sql.Tx) error {
			_, err := audit.Append(ctx, tx, time.Unix(1_765_000_000+int64(i), 0), audit.Event{
				ActorID: "u1", ActorLabel: "Eric", Action: "auth.signin", Device: "laptop", Network: "HQ",
				Detail: map[string]string{"i": string(rune('a' + i))},
			})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestChainVerifies(t *testing.T) {
	d := open(t)
	add(t, d, 5)
	n, head, err := audit.Verify(context.Background(), d)
	if err != nil || n != 5 || len(head) != 32 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestUnknownActionRejected(t *testing.T) {
	d := open(t)
	err := db.Tx(context.Background(), d, func(tx *sql.Tx) error {
		_, err := audit.Append(context.Background(), tx, time.Now(), audit.Event{Action: "entry.read_plaintext"})
		return err
	})
	if err == nil {
		t.Fatal("unknown action accepted")
	}
}

func TestUpdateAndDeleteBlocked(t *testing.T) {
	d := open(t)
	add(t, d, 2)
	ctx := context.Background()
	if _, err := d.ExecContext(ctx, "UPDATE audit_events SET actor_label = 'x' WHERE seq = 1"); err == nil {
		t.Fatal("update allowed")
	}
	if _, err := d.ExecContext(ctx, "DELETE FROM audit_events WHERE seq = 2"); err == nil {
		t.Fatal("delete allowed")
	}
}

// Someone with raw file access can drop the triggers. Verify must still catch the edit.
func TestTamperDetected(t *testing.T) {
	ctx := context.Background()
	cases := map[string]string{
		"edited field": "UPDATE audit_events SET actor_label = 'Mallory' WHERE seq = 2",
		"deleted row":  "DELETE FROM audit_events WHERE seq = 2",
		"edited hash":  "UPDATE audit_events SET hash = zeroblob(32) WHERE seq = 3",
	}
	for name, stmt := range cases {
		t.Run(name, func(t *testing.T) {
			d := open(t)
			add(t, d, 4)
			for _, s := range []string{"DROP TRIGGER audit_no_update", "DROP TRIGGER audit_no_delete", stmt} {
				if _, err := d.ExecContext(ctx, s); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := audit.Verify(ctx, d)
			var be *audit.BrokenError
			if !errors.As(err, &be) {
				t.Fatalf("tampering not detected: %v", err)
			}
		})
	}
}

func TestExportSigned(t *testing.T) {
	d := open(t)
	add(t, d, 3)
	_, key, _ := ed25519.GenerateKey(nil)
	var buf bytes.Buffer
	if err := audit.Export(context.Background(), d, &buf, key); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 4 || !strings.Contains(lines[3], `"type":"trailer"`) {
		t.Fatalf("unexpected export:\n%s", buf.String())
	}
}
