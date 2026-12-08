package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"steelpass/internal/db"
	"steelpass/internal/enc"
)

// Export writes every event as JSON Lines, then a trailer line that signs the
// SHA-256 of all preceding bytes with the server's audit key. Holding an
// export elsewhere pins the head hash, which is what makes later rewrites of
// the whole chain detectable.
func Export(ctx context.Context, q db.Q, w io.Writer, key ed25519.PrivateKey) error {
	n, head, err := Verify(ctx, q)
	if err != nil {
		return err
	}
	h := sha256.New()
	out := io.MultiWriter(w, h)
	jw := json.NewEncoder(out)
	var cursor int64
	for {
		rows, err := List(ctx, q, Filter{Limit: 500, Before: cursor})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			if err := jw.Encode(r); err != nil {
				return err
			}
		}
		cursor = rows[len(rows)-1].Seq
	}
	digest := h.Sum(nil)
	sig := ed25519.Sign(key, enc.New("sp1-audit-export").Bytes(digest).Bytes(head).I64(n).Out())
	trailer := map[string]string{
		"type":      "trailer",
		"events":    fmt.Sprint(n),
		"head":      base64.StdEncoding.EncodeToString(head),
		"sha256":    base64.StdEncoding.EncodeToString(digest),
		"publicKey": base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
		"signature": base64.StdEncoding.EncodeToString(sig),
	}
	return json.NewEncoder(w).Encode(trailer)
}

// LoadOrCreateKey reads the server's audit signing key, creating it with
// mode 0600 on first use.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path is inside the configured data dir
	if err == nil {
		if len(b) != ed25519.SeedSize {
			return nil, errors.New("audit key file has the wrong size")
		}
		return ed25519.NewKeyFromSeed(b), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(priv.Seed()); err != nil {
		return nil, err
	}
	return priv, f.Sync()
}
