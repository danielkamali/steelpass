package cfaccess_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"steelpass/internal/cfaccess"
)

const (
	aud = "aud-tag-123"
	iss = "https://team.cloudflareaccess.com"
)

var now = time.Unix(1_765_000_000, 0)

func setup(t *testing.T) (*cfaccess.Verifier, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]any{"keys": []map[string]string{{
		"kid": "k1", "kty": "RSA", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}}
	b, _ := json.Marshal(set)
	p := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := cfaccess.New(p, aud, iss)
	if err != nil {
		t.Fatal(err)
	}
	return v, key
}

func token(t *testing.T, key any, method jwt.SigningMethod, kid string, edit func(*jwt.RegisteredClaims)) string {
	t.Helper()
	c := jwt.RegisteredClaims{
		Audience:  jwt.ClaimStrings{aud},
		Issuer:    iss,
		IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		NotBefore: jwt.NewNumericDate(now.Add(-time.Minute)),
	}
	if edit != nil {
		edit(&c)
	}
	tok := jwt.NewWithClaims(method, cfaccess.Claims{Email: "a@example.org", RegisteredClaims: c})
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestValidToken(t *testing.T) {
	v, key := setup(t)
	c, err := v.Verify(token(t, key, jwt.SigningMethodRS256, "k1", nil), now)
	if err != nil || c.Email != "a@example.org" {
		t.Fatalf("valid token rejected: %v", err)
	}
}

func TestRejected(t *testing.T) {
	v, key := setup(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := map[string]string{
		"empty":                       "",
		"garbage":                     "not.a.jwt",
		"wrong key":                   token(t, other, jwt.SigningMethodRS256, "k1", nil),
		"unknown kid":                 token(t, key, jwt.SigningMethodRS256, "k2", nil),
		"wrong aud":                   token(t, key, jwt.SigningMethodRS256, "k1", func(c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{"other"} }),
		"wrong iss":                   token(t, key, jwt.SigningMethodRS256, "k1", func(c *jwt.RegisteredClaims) { c.Issuer = "https://evil.cloudflareaccess.com" }),
		"expired":                     token(t, key, jwt.SigningMethodRS256, "k1", func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Minute)) }),
		"no expiry":                   token(t, key, jwt.SigningMethodRS256, "k1", func(c *jwt.RegisteredClaims) { c.ExpiresAt = nil }),
		"not yet valid":               token(t, key, jwt.SigningMethodRS256, "k1", func(c *jwt.RegisteredClaims) { c.NotBefore = jwt.NewNumericDate(now.Add(time.Hour)) }),
		"hs256 with public key bytes": token(t, []byte("k1-secret"), jwt.SigningMethodHS256, "k1", nil),
		"alg none":                    token(t, jwt.UnsafeAllowNoneSignatureType, jwt.SigningMethodNone, "k1", nil),
	}
	for name, tok := range cases {
		if _, err := v.Verify(tok, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
