// Package cfaccess validates the Cf-Access-Jwt-Assertion header that
// Cloudflare Access adds to every request (signature, aud, iss, exp, nbf).
// Signing keys come from a local JWKS file that an outside timer refreshes
// (decision B3); the app itself never fetches them.
package cfaccess

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const Header = "Cf-Access-Jwt-Assertion"

var ErrInvalid = errors.New("invalid access token")

type Claims struct {
	Email string `json:"email"`
	jwt.RegisteredClaims
}

type Verifier struct {
	file, aud, iss string

	mu      sync.RWMutex
	keys    map[string]*rsa.PublicKey
	modTime time.Time
}

func New(file, audience, issuer string) (*Verifier, error) {
	v := &Verifier{file: file, aud: audience, iss: strings.TrimRight(issuer, "/")}
	if err := v.Reload(); err != nil {
		return nil, err
	}
	return v, nil
}

// Reload re-reads the JWKS file if it changed. A bad file keeps the old keys.
func (v *Verifier) Reload() error {
	st, err := os.Stat(v.file)
	if err != nil {
		return err
	}
	v.mu.RLock()
	same := st.ModTime().Equal(v.modTime) && v.keys != nil
	v.mu.RUnlock()
	if same {
		return nil
	}
	b, err := os.ReadFile(v.file)
	if err != nil {
		return err
	}
	keys, err := parseJWKS(b)
	if err != nil {
		return fmt.Errorf("jwks %s: %w", v.file, err)
	}
	v.mu.Lock()
	v.keys, v.modTime = keys, st.ModTime()
	v.mu.Unlock()
	return nil
}

// Verify checks a token and returns its claims.
func (v *Verifier) Verify(token string, now time.Time) (*Claims, error) {
	if token == "" {
		return nil, ErrInvalid
	}
	var c Claims
	_, err := jwt.ParseWithClaims(token, &c, v.keyFor,
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithAudience(v.aud),
		jwt.WithIssuer(v.iss),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(30*time.Second),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	if err != nil {
		return nil, ErrInvalid
	}
	return &c, nil
}

func (v *Verifier) keyFor(t *jwt.Token) (any, error) {
	kid, _ := t.Header["kid"].(string)
	v.mu.RLock()
	k := v.keys[kid]
	v.mu.RUnlock()
	if k == nil {
		return nil, ErrInvalid
	}
	return k, nil
}

type jwks struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func parseJWKS(b []byte) (map[string]*rsa.PublicKey, error) {
	var set jwks
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("bad RSA key encoding")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 {
			return nil, errors.New("RSA key shorter than 2048 bits")
		}
		out[k.Kid] = pub
	}
	if len(out) == 0 {
		return nil, errors.New("no usable RS256 keys")
	}
	return out, nil
}
