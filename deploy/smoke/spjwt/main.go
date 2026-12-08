// spjwt is a throwaway Cloudflare Access stand-in for the Linux smoke test
// (deploy/smoke). Standard library only; its own module, so it is not part
// of the SteelPass build.
//
//	spjwt keygen DIR                 -> DIR/jwks.json, DIR/key.der
//	spjwt sign DIR EMAIL AUD ISS     -> RS256 token on stdout
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

var b64 = base64.RawURLEncoding

func main() {
	switch os.Args[1] {
	case "keygen":
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		must(os.WriteFile(filepath.Join(os.Args[2], "key.der"), der, 0o600)) // #nosec G703 -- test tool; the directory is the operator's own argument
		set := map[string]any{"keys": []map[string]string{{"kid": "test", "kty": "RSA", "alg": "RS256",
			"n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}}}
		j, _ := json.Marshal(set)
		must(os.WriteFile(filepath.Join(os.Args[2], "jwks.json"), j, 0o600)) // #nosec G703 -- test tool; the directory is the operator's own argument
	case "sign":
		der, err := os.ReadFile(filepath.Join(os.Args[2], "key.der")) // #nosec G703 -- test tool; the directory is the operator's own argument
		must(err)
		k, err := x509.ParsePKCS8PrivateKey(der)
		must(err)
		now := time.Now().Unix()
		h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "test"})
		c, _ := json.Marshal(map[string]any{"email": os.Args[3], "aud": []string{os.Args[4]}, "iss": os.Args[5],
			"iat": now, "exp": now + 3600, "sub": "smoke"})
		in := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
		sum := sha256.Sum256([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.(*rsa.PrivateKey), crypto.SHA256, sum[:])
		must(err)
		fmt.Print(in + "." + b64.EncodeToString(sig))
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
