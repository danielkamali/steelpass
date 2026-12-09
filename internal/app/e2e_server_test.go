package app

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"steelpass/internal/cfaccess"
	"steelpass/internal/invites"
)

// TestE2EServer runs the real API on local ports for the web tests. It
// lives in a _test file so none of it can reach the production binary.
//
//	SP_E2E=1        fake authenticator; used by web/test/*.e2e.ts (Node)
//	SP_E2E=browser  real WebAuthn (go-webauthn) on http://localhost and the
//	                built frontend from web/dist; used by the Playwright tests
//	                with Chromium's virtual authenticator.
//
// Cloudflare Access is always a stand-in: in browser mode a "dev_access"
// cookie (like Access's own CF_Authorization cookie) names the signed-in
// identity and is turned into the Cf-Access-Jwt-Assertion header.
func TestE2EServer(t *testing.T) {
	mode := os.Getenv("SP_E2E")
	if mode != "1" && mode != "browser" {
		t.Skip("set SP_E2E=1 or SP_E2E=browser (the web tests do this)")
	}
	h := newHarness(t)
	notReady(h)
	h.a.Cfg.MgmtAllow = []string{"127.0.0.0/8"}

	// Fixed ports (SP_E2E_PORTS=public,mgmt,control) let the browser pane open it; default is any free port.
	ports := []string{"0", "0", "0"}
	if p := strings.Split(os.Getenv("SP_E2E_PORTS"), ","); len(p) == 3 {
		ports = p
	}
	pl, err := net.Listen("tcp", "127.0.0.1:"+ports[0])
	if err != nil {
		t.Fatal(err)
	}
	ml, err := net.Listen("tcp", "127.0.0.1:"+ports[1])
	if err != nil {
		t.Fatal(err)
	}
	host := "127.0.0.1"
	if mode == "browser" {
		host = "localhost" // WebAuthn needs a domain; browsers treat localhost as secure
		h.a.Cfg.PublicOriginOverride = fmt.Sprintf("http://localhost:%d", pl.Addr().(*net.TCPAddr).Port)
		h.a.Cfg.MgmtOriginOverride = fmt.Sprintf("http://localhost:%d", ml.Addr().(*net.TCPAddr).Port)
		pk, err := NewPasskeys("localhost", "SteelPass", []string{h.a.Cfg.PublicOrigin(), h.a.Cfg.MgmtOrigin()})
		if err != nil {
			t.Fatal(err)
		}
		h.a.Passkeys = pk
		h.a.Access = devAccess{}
		h.a.Static = os.DirFS("../../web/dist")
		h.exec("UPDATE policy SET value = 'off' WHERE key = 'require_device'")
		// A throwaway backup key, so "Back up now" works in browser tests.
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		h.a.Cfg.BackupRecipient, h.a.Cfg.BackupDir = id.Recipient().String(), t.TempDir()
	}
	h.public, h.mgmt = h.a.PublicHandler(), h.a.MgmtHandler()

	pub := &httptest.Server{Listener: pl, Config: &http.Server{Handler: devCookieToHeader(h.public)}}
	pub.Start()
	defer pub.Close()
	mgmt := &httptest.Server{Listener: ml, Config: &http.Server{Handler: devCookieToHeader(h.mgmt)}}
	mgmt.Start()
	defer mgmt.Close()

	stop := make(chan struct{})
	control := http.NewServeMux()
	control.HandleFunc("POST /bootstrap", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Owners []string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		var toks []string
		for _, e := range in.Owners {
			tok, _, err := invites.Create(r.Context(), h.a.DB, "", e, "owner", time.Hour, nil, true, h.a.Now())
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			toks = append(toks, tok)
		}
		writeJSON(w, 200, map[string]any{"tokens": toks})
	})
	control.HandleFunc("GET /ready", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	// For `make demo`: sets the Access stand-in cookie in your own browser
	// (cookies on localhost are shared across ports), then opens next, which
	// must be on this server's public or management origin.
	control.HandleFunc("GET /as", func(w http.ResponseWriter, r *http.Request) {
		email, next := r.URL.Query().Get("email"), r.URL.Query().Get("next")
		ok := strings.HasPrefix(next, h.a.Cfg.PublicOrigin()+"/") || strings.HasPrefix(next, h.a.Cfg.MgmtOrigin()+"/")
		if !strings.HasSuffix(email, "@example.org") || !ok {
			http.Error(w, "email must be @example.org and next on this server", 400)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "dev_access", Value: email, Path: "/", SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, next, http.StatusFound)
	})
	control.HandleFunc("POST /stop", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
		close(stop)
	})
	cl, err := net.Listen("tcp", "127.0.0.1:"+ports[2])
	if err != nil {
		t.Fatal(err)
	}
	ctl := &httptest.Server{Listener: cl, Config: &http.Server{Handler: control}}
	ctl.Start()
	defer ctl.Close()

	var offsetMu sync.Mutex
	var offset time.Duration
	if mode == "browser" {
		// Real clock (the browser's idle timer and the server's must agree),
		// plus an offset tests can push forward to skip waits like the recovery notice.
		h.a.Now = func() time.Time {
			offsetMu.Lock()
			defer offsetMu.Unlock()
			return time.Now().Add(offset)
		}
	}
	control.HandleFunc("POST /advance", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Seconds int }
		_ = json.NewDecoder(r.Body).Decode(&in)
		offsetMu.Lock()
		offset += time.Duration(in.Seconds) * time.Second
		offsetMu.Unlock()
		w.WriteHeader(204)
	})
	port := func(s *httptest.Server) string {
		return s.Listener.Addr().(*net.TCPAddr).AddrPort().String()[len("127.0.0.1"):]
	}
	fmt.Printf("SP_E2E_READY http://%s%s http://%s%s %s\n", host, port(pub), host, port(mgmt), ctl.URL)
	// A stuck CI run must not hang forever; `make demo` sets SP_E2E_TIMEOUT=0.
	limit := 15 * time.Minute
	if d, err := time.ParseDuration(os.Getenv("SP_E2E_TIMEOUT")); err == nil {
		limit = d
	} else if os.Getenv("SP_E2E_TIMEOUT") == "0" {
		limit = 0
	}
	var timeout <-chan time.Time
	if limit > 0 {
		timeout = time.After(limit)
	}
	select {
	case <-stop:
	case <-timeout:
		t.Fatal("e2e client never finished")
	}
}

// devAccess accepts the header devCookieToHeader builds.
type devAccess struct{}

func (devAccess) Verify(tok string, _ time.Time) (*cfaccess.Claims, error) {
	if !strings.HasPrefix(tok, "ok:") {
		return nil, cfaccess.ErrInvalid
	}
	return &cfaccess.Claims{Email: strings.TrimPrefix(tok, "ok:")}, nil
}

func devCookieToHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("dev_access"); err == nil && r.Header.Get(cfaccess.Header) == "" {
			r.Header.Set(cfaccess.Header, "ok:"+c.Value)
		}
		next.ServeHTTP(w, r)
	})
}
