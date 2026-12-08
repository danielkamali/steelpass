package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"steelpass/internal/cfaccess"
	"steelpass/internal/config"
	"steelpass/internal/db"
	"steelpass/internal/ids"
	"steelpass/internal/policy"
	"steelpass/internal/sessions"
	"steelpass/internal/trust"
	"steelpass/internal/users"
)

// fakeAccess accepts tokens of the form "ok:<email>".
type fakeAccess struct{}

func (fakeAccess) Verify(tok string, _ time.Time) (*cfaccess.Claims, error) {
	if !strings.HasPrefix(tok, "ok:") {
		return nil, cfaccess.ErrInvalid
	}
	return &cfaccess.Claims{Email: strings.TrimPrefix(tok, "ok:")}, nil
}

// fakePasskeys stands in for the authenticator. An assertion is accepted
// only if it echoes the ceremony's challenge and says ok, so tests still
// prove that challenges are single-use and bound to their ceremony.
type fakePasskeys struct{}

type fakeAssertion struct {
	OK        bool   `json:"ok"`
	Challenge string `json:"challenge"`
	Handle    string `json:"handle"`
}

func (fakePasskeys) BeginRegistration(u *users.User, _ string) (any, *webauthn.SessionData, error) {
	d := &webauthn.SessionData{Challenge: hex.EncodeToString(ids.Token(16)), UserID: u.Handle}
	return map[string]string{"challenge": d.Challenge, "user": hex.EncodeToString(u.Handle)}, d, nil
}

func (fakePasskeys) FinishRegistration(_ *users.User, data webauthn.SessionData, raw []byte) (*webauthn.Credential, error) {
	var a fakeAssertion
	if json.Unmarshal(raw, &a) != nil || !a.OK || a.Challenge != data.Challenge {
		return nil, errors.New("rejected")
	}
	return &webauthn.Credential{ID: ids.Token(16)}, nil
}

func (fakePasskeys) BeginLogin(u *users.User, _ string) (any, *webauthn.SessionData, error) {
	d := &webauthn.SessionData{Challenge: hex.EncodeToString(ids.Token(16))}
	if u != nil {
		d.UserID = u.Handle
	}
	return map[string]string{"challenge": d.Challenge}, d, nil
}

func (fakePasskeys) FinishLogin(u *users.User, data webauthn.SessionData, raw []byte, lookup func([]byte) (*users.User, error)) (*users.User, *webauthn.Credential, error) {
	var a fakeAssertion
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, nil, err
	}
	if u == nil {
		h, _ := hex.DecodeString(a.Handle)
		found, err := lookup(h)
		if err != nil {
			return nil, nil, err
		}
		u = found
	}
	if !a.OK || a.Challenge != data.Challenge {
		return u, nil, errors.New("rejected")
	}
	return u, &webauthn.Credential{ID: u.Handle}, nil
}

type harness struct {
	t      *testing.T
	a      *App
	now    time.Time
	public http.Handler
	mgmt   http.Handler
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dataDir := t.TempDir()
	d, err := db.Open(context.Background(), filepath.Join(dataDir, "steelpass.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	cfg := &config.Config{OrgName: "Test Org", EmailDomain: "example.org", PublicHost: "vault.example.org",
		MgmtHost: "mgmt.vault.example.org", RPID: "vault.example.org", MgmtAllow: []string{"10.8.0.0/24"},
		DeviceCertHeader: "Cf-Client-Cert-Sha256", DataDir: dataDir,
		Networks: []config.Network{{CIDR: "203.0.113.0/24", Label: "HQ LAN"}}}
	_, key, _ := ed25519.GenerateKey(nil)
	h := &harness{t: t, now: time.Unix(1_765_000_000, 0)}
	h.a = New(cfg, d, fakeAccess{}, fakePasskeys{}, key, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.a.Now = func() time.Time { return h.now }
	h.public, h.mgmt = h.a.PublicHandler(), h.a.MgmtHandler()
	h.exec("INSERT INTO org (id, name, created_at, ready) VALUES (1, 'Test Org', 0, 1)")
	if err := policy.Set(context.Background(), d, "require_device", "off"); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) exec(q string, args ...any) {
	h.t.Helper()
	if _, err := h.a.DB.ExecContext(context.Background(), q, args...); err != nil {
		h.t.Fatal(err)
	}
}

type person struct {
	*users.User
	pub, mg string // session tokens per listener
	signSK  ed25519.PrivateKey
}

// addPerson creates an active person with two passkeys and a session on
// each listener.
func (h *harness) addPerson(email, role string) *person {
	h.t.Helper()
	ctx := context.Background()
	var p person
	err := db.Tx(ctx, h.a.DB, func(tx *sql.Tx) error {
		u, err := users.Create(ctx, tx, ids.New(), email, strings.Split(email, "@")[0], role, ids.Token(32), h.now)
		if err != nil {
			return err
		}
		pk, sk, _ := ed25519.GenerateKey(nil)
		p.signSK = sk
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_keys (user_id, box_pk, sign_pk, wrapped_mp, salt_mp, kdf_ops, kdf_mem,
			wrapped_rc, salt_rc, rc_ops, rc_mem, updated_at) VALUES (?,?,?,?,?,3,1,?,?,2,1,0)`,
			u.ID, ids.Token(32), []byte(pk), make([]byte, wrappedBundleLen), make([]byte, 16), make([]byte, wrappedBundleLen), make([]byte, 16)); err != nil {
			return err
		}
		if err := users.SetStatus(ctx, tx, u.ID, users.StatusActive); err != nil {
			return err
		}
		u.Status = users.StatusActive
		for i := 0; i < 2; i++ {
			id := u.Handle
			if i == 1 {
				id = ids.Token(16)
			}
			if _, err := users.AddPasskey(ctx, tx, u.ID, "key", "platform", &webauthn.Credential{ID: id}, h.now); err != nil {
				return err
			}
		}
		p.User = u
		if p.pub, _, err = sessions.Create(ctx, tx, u.ID, ListenerPublic, h.now, 8*time.Hour, sessions.Meta{}); err != nil {
			return err
		}
		p.mg, _, err = sessions.Create(ctx, tx, u.ID, ListenerMgmt, h.now, 8*time.Hour, sessions.Meta{})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return &p
}

type resp struct {
	Code    int
	Body    map[string]any
	Raw     string
	Header  http.Header
	cookies []*http.Cookie
}

func (r resp) err() string { s, _ := r.Body["error"].(string); return s }

type req struct {
	listener string
	method   string
	path     string
	body     any
	as       *person
	jwt      string // override; default is the person's email
	noCSRF   bool
	remote   string
	headers  map[string]string
}

func (h *harness) do(q req) resp {
	h.t.Helper()
	var b io.Reader
	if q.body != nil {
		j, _ := json.Marshal(q.body)
		b = bytes.NewReader(j)
	}
	r := httptest.NewRequest(q.method, q.path, b)
	handler, origin := h.public, "https://vault.example.org"
	if q.listener == ListenerMgmt {
		handler, origin = h.mgmt, "https://mgmt.vault.example.org"
		r.RemoteAddr = "10.8.0.5:40000"
	}
	if q.remote != "" {
		r.RemoteAddr = q.remote
	}
	if !q.noCSRF {
		r.Header.Set("Origin", origin)
		r.Header.Set("X-SteelPass", "1")
	}
	r.Header.Set("Cf-Connecting-IP", "203.0.113.7")
	jwt := q.jwt
	if jwt == "" && q.as != nil {
		jwt = "ok:" + q.as.Email
	}
	r.Header.Set("Cf-Access-Jwt-Assertion", jwt)
	if q.as != nil {
		tok := q.as.pub
		if q.listener == ListenerMgmt {
			tok = q.as.mg
		}
		r.AddCookie(&http.Cookie{Name: sessions.CookieName(q.listener), Value: tok})
	}
	for k, v := range q.headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	out := resp{Code: w.Code, Raw: w.Body.String(), Header: w.Header(), cookies: w.Result().Cookies()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.Body)
	return out
}

// doCookie sends a request and stores any session cookie it sets on p.
func (h *harness) doCookie(q req, p *person) resp {
	h.t.Helper()
	r := h.do(q)
	for _, c := range r.cookies {
		if c.Name == sessions.CookieName(q.listener) || (q.listener == "" && c.Name == sessions.CookieName(ListenerPublic)) {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
				h.t.Fatalf("session cookie flags wrong: %+v", c)
			}
			if q.listener == ListenerMgmt {
				p.mg = c.Value
			} else {
				p.pub = c.Value
			}
		}
	}
	return r
}

// proof runs an action-bound passkey check for p and returns the proof.
func (h *harness) proof(p *person, listener, action string, params map[string]string) map[string]any {
	h.t.Helper()
	r := h.do(req{listener: listener, method: "POST", path: "/api/auth/action/begin", as: p,
		body: map[string]any{"action": action, "params": params}})
	if r.Code != 200 {
		h.t.Fatalf("action begin %s: %d %s", action, r.Code, r.Raw)
	}
	opts := r.Body["options"].(map[string]any)
	return map[string]any{"ceremony": r.Body["ceremony"], "credential": map[string]any{"ok": true, "challenge": opts["challenge"]}}
}

// stepUp runs a time-window passkey check for p on the public listener.
func (h *harness) stepUp(p *person) {
	h.t.Helper()
	r := h.do(req{method: "POST", path: "/api/auth/stepup/begin", as: p, body: map[string]any{}})
	opts := r.Body["options"].(map[string]any)
	r = h.do(req{method: "POST", path: "/api/auth/stepup/finish", as: p, body: map[string]any{"ceremony": r.Body["ceremony"],
		"credential": map[string]any{"ok": true, "challenge": opts["challenge"]}}})
	if r.Code != 200 {
		h.t.Fatalf("step-up: %d %s", r.Code, r.Raw)
	}
}

// login runs a sign-in and returns the session cookie (or "" and the response).
func (h *harness) login(listener string, p *person, good bool) (string, resp) {
	h.t.Helper()
	r := h.do(req{listener: listener, method: "POST", path: "/api/auth/login/begin", jwt: "ok:" + p.Email, body: map[string]any{}})
	if r.Code != 200 {
		return "", r
	}
	opts := r.Body["options"].(map[string]any)
	cred := map[string]any{"ok": good, "challenge": opts["challenge"], "handle": hex.EncodeToString(p.Handle)}
	body, _ := json.Marshal(map[string]any{"ceremony": r.Body["ceremony"], "credential": cred})
	hr := httptest.NewRequest("POST", "/api/auth/login/finish", bytes.NewReader(body))
	handler, origin := h.public, "https://vault.example.org"
	if listener == ListenerMgmt {
		handler, origin = h.mgmt, "https://mgmt.vault.example.org"
		hr.RemoteAddr = "10.8.0.5:40000"
	}
	hr.Header.Set("Origin", origin)
	hr.Header.Set("X-SteelPass", "1")
	hr.Header.Set("Cf-Access-Jwt-Assertion", "ok:"+p.Email)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, hr)
	out := resp{Code: w.Code, Raw: w.Body.String()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.Body)
	for _, c := range w.Result().Cookies() {
		if c.Name == sessions.CookieName(listener) {
			return c.Value, out
		}
	}
	return "", out
}

// folder creates a folder owned by p with fake (well-formed) crypto fields.
func (h *harness) folder(p *person, name string) string {
	h.t.Helper()
	id := ids.New()
	sealed := ids.Token(80) // the server can't check what's inside a seal, only who signed it
	r := h.do(req{method: "POST", path: "/api/folders", as: p, body: map[string]any{
		"id": id, "name": name, "sealed": sealed,
		"genesisSig": ed25519.Sign(p.signSK, trust.GenesisMessage(id, p.ID)),
		"wrapSig":    ed25519.Sign(p.signSK, trust.WrapMessage(id, 1, p.ID, sealed))}})
	if r.Code != 200 {
		h.t.Fatalf("create folder: %d %s", r.Code, r.Raw)
	}
	return id
}

func ct(n int) []byte {
	b := make([]byte, 1+24+64*n+16)
	b[0] = 1
	return b
}

func (h *harness) entry(p *person, folder string) string {
	h.t.Helper()
	id := ids.New()
	r := h.do(req{method: "PUT", path: "/api/folders/" + folder + "/entries/" + id, as: p,
		body: map[string]any{"keyVersion": 1, "expectedRevision": 0, "summary": ct(1), "secret": ct(1)}})
	if r.Code != 200 {
		h.t.Fatalf("put entry: %d %s", r.Code, r.Raw)
	}
	return id
}

func (h *harness) addMember(folder string, p *person, role string) {
	h.exec("INSERT INTO folder_members (folder_id, user_id, role, added_at) VALUES (?,?,?,?)", folder, p.ID, role, db.Unix(h.now))
}

func (h *harness) count(q string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.a.DB.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func expect(t *testing.T, r resp, code int, errCode string) {
	t.Helper()
	if r.Code != code || (errCode != "" && r.err() != errCode) {
		t.Fatalf("want %d %q, got %d %s", code, errCode, r.Code, r.Raw)
	}
}
