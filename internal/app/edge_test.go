package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"steelpass/internal/ids"
	"steelpass/internal/invites"
	"steelpass/internal/users"
)

func TestCloudflareTokenRequired(t *testing.T) {
	h := newHarness(t)
	m := h.addPerson("m@example.org", "member")
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m, jwt: "garbage"}), 403, "forbidden")
	// A valid Access token for someone else doesn't unlock this session.
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m, jwt: "ok:other@example.org"}), 403, "forbidden")
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m}), 200, "")
}

func TestManagementAllowlist(t *testing.T) {
	h := newHarness(t)
	a := h.addPerson("a@example.org", "admin")
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/admin/users", as: a, remote: "198.51.100.9:5555"}), 403, "forbidden")
}

func TestCSRFAndHeaders(t *testing.T) {
	h := newHarness(t)
	m := h.addPerson("m@example.org", "member")
	expect(t, h.do(req{method: "POST", path: "/api/auth/signout", as: m, noCSRF: true}), 403, "forbidden")
	r := h.do(req{method: "POST", path: "/api/auth/signout", as: m, headers: map[string]string{"Origin": "https://evil.example"}})
	expect(t, r, 403, "forbidden")

	rec := h.do(req{method: "GET", path: "/api/me", as: m})
	want := map[string]string{
		"Content-Security-Policy":   "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';",
		"Strict-Transport-Security": "max-age=63072000",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Cache-Control":             "no-store",
	}
	for k, v := range want {
		if !strings.Contains(rec.Header.Get(k), v) {
			t.Errorf("header %s = %q, want it to contain %q", k, rec.Header.Get(k), v)
		}
	}
	if !strings.Contains(rec.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("CSP lacks frame-ancestors 'none'")
	}
}

func TestSessionLimits(t *testing.T) {
	h := newHarness(t)
	m := h.addPerson("m@example.org", "member")
	h.now = h.now.Add(14 * time.Minute)
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m}), 200, "") // activity resets the idle clock
	h.now = h.now.Add(16 * time.Minute)
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m}), 401, "unauthorized") // idle 15 min (A6)

	m2 := h.addPerson("m2@example.org", "member")
	for i := 0; i < 70; i++ { // stay active for 8 h 10 min
		h.now = h.now.Add(7 * time.Minute)
		r := h.do(req{method: "GET", path: "/api/me", as: m2})
		if i < 68 {
			expect(t, r, 200, "")
		} else {
			expect(t, r, 401, "unauthorized") // absolute 8 h
		}
	}
}

func TestRequireEnrolledDevice(t *testing.T) {
	h := newHarness(t)
	m := h.addPerson("m@example.org", "member")
	h.exec("UPDATE policy SET value = 'on' WHERE key = 'require_device'")
	r := h.do(req{method: "GET", path: "/api/me", as: m})
	expect(t, r, 403, "device_not_enrolled")
	fp := strings.Repeat("ab", 32)
	h.exec("INSERT INTO devices (id, user_id, name, platform, cert_sha256, enrolled_at) VALUES ('d1', ?, 'Laptop', 'macOS', ?, 0)", m.ID, fp)
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m, headers: map[string]string{"Cf-Client-Cert-Sha256": strings.ToUpper(fp)}}), 200, "")
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m, headers: map[string]string{"Cf-Client-Cert-Sha256": strings.Repeat("cd", 32)}}), 403, "device_not_enrolled")
}

func TestPasskeyMinimum(t *testing.T) {
	h := newHarness(t)
	m := h.addPerson("m@example.org", "member")
	r := h.do(req{method: "GET", path: "/api/me/passkeys", as: m})
	id := r.Body["passkeys"].([]any)[0].(map[string]any)["id"].(string)
	expect(t, h.do(req{method: "DELETE", path: "/api/me/passkeys/" + id, as: m,
		body: map[string]any{"passkey": h.proof(m, ListenerPublic, "passkey.remove", map[string]string{"id": id})}}), 409, "passkey_minimum")
}

func TestRemoveUserPendsRotationAndHandsOverFolder(t *testing.T) {
	h := newHarness(t)
	admin := h.addPerson("a@example.org", "admin")
	alice, bob, carol := h.addPerson("alice@example.org", "member"), h.addPerson("bob@example.org", "member"), h.addPerson("carol@example.org", "member")
	shared := h.folder(alice, "Finance")
	private := h.folder(alice, "Personal")
	h.entry(alice, private)
	h.addMember(shared, carol, "viewer")
	h.now = h.now.Add(time.Minute)
	h.addMember(shared, bob, "editor")

	r := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/admin/users/" + alice.ID + "/remove", as: admin,
		body: map[string]any{"passkey": h.proof(admin, ListenerMgmt, "user.remove", map[string]string{"id": alice.ID})}})
	expect(t, r, 200, "")
	if h.count("SELECT count(*) FROM folders WHERE id = ?", private) != 0 || h.count("SELECT count(*) FROM entries") != 0 {
		t.Fatal("personal vault not deleted")
	}
	if h.count("SELECT count(*) FROM folders WHERE id = ? AND owner_id = ? AND rotation_pending = 1", shared, bob.ID) != 1 {
		t.Fatal("shared folder should pass to the editor and wait for rotation")
	}
	if h.count("SELECT count(*) FROM wrapped_keys WHERE user_id = ?", alice.ID) != 0 {
		t.Fatal("removed user's wrapped keys kept")
	}
	// Writes wait for rotation.
	put := h.do(req{method: "PUT", path: "/api/folders/" + shared + "/entries/" + strings.Repeat("0", 32), as: bob,
		body: map[string]any{"keyVersion": 1, "expectedRevision": 0, "summary": ct(1), "secret": ct(1)}})
	expect(t, put, 409, "rotation_pending")
	expect(t, h.do(req{method: "GET", path: "/api/me", as: alice}), 401, "unauthorized")
	tok, _ := h.login(ListenerPublic, alice, true)
	if tok != "" {
		t.Fatal("removed user signed in")
	}
}

func TestSetupFlow(t *testing.T) {
	h := newHarness(t)
	owner := h.addPerson("o@example.org", "owner")
	tok, _, err := invites.Create(t.Context(), h.a.DB, owner.ID, "new@example.org", "member", 24*time.Hour, nil, false, h.now)
	if err != nil {
		t.Fatal(err)
	}
	newcomer := &person{User: &users.User{Email: "new@example.org"}}
	jwt := "ok:new@example.org"

	expect(t, h.do(req{method: "POST", path: "/api/setup/redeem", jwt: "ok:someone@example.org", body: map[string]any{"token": tok}}), 410, "invite_invalid")
	expect(t, h.do(req{method: "POST", path: "/api/setup/redeem", jwt: jwt, body: map[string]any{"token": tok}}), 200, "")

	begin := h.do(req{method: "POST", path: "/api/setup/register/begin", jwt: jwt, body: map[string]any{"token": tok}})
	expect(t, begin, 200, "")
	keys := map[string]any{"boxPk": make([]byte, 32), "signPk": make([]byte, 32), "wrappedMp": make([]byte, wrappedBundleLen),
		"saltMp": make([]byte, 16), "kdfOps": 3, "kdfMem": 256 << 20, "wrappedRc": make([]byte, wrappedBundleLen),
		"saltRc": make([]byte, 16), "rcOps": 2, "rcMem": 64 << 20}
	finish := map[string]any{"ceremony": begin.Body["ceremony"], "token": tok, "userId": ids.New(), "name": "New Person", "passkeyName": "Laptop",
		"passkeyKind": "platform", "keys": keys, "inviteMac": make([]byte, 32),
		"credential": map[string]any{"ok": true, "challenge": begin.Body["options"].(map[string]any)["challenge"]}}

	weak := copyMap(finish)
	weakKeys := copyMap(keys)
	weakKeys["kdfMem"] = 8 << 20
	weak["keys"] = weakKeys
	expect(t, h.do(req{method: "POST", path: "/api/setup/register/finish", jwt: jwt, body: weak}), 400, "bad_request")

	r := h.doCookie(req{method: "POST", path: "/api/setup/register/finish", jwt: jwt, body: finish}, newcomer)
	expect(t, r, 200, "")

	// One passkey isn't enough: the vault stays closed.
	expect(t, h.do(req{method: "GET", path: "/api/folders", as: newcomer}), 403, "setup_incomplete")
	expect(t, h.do(req{method: "GET", path: "/api/me", as: newcomer}), 200, "")
	b2 := h.do(req{method: "POST", path: "/api/me/passkeys/begin", as: newcomer, body: map[string]any{}})
	r = h.do(req{method: "POST", path: "/api/me/passkeys/finish", as: newcomer, body: map[string]any{"ceremony": b2.Body["ceremony"],
		"name": "YubiKey", "kind": "security-key", "credential": map[string]any{"ok": true, "challenge": b2.Body["options"].(map[string]any)["challenge"]}}})
	expect(t, r, 200, "")
	expect(t, h.do(req{method: "GET", path: "/api/folders", as: newcomer}), 200, "")

	// The link is single use.
	expect(t, h.do(req{method: "POST", path: "/api/setup/redeem", jwt: jwt, body: map[string]any{"token": tok}}), 410, "invite_invalid")
}

func copyMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestInviteRateLimitCountsOnlyFailures(t *testing.T) {
	h := newHarness(t)
	owner := h.addPerson("o@example.org", "owner")
	// Ten people set up from one office address: valid links aren't throttled.
	for i := 0; i < 10; i++ {
		email := "p" + itoa(i) + "@example.org"
		tok, _, err := invites.Create(t.Context(), h.a.DB, owner.ID, email, "member", 24*time.Hour, nil, false, h.now)
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 3; j++ {
			expect(t, h.do(req{method: "POST", path: "/api/setup/redeem", jwt: "ok:" + email, body: map[string]any{"token": tok}}), 200, "")
		}
	}
	// Guessing is: five dead links, then everything from that address waits.
	for i := 0; i < 5; i++ {
		expect(t, h.do(req{method: "POST", path: "/api/setup/redeem", jwt: "ok:x@example.org", body: map[string]any{"token": strings.Repeat("A", 32)}}), 410, "invite_invalid")
	}
	expect(t, h.do(req{method: "POST", path: "/api/setup/redeem", jwt: "ok:x@example.org", body: map[string]any{"token": strings.Repeat("B", 32)}}), 429, "rate_limited")
}

// Sign-in limits (D46): per person on the public listener, so a whole office
// behind one IP can sign in, while one person can't hammer.
func TestLoginLimitPerPerson(t *testing.T) {
	h := newHarness(t)
	begin := func(email, ip string) int {
		return h.do(req{method: "POST", path: "/api/auth/login/begin", jwt: "ok:" + email, remote: ip + ":1234",
			headers: map[string]string{"Cf-Connecting-IP": ip}, body: map[string]any{}}).Code
	}
	for i := 0; i < 50; i++ { // 50 people, one office address
		if c := begin(fmt.Sprintf("p%d@example.org", i), "203.0.113.9"); c != 200 {
			t.Fatalf("person %d refused: %d", i, c)
		}
	}
	m := h.addPerson("same@example.org", "member")
	for i := 0; i < 10; i++ {
		h.login(ListenerPublic, m, true)
	}
	if _, r := h.login(ListenerPublic, m, true); r.Code != 429 { // the 11th passkey attempt in a minute
		t.Fatalf("11th attempt by one person: %d %s", r.Code, r.Raw)
	}
	for i := 0; i < 300; i++ {
		begin(fmt.Sprintf("flood%d@example.org", i), "203.0.113.12")
	}
	if c := begin("fresh@example.org", "203.0.113.12"); c != 429 {
		t.Fatalf("flood from one address not limited: %d", c)
	}
}
