package app

import (
	"strings"
	"testing"
	"time"
)

func TestMemberCannotReachOthersPrivateFolder(t *testing.T) {
	h := newHarness(t)
	alice, bob := h.addPerson("alice@example.org", "member"), h.addPerson("bob@example.org", "member")
	f := h.folder(alice, "Personal")
	e := h.entry(alice, f)
	h.stepUp(bob)

	for _, q := range []req{
		{method: "GET", path: "/api/folders/" + f + "/entries"},
		{method: "GET", path: "/api/folders/" + f + "/entries/" + e + "/secret?purpose=reveal"},
		{method: "PUT", path: "/api/folders/" + f + "/entries/" + e, body: map[string]any{"keyVersion": 1, "expectedRevision": 1, "summary": ct(1), "secret": ct(1)}},
		{method: "DELETE", path: "/api/folders/" + f + "/entries/" + e},
	} {
		q.as = bob
		expect(t, h.do(q), 404, "not_found") // indistinguishable from a folder that doesn't exist
	}
	r := h.do(req{method: "GET", path: "/api/folders", as: bob})
	if strings.Contains(r.Raw, f) {
		t.Fatal("bob's folder list includes alice's folder")
	}
}

func TestViewerCannotWrite(t *testing.T) {
	h := newHarness(t)
	alice, bob := h.addPerson("alice@example.org", "member"), h.addPerson("bob@example.org", "member")
	f := h.folder(alice, "Finance")
	e := h.entry(alice, f)
	h.addMember(f, bob, "viewer")
	expect(t, h.do(req{method: "GET", path: "/api/folders/" + f + "/entries", as: bob}), 200, "")
	expect(t, h.do(req{method: "PUT", path: "/api/folders/" + f + "/entries/" + e, as: bob,
		body: map[string]any{"keyVersion": 1, "expectedRevision": 1, "summary": ct(1), "secret": ct(1)}}), 403, "forbidden")
	expect(t, h.do(req{method: "DELETE", path: "/api/folders/" + f + "/entries/" + e, as: bob}), 403, "forbidden")
}

// Admins and owners have no route to entry contents: not on the management
// listener at all, and on the public listener only for folders they are in.
func TestAdminAndOwnerCannotReadSecrets(t *testing.T) {
	h := newHarness(t)
	alice := h.addPerson("alice@example.org", "member")
	admin, owner := h.addPerson("admin@example.org", "admin"), h.addPerson("owner@example.org", "owner")
	f := h.folder(alice, "Finance")
	e := h.entry(alice, f)

	for _, p := range []*person{admin, owner} {
		h.stepUp(p)
		expect(t, h.do(req{method: "GET", path: "/api/folders/" + f + "/entries", as: p}), 404, "not_found")
		expect(t, h.do(req{method: "GET", path: "/api/folders/" + f + "/entries/" + e + "/secret?purpose=copy", as: p}), 404, "not_found")
		expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/folders/" + f + "/entries", as: p}), 404, "not_found")
	}
	r := h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/admin/folders", as: admin})
	expect(t, r, 200, "")
	for _, field := range []string{"summary", "secret", "sealed", "wrapSig"} {
		if strings.Contains(r.Raw, field) {
			t.Fatalf("admin folder overview leaks %q: %s", field, r.Raw)
		}
	}
}

func TestRoleBoundaries(t *testing.T) {
	h := newHarness(t)
	member, admin := h.addPerson("m@example.org", "member"), h.addPerson("a@example.org", "admin")
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/admin/users", as: member}), 403, "admin_only")
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/me", as: member}), 401, "") // that session ended
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/admin/users", as: admin}), 200, "")
	for _, path := range []string{"/api/owner/approvals", "/api/owner/policy"} {
		expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: path, as: admin}), 403, "forbidden")
	}
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/lockdown/start", as: admin,
		body: map[string]any{"reason": "x"}}), 403, "forbidden")
	// Management routes don't exist on the public listener.
	expect(t, h.do(req{method: "GET", path: "/api/admin/users", as: admin}), 404, "not_found")
}

func TestAdminCannotActOnAdminsOrOwners(t *testing.T) {
	h := newHarness(t)
	admin, admin2 := h.addPerson("a@example.org", "admin"), h.addPerson("b@example.org", "admin")
	owner := h.addPerson("o@example.org", "owner")
	for _, target := range []*person{admin2, owner} {
		expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/admin/users/" + target.ID + "/suspend", as: admin,
			body: map[string]any{}}), 403, "forbidden")
	}
}

func TestSecretNeedsRecentPasskeyCheck(t *testing.T) {
	h := newHarness(t)
	alice := h.addPerson("alice@example.org", "member")
	f := h.folder(alice, "Mine")
	e := h.entry(alice, f)
	path := "/api/folders/" + f + "/entries/" + e + "/secret?purpose=reveal"
	expect(t, h.do(req{method: "GET", path: path, as: alice}), 403, "stepup_required")
	h.stepUp(alice)
	expect(t, h.do(req{method: "GET", path: path, as: alice}), 200, "")
	if h.count("SELECT count(*) FROM audit_events WHERE action = 'entry.reveal' AND target_id = ?", e) != 1 {
		t.Fatal("reveal not audited")
	}
	h.now = h.now.Add(6 * time.Minute)
	expect(t, h.do(req{method: "GET", path: path, as: alice}), 403, "stepup_required")
	expect(t, h.do(req{method: "GET", path: "/api/folders/" + f + "/entries/" + e + "/secret?purpose=print", as: alice}), 400, "bad_request")
}

func TestEntryRevisionsAndKeyVersion(t *testing.T) {
	h := newHarness(t)
	alice := h.addPerson("alice@example.org", "member")
	f := h.folder(alice, "Mine")
	e := h.entry(alice, f)
	put := func(kv, rev int) resp {
		return h.do(req{method: "PUT", path: "/api/folders/" + f + "/entries/" + e, as: alice,
			body: map[string]any{"keyVersion": kv, "expectedRevision": rev, "summary": ct(1), "secret": ct(2)}})
	}
	expect(t, put(1, 1), 200, "")
	expect(t, put(1, 1), 409, "conflict") // lost update prevented
	expect(t, put(2, 2), 409, "stale_key_version")
	bad := h.do(req{method: "PUT", path: "/api/folders/" + f + "/entries/" + e, as: alice,
		body: map[string]any{"keyVersion": 1, "expectedRevision": 2, "summary": []byte("plaintext password"), "secret": ct(1)}})
	expect(t, bad, 400, "bad_request")
}

func TestManagementDataEndpoints(t *testing.T) {
	h := newHarness(t)
	member, admin, owner := h.addPerson("m@example.org", "member"), h.addPerson("a@example.org", "admin"), h.addPerson("o@example.org", "owner")
	f := h.folder(member, "Mine")
	h.entry(member, f)
	for _, path := range []string{"/api/admin/dashboard", "/api/admin/health", "/api/admin/users/" + member.ID} {
		if r := h.do(req{listener: ListenerMgmt, method: "GET", path: path, as: member}); r.Code != 403 && r.Code != 401 {
			t.Fatalf("member got %s: %d", path, r.Code) // 403 admin_only, then 401 once that session is ended
		}
		r := h.do(req{listener: ListenerMgmt, method: "GET", path: path, as: admin})
		expect(t, r, 200, "")
		for _, leak := range []string{"summary", "secret", "sealed", "wrapped"} {
			if strings.Contains(r.Raw, `"`+leak) {
				t.Fatalf("%s leaks %q", path, leak)
			}
		}
	}
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/owner/lockdown", as: admin}), 403, "forbidden")
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/owner/lockdown", as: owner}), 200, "")
}

// D47: the admin console is for Admins and Owners. Members can't sign in to
// it, aren't told its address, and a demoted admin's console session ends.
func TestMembersKeptOutOfAdminConsole(t *testing.T) {
	h := newHarness(t)
	member, admin := h.addPerson("m@example.org", "member"), h.addPerson("a@example.org", "admin")
	if tok, r := h.login(ListenerMgmt, member, true); tok != "" || r.err() != "admin_only" {
		t.Fatalf("member signed in to the admin console: %s", r.Raw)
	}
	if h.count("SELECT count(*) FROM audit_events WHERE action = 'auth.denied' AND actor_id = ?", member.ID) != 1 {
		t.Fatal("refusal not audited")
	}
	if h.count("SELECT count(*) FROM audit_events WHERE action = 'auth.fail' AND actor_id = ?", member.ID) != 0 {
		t.Fatal("refusal counted as a failed sign-in")
	}
	if tok, r := h.login(ListenerMgmt, admin, true); tok == "" {
		t.Fatalf("admin can't sign in: %s", r.Raw)
	}
	r := h.do(req{method: "GET", path: "/api/me", as: member})
	if r.Body["mgmtOrigin"] != "" {
		t.Fatalf("member told the admin console address: %v", r.Body["mgmtOrigin"])
	}
	r = h.do(req{method: "GET", path: "/api/me", as: admin})
	if r.Body["mgmtOrigin"] == "" {
		t.Fatal("admin not told the admin console address")
	}
	// Demoted while signed in: the console session ends.
	h.exec("UPDATE users SET role = 'member' WHERE id = ?", admin.ID)
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/me", as: admin}), 403, "admin_only")
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/me", as: admin}), 401, "")
}
