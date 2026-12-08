package app

import (
	"testing"

	"steelpass/internal/invites"
)

func TestLockdown(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	m := h.addPerson("m@example.org", "member")
	if _, _, err := invites.Create(t.Context(), h.a.DB, o1.ID, "new@example.org", "member", 86400e9, nil, false, h.now); err != nil {
		t.Fatal(err)
	}

	reason := "Suspected stolen device with an active session"
	r := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/lockdown/start", as: o1,
		body: map[string]any{"reason": reason, "passkey": h.proof(o1, ListenerMgmt, "lockdown.start", map[string]string{"reason": reason})}})
	expect(t, r, 200, "")

	// The starting owner's own session survives; everyone else's ended.
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/me", as: o1}), 200, "")
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m}), 401, "unauthorized")
	expect(t, h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/me", as: o2}), 401, "unauthorized")

	// Members can't sign in; the attempt is counted. Owners can.
	tok, lr := h.login(ListenerPublic, m, true)
	if tok != "" || lr.err() != "lockdown" {
		t.Fatalf("member signed in during lockdown: %s", lr.Raw)
	}
	if h.count("SELECT lockdown_blocked FROM org") != 1 {
		t.Fatal("blocked attempt not counted")
	}
	if tok, lr := h.login(ListenerMgmt, o2, true); tok == "" {
		t.Fatalf("owner can't sign in during lockdown: %s", lr.Raw)
	}
	if h.count("SELECT count(*) FROM invites WHERE revoked_at IS NULL AND used_at IS NULL") != 0 {
		t.Fatal("invites not paused")
	}

	// Starting it twice is refused; lifting needs a passkey; then members are back.
	again := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/lockdown/start", as: o1,
		body: map[string]any{"reason": reason, "passkey": h.proof(o1, ListenerMgmt, "lockdown.start", map[string]string{"reason": reason})}})
	expect(t, again, 409, "lockdown_on")
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/lockdown/lift", as: o1, body: map[string]any{}}), 403, "stepup_required")
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/lockdown/lift", as: o1,
		body: map[string]any{"passkey": h.proof(o1, ListenerMgmt, "lockdown.lift", map[string]string{})}}), 200, "")
	if tok, lr := h.login(ListenerPublic, m, true); tok == "" {
		t.Fatalf("member can't sign in after lift: %s", lr.Raw)
	}
}

func TestLoginLockout(t *testing.T) {
	h := newHarness(t)
	m := h.addPerson("m@example.org", "member")
	for i := 0; i < 5; i++ {
		_, r := h.login(ListenerPublic, m, false)
		expect(t, r, 401, "passkey_not_accepted")
	}
	if h.count("SELECT count(*) FROM audit_events WHERE action = 'auth.lockout'") != 1 {
		t.Fatal("lockout not audited")
	}
	// Even a good passkey fails while locked, with the same generic error.
	tok, r := h.login(ListenerPublic, m, true)
	if tok != "" || r.err() != "passkey_not_accepted" {
		t.Fatalf("signed in while locked: %s", r.Raw)
	}
	h.now = h.now.Add(16 * 60e9)
	if tok, r := h.login(ListenerPublic, m, true); tok == "" {
		t.Fatalf("still locked after 16 minutes: %s", r.Raw)
	}
}
