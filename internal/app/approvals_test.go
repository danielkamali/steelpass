package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"steelpass/internal/policy"
)

func requestPolicy(h *harness, p *person, value string) resp {
	params := map[string]string{"key": "session_idle", "value": value}
	return h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/policy", as: p, body: map[string]any{
		"key": "session_idle", "value": value, "reason": "shared screens", "passkey": h.proof(p, ListenerMgmt, "request.policy", params)}})
}

func approve(h *harness, p *person, id string) resp {
	return h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/approvals/" + id + "/approve", as: p,
		body: map[string]any{"passkey": h.proof(p, ListenerMgmt, "approval.approve", map[string]string{"id": id})}})
}

func TestOwnerCannotApproveOwnRequest(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	r := requestPolicy(h, o1, "10m")
	expect(t, r, 200, "")
	id := r.Body["id"].(string)

	expect(t, approve(h, o1, id), 403, "approval_self")
	pol, _ := policy.Load(context.Background(), h.a.DB)
	if pol.SessionIdle != 15*time.Minute {
		t.Fatal("policy changed without a second owner")
	}
	expect(t, approve(h, o2, id), 200, "")
	pol, _ = policy.Load(context.Background(), h.a.DB)
	if pol.SessionIdle != 10*time.Minute {
		t.Fatalf("approved policy not applied: %v", pol.SessionIdle)
	}
	expect(t, approve(h, o2, id), 409, "approval_not_pending")
}

func TestApprovalNeedsItsOwnPasskeyCheck(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	id := requestPolicy(h, o1, "10m").Body["id"].(string)
	path := "/api/owner/approvals/" + id + "/approve"

	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: path, as: o2, body: map[string]any{}}), 403, "stepup_required")

	// A passkey check made for a different action can't be spent here.
	other := h.proof(o2, ListenerMgmt, "lockdown.lift", map[string]string{})
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: path, as: o2, body: map[string]any{"passkey": other}}), 401, "passkey_not_accepted")

	// Nor one made for approving a different request.
	wrong := h.proof(o2, ListenerMgmt, "approval.approve", map[string]string{"id": "someotherid"})
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: path, as: o2, body: map[string]any{"passkey": wrong}}), 401, "passkey_not_accepted")

	// A valid proof works once.
	good := h.proof(o2, ListenerMgmt, "approval.approve", map[string]string{"id": id})
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: path, as: o2, body: map[string]any{"passkey": good}}), 200, "")
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: path, as: o2, body: map[string]any{"passkey": good}}), 401, "passkey_not_accepted")
}

func TestApprovalExpires(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	id := requestPolicy(h, o1, "10m").Body["id"].(string)

	h.now = h.now.Add(24*time.Hour + time.Second)
	tok, lr := h.login(ListenerMgmt, o2, true) // the old session timed out meanwhile
	if tok == "" {
		t.Fatal(lr.Raw)
	}
	o2.mg = tok
	expect(t, approve(h, o2, id), 409, "approval_expired") // expired even before housekeeping runs
	h.a.housekeeping(context.Background(), nil)
	if h.count("SELECT count(*) FROM approvals WHERE id = ? AND status = 'expired'", id) != 1 {
		t.Fatal("request not marked expired")
	}
	if h.count("SELECT count(*) FROM audit_events WHERE action = 'approval.expire' AND target_id = ?", id) != 1 {
		t.Fatal("expiry not audited")
	}
	expect(t, approve(h, o2, id), 409, "approval_not_pending")
}

func TestApprovalsNeedTwoOwners(t *testing.T) {
	h := newHarness(t)
	o1 := h.addPerson("o1@example.org", "owner")
	expect(t, requestPolicy(h, o1, "10m"), 409, "second_owner_required")
}

func TestRejectNeedsReason(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	id := requestPolicy(h, o1, "10m").Body["id"].(string)
	path := "/api/owner/approvals/" + id + "/reject"
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: path, as: o2, body: map[string]any{"reason": " "}}), 400, "reason_required")
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: path, as: o2, body: map[string]any{"reason": "not now"}}), 200, "")
}

func TestAdminRevokeDevicesGoesToOwner(t *testing.T) {
	h := newHarness(t)
	admin := h.addPerson("a@example.org", "admin")
	o1, _ := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	m := h.addPerson("m@example.org", "member")
	h.exec("INSERT INTO devices (id, user_id, name, platform, cert_sha256, enrolled_at) VALUES ('d1', ?, 'Laptop', 'macOS', ?, 0)",
		m.ID, strings.Repeat("aa", 32))
	r := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/admin/users/" + m.ID + "/revoke-devices", as: admin,
		body: map[string]any{"reason": "lost phone", "passkey": h.proof(admin, ListenerMgmt, "request.revoke_all", map[string]string{"userId": m.ID})}})
	expect(t, r, 200, "")
	if h.count("SELECT count(*) FROM devices WHERE revoked_at IS NULL") != 1 {
		t.Fatal("devices revoked before approval")
	}
	expect(t, approve(h, o1, r.Body["id"].(string)), 200, "")
	if h.count("SELECT count(*) FROM devices WHERE revoked_at IS NULL") != 0 {
		t.Fatal("devices not revoked after approval")
	}
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m}), 401, "unauthorized")
}

func TestRestoreApprovalIssuesOneTimeToken(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	file := "steelpass-20261208T030000Z.db.age"
	h.exec("INSERT INTO backups (id, started_at, kind, file, bytes, sha256, result) VALUES ('b1', 0, 'scheduled', ?, 10, 'x', 'ok')", file)
	params := map[string]string{"file": file}
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/restore", as: o1,
		body: map[string]any{"file": "steelpass-other.db.age", "reason": "x", "passkey": h.proof(o1, ListenerMgmt, "request.restore", map[string]string{"file": "steelpass-other.db.age"})}}), 404, "not_found")
	r := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/restore", as: o1,
		body: map[string]any{"file": file, "reason": "bad import yesterday", "passkey": h.proof(o1, ListenerMgmt, "request.restore", params)}})
	expect(t, r, 200, "")
	id := r.Body["id"].(string)
	expect(t, approve(h, o1, id), 403, "approval_self")
	a := approve(h, o2, id)
	expect(t, a, 200, "")
	tok, _ := a.Body["restoreToken"].(string)
	if len(tok) != 32 || h.count("SELECT count(*) FROM restore_tokens WHERE used_at IS NULL AND file = ?", file) != 1 {
		t.Fatalf("no usable token issued: %s", a.Raw)
	}
	if strings.Contains(h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/owner/approvals", as: o1}).Raw, tok) {
		t.Fatal("token visible in the approvals list")
	}
}

func TestApproveRepliesWithJSONObject(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	r := approve(h, o2, requestPolicy(h, o1, "10m").Body["id"].(string))
	if r.Code != 200 || r.Body == nil || r.Body["ok"] != true {
		t.Fatalf("approve reply: %d %s", r.Code, r.Raw)
	}
}
