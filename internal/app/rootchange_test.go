package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"steelpass/internal/enc"
	"steelpass/internal/ids"
	"steelpass/internal/trust"
)

type ownerKey struct {
	id string
	pk ed25519.PublicKey
}

func keyOf(p *person) ownerKey { return ownerKey{p.ID, p.signSK.Public().(ed25519.PublicKey)} }

// rootStatement builds root seq the way web/src/crypto/directory.ts does.
func rootStatement(seq uint64, prev []byte, owners []ownerKey, recovery []byte) []byte {
	sort.Slice(owners, func(i, j int) bool { return owners[i].id < owners[j].id })
	set := &enc.Builder{}
	for _, o := range owners {
		set.Str(o.id).Bytes(o.pk)
	}
	return enc.New("sp1-root").U64(seq).Bytes(prev).Bytes(set.Out()).Bytes(recovery).U64(uint64(time.Now().Unix())).Out()
}

// readyOrgWith stores a complete genesis for these owners and returns its hash.
func readyOrgWith(h *harness, owners ...*person) []byte {
	var ks []ownerKey
	for _, o := range owners {
		ks = append(ks, keyOf(o))
	}
	st := rootStatement(1, trust.ZeroHash, ks, nil)
	h.exec("INSERT INTO roots (seq, statement, signatures, hash, complete, created_at) VALUES (1, ?, '{}', ?, 1, 0)", st, trust.Hash(st))
	return trust.Hash(st)
}

func approveRoot(h *harness, p *person, id string, statement []byte) resp {
	return h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/approvals/" + id + "/approve", as: p, body: map[string]any{
		"passkey": h.proof(p, ListenerMgmt, "approval.approve", map[string]string{"id": id}), "rootSignature": ed25519.Sign(p.signSK, statement)}})
}

func TestTransferOwnership(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	adm, mem := h.addPerson("adm@example.org", "admin"), h.addPerson("m@example.org", "member")
	g := readyOrgWith(h, o1, o2)
	good := rootStatement(2, g, []ownerKey{keyOf(o2), keyOf(adm)}, nil)
	ask := func(target *person, st []byte, signer *person) resp {
		return h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/transfer", as: o1, body: map[string]any{
			"userId": target.ID, "statement": st, "signature": ed25519.Sign(signer.signSK, st), "reason": "leaving",
			"passkey": h.proof(o1, ListenerMgmt, "request.transfer", map[string]string{"userId": target.ID})}})
	}
	expect(t, ask(mem, rootStatement(2, g, []ownerKey{keyOf(o2), keyOf(mem)}, nil), o1), 400, "transfer_target") // members can't receive it
	expect(t, ask(adm, rootStatement(2, g, []ownerKey{keyOf(o1), keyOf(o2), keyOf(adm)}, nil), o1), 400, "statement_invalid")
	expect(t, ask(adm, rootStatement(3, g, []ownerKey{keyOf(o2), keyOf(adm)}, nil), o1), 400, "statement_invalid")
	expect(t, ask(adm, good, o2), 400, "statement_invalid") // signed by someone else
	r := ask(adm, good, o1)
	expect(t, r, 200, "")
	id := r.Body["id"].(string)
	expect(t, ask(adm, good, o1), 409, "root_change_pending")

	expect(t, approveRoot(h, o2, id, []byte("not the statement")), 400, "statement_invalid")
	expect(t, approveRoot(h, o2, id, good), 200, "")
	tr := h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/transfer", as: adm})
	transfer := tr.Body["transfer"].(map[string]any)
	tid := transfer["id"].(string)
	if h.count("SELECT role = 'owner' FROM users WHERE id = ?", adm.ID) != 0 {
		t.Fatal("role changed before acceptance")
	}
	accept := func(p *person, sig []byte) resp {
		return h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/transfer/" + tid + "/accept", as: p,
			body: map[string]any{"signature": sig, "passkey": h.proof(p, ListenerMgmt, "transfer.accept", map[string]string{"id": tid})}})
	}
	other := h.addPerson("adm2@example.org", "admin")
	expect(t, accept(other, ed25519.Sign(other.signSK, good)), 404, "not_found")
	expect(t, accept(adm, ed25519.Sign(o2.signSK, good)), 400, "statement_invalid")
	expect(t, accept(adm, ed25519.Sign(adm.signSK, good)), 200, "")
	if h.count("SELECT count(*) FROM users WHERE (id = ? AND role = 'owner') OR (id = ? AND role = 'admin')", adm.ID, o1.ID) != 2 {
		t.Fatal("roles not swapped")
	}
	if h.count("SELECT count(*) FROM roots WHERE seq = 2 AND complete = 1") != 1 {
		t.Fatal("root 2 not complete")
	}
}

func TestTransferExpires(t *testing.T) {
	h := newHarness(t)
	o1, o2, adm := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner"), h.addPerson("adm@example.org", "admin")
	g := readyOrgWith(h, o1, o2)
	st := rootStatement(2, g, []ownerKey{keyOf(o2), keyOf(adm)}, nil)
	r := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/transfer", as: o1, body: map[string]any{
		"userId": adm.ID, "statement": st, "signature": ed25519.Sign(o1.signSK, st), "reason": "x",
		"passkey": h.proof(o1, ListenerMgmt, "request.transfer", map[string]string{"userId": adm.ID})}})
	expect(t, approveRoot(h, o2, r.Body["id"].(string), st), 200, "")
	h.now = h.now.Add(49 * time.Hour)
	h.a.housekeeping(context.Background(), nil)
	if h.count("SELECT count(*) FROM roots WHERE complete = 0") != 0 || h.count("SELECT count(*) FROM transfers WHERE status = 'expired'") != 1 {
		t.Fatal("unaccepted transfer did not expire")
	}
}

func TestRecoverySetupDrillAndUse(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	c1, c2, c3 := h.addPerson("c1@example.org", "member"), h.addPerson("c2@example.org", "member"), h.addPerson("c3@example.org", "member")
	g := readyOrgWith(h, o1, o2)
	for _, p := range []*person{c1, c2, c3} {
		h.exec("INSERT INTO directory (user_id, statement, signer_id, signature) VALUES (?, x'01', ?, x'01')", p.ID, o1.ID)
	}
	recPK, recSK, _ := ed25519.GenerateKey(nil)
	st := rootStatement(2, g, []ownerKey{keyOf(o1), keyOf(o2)}, recPK)
	custodians := []map[string]any{}
	for i, p := range []*person{c1, c2, c3} {
		custodians = append(custodians, map[string]any{"userId": p.ID, "sealed": ids.Token(81), "fingerprint": []string{"AAAA BBBB CCCC DDDD", "1111 2222 3333 4444", "ABCD EF01 2345 6789"}[i]})
	}
	r := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/recovery/setup", as: o1, body: map[string]any{
		"statement": st, "signature": ed25519.Sign(o1.signSK, st), "custodians": custodians, "reason": "set up recovery",
		"passkey": h.proof(o1, ListenerMgmt, "request.recovery", map[string]string{})}})
	expect(t, r, 200, "")
	expect(t, approveRoot(h, o2, r.Body["id"].(string), st), 200, "")

	// A custodian confirms their share by its fingerprint; the sealed copy is then deleted.
	expect(t, h.do(req{method: "POST", path: "/api/me/recovery-share/confirm", as: c2, body: map[string]any{"fingerprint": "0000 0000 0000 0000"}}), 400, "fingerprint_mismatch")
	expect(t, h.do(req{method: "POST", path: "/api/me/recovery-share/confirm", as: c2, body: map[string]any{"fingerprint": "1111 2222 3333 4444"}}), 200, "")
	if h.count("SELECT count(*) FROM custodians WHERE user_id = ? AND sealed_share IS NULL AND confirmed_at IS NOT NULL", c2.ID) != 1 {
		t.Fatal("share not confirmed")
	}

	// Drill: the server checks the rebuilt key signs a fresh challenge.
	ch := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/recovery/drill/begin", as: o1, body: map[string]any{}})
	challenge := unb64(ch.Body["challenge"].(string))
	_, wrongSK, _ := ed25519.GenerateKey(nil)
	bad := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/recovery/drill/finish", as: o1, body: map[string]any{"signature": ed25519.Sign(wrongSK, challenge)}})
	if bad.Body["result"] != "failed" {
		t.Fatal("wrong key passed the drill")
	}
	ch = h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/recovery/drill/begin", as: o1, body: map[string]any{}})
	good := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/recovery/drill/finish", as: o1, body: map[string]any{"signature": ed25519.Sign(recSK, unb64(ch.Body["challenge"].(string)))}})
	if good.Body["result"] != "passed" {
		t.Fatalf("drill: %s", good.Raw)
	}

	// Use: unauthenticated, 15-minute notice, then one owner invite, then the new root.
	start := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/start", body: map[string]any{"reason": "Both Owners lost their passkeys"}})
	expect(t, start, 200, "")
	rid := start.Body["id"].(string)
	bkHash := sha256.Sum256([]byte("bk"))
	inviteBody := func(sk ed25519.PrivateKey) map[string]any {
		msg := enc.New("sp1-recovery-invite").Str(rid).Str("new@example.org").Bytes(bkHash[:]).Out()
		return map[string]any{"email": "new@example.org", "bkHash": bkHash[:], "signature": ed25519.Sign(sk, msg)}
	}
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + rid + "/invite", body: inviteBody(recSK)}), 409, "recovery_notice")
	h.now = h.now.Add(16 * time.Minute)
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + rid + "/invite", body: inviteBody(wrongSK)}), 401, "passkey_not_accepted")
	inv := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + rid + "/invite", body: inviteBody(recSK)})
	expect(t, inv, 200, "")
	if inv.Body["token"] == "" {
		t.Fatal("no invite token")
	}
	// Stand in for the new owner finishing setup with that invite.
	newOwner := h.addPerson("new@example.org", "owner")
	var inviteID string
	_ = h.a.DB.QueryRow("SELECT invite_id FROM recovery_requests WHERE id = ?", rid).Scan(&inviteID)
	h.exec("INSERT INTO directory (user_id, invite_id) VALUES (?, ?)", newOwner.ID, inviteID)

	head2 := trust.Hash(st)
	final := rootStatement(3, head2, []ownerKey{keyOf(o1), keyOf(o2), keyOf(newOwner)}, nil)
	keepsKey := rootStatement(3, head2, []ownerKey{keyOf(o1), keyOf(o2), keyOf(newOwner)}, recPK)
	dropsOwner := rootStatement(3, head2, []ownerKey{keyOf(o1), keyOf(newOwner)}, nil)
	for _, stmt := range [][]byte{keepsKey, dropsOwner} {
		expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + rid + "/complete", body: map[string]any{"statement": stmt, "signature": ed25519.Sign(recSK, stmt)}}), 400, "statement_invalid")
	}
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + rid + "/complete", body: map[string]any{"statement": final, "signature": ed25519.Sign(wrongSK, final)}}), 400, "statement_invalid")
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + rid + "/complete", body: map[string]any{"statement": final, "signature": ed25519.Sign(recSK, final)}}), 200, "")
	if h.count("SELECT count(*) FROM roots WHERE seq = 3 AND complete = 1") != 1 || h.count("SELECT count(*) FROM custodians") != 0 {
		t.Fatal("recovery did not complete cleanly")
	}
	var sigs map[string]string
	var sj string
	_ = h.a.DB.QueryRow("SELECT signatures FROM roots WHERE seq = 3").Scan(&sj)
	_ = json.Unmarshal([]byte(sj), &sigs)
	if _, ok := sigs["recovery"]; !ok {
		t.Fatal("recovery signature not stored")
	}
	// The request is finished: nothing further works on it.
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + rid + "/invite", body: inviteBody(recSK)}), 404, "not_found")
}

func TestRecoveryCanBeCancelledDuringNotice(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	admin := h.addPerson("a@example.org", "admin")
	g := readyOrgWith(h, o1, o2)
	recPK, _, _ := ed25519.GenerateKey(nil)
	st := rootStatement(2, g, []ownerKey{keyOf(o1), keyOf(o2)}, recPK)
	h.exec("INSERT INTO roots (seq, statement, signatures, hash, complete, created_at) VALUES (2, ?, '{}', ?, 1, 0)", st, trust.Hash(st))
	start := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/start", body: map[string]any{"reason": "x"}})
	me := h.do(req{listener: ListenerMgmt, method: "GET", path: "/api/me", as: admin})
	if !strings.Contains(me.Raw, start.Body["id"].(string)) {
		t.Fatal("admins don't see the recovery notice")
	}
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/admin/recovery/cancel", as: admin, body: map[string]any{}}), 200, "")
	h.now = h.now.Add(time.Hour)
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/recovery/" + start.Body["id"].(string) + "/invite", body: map[string]any{"email": "x@example.org", "bkHash": make([]byte, 32), "signature": make([]byte, 64)}}), 404, "not_found")
	// Recovery isn't reachable on the public listener at all.
	expect(t, h.do(req{method: "POST", path: "/api/recovery/start", jwt: "ok:x@example.org", body: map[string]any{"reason": "x"}}), 404, "not_found")
}

func TestDecommissionHoldThenLockout(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	m := h.addPerson("m@example.org", "member")
	r := h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/decommission", as: o1, body: map[string]any{
		"reason": "company closing", "passkey": h.proof(o1, ListenerMgmt, "request.decommission", map[string]string{})}})
	expect(t, r, 200, "")
	expect(t, approve(h, o2, r.Body["id"].(string)), 200, "")
	expect(t, h.do(req{method: "GET", path: "/api/me", as: m}), 200, "") // still works during the hold
	expect(t, h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/decommission/cancel", as: o1,
		body: map[string]any{"passkey": h.proof(o1, ListenerMgmt, "decommission.cancel", map[string]string{})}}), 200, "")
	r = h.do(req{listener: ListenerMgmt, method: "POST", path: "/api/owner/decommission", as: o1, body: map[string]any{
		"reason": "for real", "passkey": h.proof(o1, ListenerMgmt, "request.decommission", map[string]string{})}})
	expect(t, approve(h, o2, r.Body["id"].(string)), 200, "")
	h.now = h.now.Add(7*24*time.Hour + time.Minute)
	_, lr := h.login(ListenerPublic, m, true)
	expect(t, lr, 410, "decommissioned")
	m.pub, _ = h.login(ListenerPublic, m, true)
	if m.pub != "" {
		t.Fatal("signed in after decommission")
	}
}
