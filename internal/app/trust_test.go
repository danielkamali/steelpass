package app

import (
	"crypto/ed25519"
	"sort"
	"testing"

	"steelpass/internal/enc"
	"steelpass/internal/ids"
	"steelpass/internal/trust"
)

// genesis builds root 1 the way the client does (web/src/crypto/directory.ts).
func genesis(owners ...*person) []byte {
	sorted := append([]*person(nil), owners...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	set := &enc.Builder{}
	for _, o := range sorted {
		set.Str(o.ID).Bytes(o.signSK.Public().(ed25519.PublicKey))
	}
	return enc.New("sp1-root").U64(1).Bytes(trust.ZeroHash).Bytes(set.Out()).Bytes(nil).U64(1).Out()
}

func notReady(h *harness) { h.exec("UPDATE org SET ready = 0") }

func postGenesis(h *harness, p *person, st []byte, sk ed25519.PrivateKey) resp {
	return h.do(req{method: "POST", path: "/api/roots/genesis", as: p, body: map[string]any{"statement": st, "signature": ed25519.Sign(sk, st)}})
}

func TestGenesisRoot(t *testing.T) {
	h := newHarness(t)
	notReady(h)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	m := h.addPerson("m@example.org", "member")
	st := genesis(o1, o2)

	expect(t, postGenesis(h, m, st, m.signSK), 403, "forbidden")
	expect(t, postGenesis(h, o1, genesis(o1), o1.signSK), 400, "statement_invalid")        // leaves out an owner
	expect(t, postGenesis(h, o1, genesis(o1, o2, m), o1.signSK), 400, "statement_invalid") // adds a non-owner
	expect(t, postGenesis(h, o1, st, o2.signSK), 400, "statement_invalid")                 // signed with someone else's key
	expect(t, h.do(req{method: "GET", path: "/api/folders", as: o1}), 503, "org_setup_incomplete")

	expect(t, postGenesis(h, o1, st, o1.signSK), 200, "")
	if ready, _ := orgReady(t.Context(), h.a.DB); ready {
		t.Fatal("ready with one signature")
	}
	other := genesis(o1, o2)
	other[len(other)-1] = 2 // different issuedAt: a different statement
	expect(t, postGenesis(h, o2, other, o2.signSK), 409, "statement_differs")
	r := postGenesis(h, o2, st, o2.signSK)
	expect(t, r, 200, "")
	if r.Body["complete"] != true {
		t.Fatal("not complete after both signatures")
	}
	expect(t, h.do(req{method: "GET", path: "/api/folders", as: o1}), 200, "")
	expect(t, postGenesis(h, o1, st, o1.signSK), 409, "conflict") // can't redo genesis
}

// dirStatement builds a directory entry the way the client does.
func dirStatement(h *harness, p *person, rootHash []byte) []byte {
	var box, sign []byte
	if err := h.a.DB.QueryRow("SELECT box_pk, sign_pk FROM user_keys WHERE user_id = ?", p.ID).Scan(&box, &sign); err != nil {
		h.t.Fatal(err)
	}
	return enc.New("sp1-dir").Str(p.ID).Str(p.Email).Bytes(box).Bytes(sign).U64(1).Bytes(rootHash).Out()
}

func readyOrg(h *harness, o1, o2 *person) []byte {
	st := genesis(o1, o2)
	h.exec("INSERT INTO roots (seq, statement, signatures, hash, complete, created_at) VALUES (1, ?, '{}', ?, 1, 0)", st, trust.Hash(st))
	return trust.Hash(st)
}

func signDir(h *harness, signer, target *person, st []byte) resp {
	return h.do(req{method: "POST", path: "/api/directory/" + target.ID + "/sign", as: signer,
		body: map[string]any{"statement": st, "signature": ed25519.Sign(signer.signSK, st)}})
}

func TestDirectorySigning(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	m := h.addPerson("m@example.org", "member")
	rh := readyOrg(h, o1, o2)

	good := dirStatement(h, m, rh)
	expect(t, signDir(h, m, m, good), 403, "forbidden") // members can't sign
	wrongRoot := dirStatement(h, m, make([]byte, 32))
	expect(t, signDir(h, o1, m, wrongRoot), 400, "statement_invalid")
	swapped := enc.New("sp1-dir").Str(m.ID).Str(m.Email).Bytes(ids.Token(32)).Bytes(ids.Token(32)).U64(1).Bytes(rh).Out()
	expect(t, signDir(h, o1, m, swapped), 400, "statement_invalid") // keys not the ones on file
	expect(t, signDir(h, o1, o2, good), 400, "statement_invalid")   // statement is about someone else
	expect(t, signDir(h, o1, m, good), 200, "")
	if h.count("SELECT count(*) FROM directory WHERE user_id = ? AND signer_id = ?", m.ID, o1.ID) != 1 {
		t.Fatal("signature not stored")
	}
}

func shareBody(p *person, folder, to string, kv int64, role string) map[string]any {
	sealed := ids.Token(80)
	return map[string]any{"userId": to, "role": role, "keyVersion": kv, "sealed": sealed,
		"wrapSig": ed25519.Sign(p.signSK, trust.WrapMessage(folder, kv, to, sealed))}
}

func TestShareRules(t *testing.T) {
	h := newHarness(t)
	o1, o2 := h.addPerson("o1@example.org", "owner"), h.addPerson("o2@example.org", "owner")
	alice, bob := h.addPerson("alice@example.org", "member"), h.addPerson("bob@example.org", "member")
	rh := readyOrg(h, o1, o2)
	f := h.folder(alice, "Finance")
	path := "/api/folders/" + f + "/members"

	expect(t, h.do(req{method: "POST", path: path, as: alice, body: shareBody(alice, f, bob.ID, 1, "editor")}), 409, "directory_unsigned")
	expect(t, signDir(h, o1, bob, dirStatement(h, bob, rh)), 200, "")

	forged := shareBody(alice, f, bob.ID, 1, "editor")
	forged["wrapSig"] = ed25519.Sign(bob.signSK, trust.WrapMessage(f, 1, bob.ID, forged["sealed"].([]byte)))
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: forged}), 400, "signature_invalid")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: shareBody(alice, f, bob.ID, 2, "editor")}), 409, "stale_key_version")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: shareBody(alice, f, bob.ID, 1, "owner")}), 400, "bad_request")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: shareBody(alice, f, bob.ID, 1, "viewer")}), 200, "")
	expect(t, h.do(req{method: "POST", path: path, as: bob, body: shareBody(bob, f, o1.ID, 1, "viewer")}), 403, "forbidden")
	expect(t, h.do(req{method: "PATCH", path: path + "/" + bob.ID, as: alice, body: map[string]any{"role": "editor"}}), 200, "")
	expect(t, h.do(req{method: "PATCH", path: path + "/" + alice.ID, as: alice, body: map[string]any{"role": "viewer"}}), 404, "not_found")
}

func TestRotateRules(t *testing.T) {
	h := newHarness(t)
	alice, bob, carol := h.addPerson("alice@example.org", "member"), h.addPerson("bob@example.org", "member"), h.addPerson("carol@example.org", "member")
	f := h.folder(alice, "Finance")
	e1, e2 := h.entry(alice, f), h.entry(alice, f)
	h.addMember(f, bob, "editor")
	h.addMember(f, carol, "viewer")
	path := "/api/folders/" + f + "/rotate"
	rev := int64(h.count("SELECT revision FROM folders WHERE id = ?", f))

	body := func(signer *person, entries []string, wraps []*person, remove []string) map[string]any {
		es := []map[string]any{}
		for _, id := range entries {
			es = append(es, map[string]any{"id": id, "summary": ct(1), "secret": ct(1)})
		}
		ws := []map[string]any{}
		for _, p := range wraps {
			sealed := ids.Token(80)
			ws = append(ws, map[string]any{"userId": p.ID, "sealed": sealed, "wrapSig": ed25519.Sign(signer.signSK, trust.WrapMessage(f, 2, p.ID, sealed))})
		}
		return map[string]any{"fromVersion": 1, "expectedRevision": rev, "removeUserIds": remove, "entries": es, "wraps": ws}
	}

	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(alice, []string{e1, e2}, []*person{alice, bob}, []string{carol.ID})}), 403, "stepup_required")
	h.stepUp(alice)
	h.stepUp(bob)
	h.stepUp(carol)
	expect(t, h.do(req{method: "GET", path: "/api/folders/" + f + "/rotation-input", as: carol}), 403, "forbidden")
	in := h.do(req{method: "GET", path: "/api/folders/" + f + "/rotation-input", as: alice})
	expect(t, in, 200, "")
	if len(in.Body["entries"].([]any)) != 2 || h.count("SELECT count(*) FROM audit_events WHERE action = 'folder.rotate_prepare'") != 1 {
		t.Fatal("rotation input wrong or not audited")
	}
	expect(t, h.do(req{method: "POST", path: path, as: carol, body: body(carol, []string{e1, e2}, []*person{alice, bob, carol}, nil)}), 403, "forbidden")
	expect(t, h.do(req{method: "POST", path: path, as: bob, body: body(bob, []string{e1, e2}, []*person{alice, bob}, []string{carol.ID})}), 403, "forbidden")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(alice, []string{e1}, []*person{alice, bob}, []string{carol.ID})}), 409, "entries_mismatch")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(alice, []string{e1, e2}, []*person{alice, bob, carol}, []string{carol.ID})}), 400, "wraps_mismatch")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(alice, []string{e1, e2}, []*person{alice}, []string{carol.ID})}), 400, "wraps_mismatch")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(bob, []string{e1, e2}, []*person{alice, bob}, []string{carol.ID})}), 400, "signature_invalid")
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(alice, []string{e1, e2}, []*person{bob, carol}, []string{alice.ID})}), 400, "bad_request") // can't remove the owner
	if h.count("SELECT key_version FROM folders WHERE id = ?", f) != 1 {
		t.Fatal("a refused rotation changed the folder")
	}

	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(alice, []string{e1, e2}, []*person{alice, bob}, []string{carol.ID})}), 200, "")
	if h.count("SELECT count(*) FROM entries WHERE folder_id = ? AND key_version = 2", f) != 2 {
		t.Fatal("not every entry moved to the new key version")
	}
	if h.count("SELECT count(*) FROM wrapped_keys WHERE folder_id = ?", f) != 2 || h.count("SELECT count(*) FROM wrapped_keys WHERE user_id = ?", carol.ID) != 0 {
		t.Fatal("wraps should be exactly the remaining members' new ones")
	}
	expect(t, h.do(req{method: "GET", path: "/api/folders/" + f + "/entries", as: carol}), 404, "not_found")
	// Replaying the same rotation fails: version and revision moved on.
	expect(t, h.do(req{method: "POST", path: path, as: alice, body: body(alice, []string{e1, e2}, []*person{alice, bob}, nil)}), 409, "folder_changed")
}
