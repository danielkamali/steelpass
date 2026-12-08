import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { decodeRoot, encodeDirectory, encodeRoot, fingerprint, hash32, resolveGenesis, signRoot, verifyChain, verifyDirectory, ZERO_HASH, type RootStatement, type SignedRoot } from "../src/crypto/directory";
import { newId } from "../src/crypto/entry";
import { inviteFragment, inviteMac, newBindingKey, openBindingKey, parseInviteFragment, sealBindingKey, verifyInviteMac } from "../src/crypto/invite";
import { generateUserKeys } from "../src/crypto/keys";
import { Builder } from "../src/crypto/enc";
import { initSodium, s } from "../src/crypto/sodium";

await initSodium();

function owner() {
  const k = generateUserKeys(new Uint8Array(32));
  return { id: newId(), pub: k.pub, sec: k.secrets };
}

function root(seq: number, prev: Uint8Array, owners: ReturnType<typeof owner>[], recoveryPk: Uint8Array | null = null): Uint8Array {
  const r: RootStatement = { seq, prevHash: prev, owners: owners.map((o) => ({ userId: o.id, signPk: o.pub.signPk })), recoveryPk, issuedAt: 1_765_000_000 };
  return encodeRoot(r);
}

function signed(stmt: Uint8Array, signers: ReturnType<typeof owner>[], extra: Record<string, Uint8Array> = {}): SignedRoot {
  const signatures: Record<string, Uint8Array> = { ...extra };
  for (const o of signers) signatures[o.id] = signRoot(stmt, o.sec.signSk);
  return { statement: stmt, signatures };
}

describe("root chain", () => {
  const [a, b, c] = [owner(), owner(), owner()];
  const recovery = s().crypto_sign_keypair();
  const g = root(1, ZERO_HASH, [a, b], recovery.publicKey);
  const genesis = signed(g, [a, b]);
  const gh = hash32(g);

  test("genesis signed by both founding owners verifies", () => {
    const st = verifyChain([genesis], gh);
    assert.equal(st.head.owners.length, 2);
    assert.deepEqual(decodeRoot(g).recoveryPk, recovery.publicKey);
  });

  test("genesis must match the pinned hash and carry every founder's signature", () => {
    assert.throws(() => verifyChain([genesis], new Uint8Array(32)));
    assert.throws(() => verifyChain([signed(g, [a])], gh));
    const solo = root(1, ZERO_HASH, [a]);
    assert.throws(() => verifyChain([signed(solo, [a])], hash32(solo)));
  });

  test("a later root needs two owners of the previous root", () => {
    const r2 = root(2, gh, [a, c]); // transfer: b hands over to c
    assert.ok(verifyChain([genesis, signed(r2, [a, b])], gh));
    assert.throws(() => verifyChain([genesis, signed(r2, [a])], gh)); // one owner alone
    assert.throws(() => verifyChain([genesis, signed(r2, [a, c])], gh)); // c isn't an owner yet
    assert.throws(() => verifyChain([genesis, signed(root(2, new Uint8Array(32), [a, c]), [a, b])], gh)); // wrong prev hash
    assert.throws(() => verifyChain([genesis, signed(root(3, gh, [a, c]), [a, b])], gh)); // wrong sequence
    const tampered = signed(r2, [a, b]);
    tampered.statement = tampered.statement.slice();
    tampered.statement[tampered.statement.length - 1]! ^= 1;
    assert.throws(() => verifyChain([genesis, tampered], gh));
  });

  test("recovery key may add exactly one owner and must clear itself", () => {
    const add = root(2, gh, [a, b, c], null);
    const sig = { recovery: s().crypto_sign_detached(add, recovery.privateKey) };
    assert.equal(verifyChain([genesis, signed(add, [], sig)], gh).head.owners.length, 3);

    const keepsKey = root(2, gh, [a, b, c], recovery.publicKey);
    assert.throws(() => verifyChain([genesis, signed(keepsKey, [], { recovery: s().crypto_sign_detached(keepsKey, recovery.privateKey) })], gh));
    const replaces = root(2, gh, [a, c], null); // drops b: not allowed for recovery
    assert.throws(() => verifyChain([genesis, signed(replaces, [], { recovery: s().crypto_sign_detached(replaces, recovery.privateKey) })], gh));
    const wrongKey = s().crypto_sign_keypair();
    assert.throws(() => verifyChain([genesis, signed(add, [], { recovery: s().crypto_sign_detached(add, wrongKey.privateKey) })], gh));
  });

  test("founding owners trust only a genesis they signed themselves", () => {
    assert.deepEqual(resolveGenesis(ZERO_HASH, a.id, a.pub.signPk, [genesis]), gh);
    assert.deepEqual(resolveGenesis(gh, c.id, c.pub.signPk, [genesis]), gh); // pinned: used as is
    assert.throws(() => resolveGenesis(ZERO_HASH, c.id, c.pub.signPk, [genesis])); // not listed
    assert.throws(() => resolveGenesis(ZERO_HASH, a.id, a.pub.signPk, [signed(g, [b])])); // my signature missing
    const fake = root(1, ZERO_HASH, [a, c]); // server-made root naming me with a stranger
    assert.throws(() => resolveGenesis(ZERO_HASH, a.id, a.pub.signPk, [signed(fake, [c])]));
  });

  test("owner list must be sorted and unique", () => {
    const [lo, hi] = [a, b].sort((x, y) => (x.id < y.id ? -1 : 1));
    const raw = (list: ReturnType<typeof owner>[]) => {
      const set = new Builder();
      for (const o of list) set.str(o.id).bytes(o.pub.signPk);
      return new Builder("sp1-root").u64(1).bytes(ZERO_HASH).bytes(set.out()).bytes(new Uint8Array(0)).u64(0).out();
    };
    assert.doesNotThrow(() => decodeRoot(raw([lo!, hi!])));
    assert.throws(() => decodeRoot(raw([hi!, lo!])));
    assert.throws(() => decodeRoot(raw([lo!, lo!])));
  });
});

describe("directory entries", () => {
  const [a, b] = [owner(), owner()];
  const g = root(1, ZERO_HASH, [a, b]);
  const chain = verifyChain([signed(g, [a, b])], hash32(g));
  const member = owner();
  const entry = { userId: member.id, email: "m@example.org", boxPk: member.pub.boxPk, signPk: member.pub.signPk, issuedAt: 1, rootHash: hash32(g) };

  test("an owner-signed entry verifies", () => {
    const st = encodeDirectory(entry);
    const d = verifyDirectory(st, a.id, s().crypto_sign_detached(st, a.sec.signSk), chain);
    assert.deepEqual(d.boxPk, member.pub.boxPk);
  });

  test("entries signed by a non-owner, for an unknown root, or edited are refused", () => {
    const st = encodeDirectory(entry);
    assert.throws(() => verifyDirectory(st, member.id, s().crypto_sign_detached(st, member.sec.signSk), chain));
    const unknownRoot = encodeDirectory({ ...entry, rootHash: new Uint8Array(32) });
    assert.throws(() => verifyDirectory(unknownRoot, a.id, s().crypto_sign_detached(unknownRoot, a.sec.signSk), chain));
    const sig = s().crypto_sign_detached(st, a.sec.signSk);
    const swapped = encodeDirectory({ ...entry, boxPk: owner().pub.boxPk }); // server swaps the key
    assert.throws(() => verifyDirectory(swapped, a.id, sig, chain));
  });

  test("fingerprints: 8 groups of 4, different per key", () => {
    const f = fingerprint(member.id, member.pub.boxPk, member.pub.signPk);
    assert.equal(f.length, 8);
    assert.ok(f.every((g) => /^[0-9A-F]{4}$/.test(g)));
    assert.notDeepEqual(fingerprint(member.id, owner().pub.boxPk, member.pub.signPk), f);
  });
});

describe("invite binding", () => {
  const o = owner();
  const m = owner();
  const bk = newBindingKey();

  test("owner opens the sealed binding key and checks the new person's MAC", () => {
    const sealed = sealBindingKey(bk, o.pub.boxPk);
    const opened = openBindingKey(sealed, o.pub.boxPk, o.sec.boxSk);
    const mac = inviteMac(bk, m.id, "m@example.org", m.pub.boxPk, m.pub.signPk);
    assert.ok(verifyInviteMac(mac, opened, m.id, "m@example.org", m.pub.boxPk, m.pub.signPk));
    // Server substitutes keys or email: MAC fails.
    assert.ok(!verifyInviteMac(mac, opened, m.id, "m@example.org", owner().pub.boxPk, m.pub.signPk));
    assert.ok(!verifyInviteMac(mac, opened, m.id, "x@example.org", m.pub.boxPk, m.pub.signPk));
    assert.ok(!verifyInviteMac(mac, newBindingKey(), m.id, "m@example.org", m.pub.boxPk, m.pub.signPk));
  });

  test("link fragment round trip", () => {
    const token = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const gh = s().randombytes_buf(32);
    const p = parseInviteFragment("#" + inviteFragment(token, bk, gh));
    assert.equal(p.token, token);
    assert.deepEqual(p.bk, bk);
    assert.deepEqual(p.genesisPrefix, gh.subarray(0, 16));
    assert.equal(parseInviteFragment(token).bk, null); // founding-owner link
    assert.throws(() => parseInviteFragment("short"));
    assert.throws(() => parseInviteFragment(token + ".AAAA.BBBB"));
  });
});
