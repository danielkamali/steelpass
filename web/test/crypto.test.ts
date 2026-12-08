import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { Builder, Reader } from "../src/crypto/enc";
import { decryptPart, encryptEntry, encryptPart, newId, type Secret, type Summary } from "../src/crypto/entry";
import { acceptableWrapper, newFolderKey, openWrap, rotateFolder, signGenesis, verifyGenesis, wrapKey } from "../src/crypto/folder";
import { boxPublic, deriveKek, generateUserKeys, kdfDefault, kdfFallback, newRecoveryCode, newSalt, openBundle, parseRecoveryCode, sealBundle, WRAPPED_BUNDLE_LEN } from "../src/crypto/keys";
import { CryptoError, initSodium, s } from "../src/crypto/sodium";

await initSodium(); // describe() bodies run at load time, so initialise first

const flip = (b: Uint8Array, i: number): Uint8Array => {
  const c = b.slice();
  c[i] = c[i]! ^ 0x01;
  return c;
};

function person(genesis = new Uint8Array(32)) {
  const k = generateUserKeys(genesis);
  return { id: newId(), ...k, me: () => ({ id: "", boxPk: k.pub.boxPk, boxSk: k.secrets.boxSk }) };
}

describe("canonical encoding", () => {
  test("matches the Go encoder byte for byte", () => {
    // Same vector as internal/enc/enc_test.go.
    const got = s().to_hex(new Builder("sp1-test").str("ab").u64(1).bytes(new Uint8Array([0xff])).out());
    assert.equal(got, "00000008" + "7370312d74657374" + "00000002" + "6162" + "00000008" + "0000000000000001" + "00000001" + "ff");
  });

  test("reader rejects truncation and trailing bytes", () => {
    const b = new Builder("x").str("y").out();
    const t = new Reader(b.subarray(0, b.length - 1));
    t.label("x");
    assert.throws(() => t.str()); // last field cut short
    const r = new Reader(new Uint8Array([...b, 0]));
    r.label("x");
    r.str();
    assert.throws(() => r.end());
  });
});

describe("key bundle", () => {
  const p = person(new Uint8Array(32).fill(7));
  const salt = newSalt();
  const kdf = kdfFallback();

  test("round trip under the master password", () => {
    const kek = deriveKek("correct horse battery staple", salt, kdf);
    const wrapped = sealBundle(kek, p.id, "mp", p.secrets);
    assert.equal(wrapped.length, WRAPPED_BUNDLE_LEN);
    const opened = openBundle(kek, p.id, "mp", wrapped);
    assert.deepEqual(opened.signSk, p.secrets.signSk);
    assert.deepEqual(opened.genesis, p.secrets.genesis);
    assert.deepEqual(boxPublic(opened), p.pub.boxPk);
  });

  test("wrong password, wrong user, wrong purpose and any flipped byte all fail", () => {
    const kek = deriveKek("correct horse battery staple", salt, kdf);
    const wrapped = sealBundle(kek, p.id, "mp", p.secrets);
    assert.throws(() => openBundle(deriveKek("correct horse battery stapler", salt, kdf), p.id, "mp", wrapped), CryptoError);
    assert.throws(() => openBundle(kek, newId(), "mp", wrapped), CryptoError);
    assert.throws(() => openBundle(kek, p.id, "rc", wrapped), CryptoError);
    for (const i of [0, 1, 24, 25, 100, wrapped.length - 1]) {
      assert.throws(() => openBundle(kek, p.id, "mp", flip(wrapped, i)), CryptoError, `byte ${i}`);
    }
  });

  test("KDF is deterministic per salt and normalizes Unicode", () => {
    const a = deriveKek("Café", salt, kdf);
    assert.deepEqual(deriveKek("Café", salt, kdf), a); // NFKC: same password typed two ways
    assert.notDeepEqual(deriveKek("Café", newSalt(), kdf), a);
  });

  test("default KDF is Argon2id MODERATE (decision P3)", () => {
    const d = kdfDefault();
    assert.equal(d.ops, 3);
    assert.equal(d.mem, 256 * 1024 * 1024);
    const kek = deriveKek("a long enough master password", salt, d);
    assert.equal(kek.length, 32);
  });

  test("recovery code: 128 bits, forgiving to type, opens its own bundle", () => {
    const rc = newRecoveryCode();
    assert.match(rc.text, /^[0-9A-Z]{5}(-[0-9A-Z]{1,5}){5}$/);
    const typed = rc.text.toLowerCase().replace(/-/g, " ");
    assert.deepEqual(parseRecoveryCode(typed), rc.bytes);
    const kek = deriveKek(rc.bytes, salt, kdf);
    const wrapped = sealBundle(kek, p.id, "rc", p.secrets);
    assert.deepEqual(openBundle(deriveKek(parseRecoveryCode(rc.text), salt, kdf), p.id, "rc", wrapped).boxSk, p.secrets.boxSk);
    assert.throws(() => parseRecoveryCode("ABCDE"));
  });
});

describe("entries", () => {
  const key = newFolderKey();
  const folderId = newId();
  const entryId = newId();
  const sum: Summary = { t: "AWS root account", u: "ops-root@example.org", w: "https://signin.aws.amazon.com" };
  const sec: Secret = { p: "vT9#qL2@mZ7!rK4$", n: "Break-glass only." };

  test("round trip", () => {
    const e = encryptEntry(key, folderId, entryId, 1, sum, sec);
    assert.deepEqual(decryptPart(key, folderId, entryId, 1, "summary", e.summary), sum);
    assert.deepEqual(decryptPart(key, folderId, entryId, 1, "secret", e.secret), sec);
  });

  test("fresh nonce every time", () => {
    const a = encryptPart(key, folderId, entryId, 1, "secret", sec);
    const b = encryptPart(key, folderId, entryId, 1, "secret", sec);
    assert.notDeepEqual(a.subarray(1, 25), b.subarray(1, 25));
    assert.notDeepEqual(a, b);
  });

  test("tampering fails: modified ciphertext, wrong key, swapped IDs, wrong version, swapped part", () => {
    const e = encryptEntry(key, folderId, entryId, 1, sum, sec);
    for (const i of [0, 1, 12, 24, 25, 40, e.secret.length - 1]) {
      assert.throws(() => decryptPart(key, folderId, entryId, 1, "secret", flip(e.secret, i)), CryptoError, `byte ${i}`);
    }
    assert.throws(() => decryptPart(newFolderKey(), folderId, entryId, 1, "secret", e.secret), CryptoError);
    assert.throws(() => decryptPart(key, folderId, newId(), 1, "secret", e.secret), CryptoError);
    assert.throws(() => decryptPart(key, newId(), entryId, 1, "secret", e.secret), CryptoError);
    assert.throws(() => decryptPart(key, folderId, entryId, 2, "secret", e.secret), CryptoError);
    assert.throws(() => decryptPart(key, folderId, entryId, 1, "summary", e.secret), CryptoError);
    assert.throws(() => decryptPart(key, folderId, entryId, 1, "secret", e.secret.subarray(0, 30)), CryptoError);
  });

  test("swapping two entries' ciphertexts is detected", () => {
    const other = newId();
    const a = encryptEntry(key, folderId, entryId, 1, sum, sec);
    const b = encryptEntry(key, folderId, other, 1, sum, { p: "different", n: "" });
    assert.throws(() => decryptPart(key, folderId, entryId, 1, "secret", b.secret), CryptoError);
    assert.throws(() => decryptPart(key, folderId, other, 1, "secret", a.secret), CryptoError);
  });

  test("padding hides exact length", () => {
    const short = encryptPart(key, folderId, entryId, 1, "secret", { p: "a", n: "" });
    const longer = encryptPart(key, folderId, entryId, 1, "secret", { p: "a".repeat(30), n: "" });
    assert.equal(short.length, longer.length);
    assert.equal((short.length - 1 - 24 - 16) % 64, 0);
  });
});

describe("folder keys and wraps", () => {
  const alice = person();
  const bob = person();
  const mallory = person();
  const folderId = newId();
  const key = newFolderKey();

  test("genesis signature binds folder and creator", () => {
    const sig = signGenesis(folderId, alice.id, alice.secrets.signSk);
    assert.ok(verifyGenesis(folderId, alice.id, sig, alice.pub.signPk));
    assert.ok(!verifyGenesis(folderId, bob.id, sig, alice.pub.signPk));
    assert.ok(!verifyGenesis(newId(), alice.id, sig, alice.pub.signPk));
  });

  test("only the recipient opens a wrap, and only if the wrapper's signature checks", () => {
    const w = wrapKey(key, folderId, 1, bob.id, bob.pub.boxPk, alice.secrets.signSk);
    const bobMe = { id: bob.id, boxPk: bob.pub.boxPk, boxSk: bob.secrets.boxSk };
    assert.deepEqual(openWrap(w, folderId, 1, bobMe, alice.pub.signPk), key);
    // A user without the wrapped key can't open someone else's.
    assert.throws(() => openWrap(w, folderId, 1, { id: bob.id, boxPk: mallory.pub.boxPk, boxSk: mallory.secrets.boxSk }, alice.pub.signPk), CryptoError);
    assert.throws(() => openWrap({ ...w, userId: mallory.id }, folderId, 1, { id: mallory.id, boxPk: mallory.pub.boxPk, boxSk: mallory.secrets.boxSk }, alice.pub.signPk), CryptoError);
    // A server-made wrap (sealed to Bob, signed by someone else) is refused.
    const forged = wrapKey(newFolderKey(), folderId, 1, bob.id, bob.pub.boxPk, mallory.secrets.signSk);
    assert.throws(() => openWrap(forged, folderId, 1, bobMe, alice.pub.signPk), CryptoError);
    // Wrong folder, wrong version, tampered seal.
    assert.throws(() => openWrap(w, newId(), 1, bobMe, alice.pub.signPk), CryptoError);
    assert.throws(() => openWrap(w, folderId, 2, bobMe, alice.pub.signPk), CryptoError);
    assert.throws(() => openWrap({ ...w, sealed: flip(w.sealed, 50) }, folderId, 1, bobMe, alice.pub.signPk), CryptoError);
  });

  test("acceptable wrappers", () => {
    assert.ok(acceptableWrapper(1, alice.id, alice.id, "owner"));
    assert.ok(!acceptableWrapper(1, bob.id, alice.id, "editor"));
    assert.ok(acceptableWrapper(2, bob.id, alice.id, "editor"));
    assert.ok(!acceptableWrapper(2, bob.id, alice.id, "viewer"));
    assert.ok(!acceptableWrapper(2, bob.id, alice.id, undefined));
  });

  test("rotation re-encrypts every entry and wraps only for remaining members", () => {
    const entries = [1, 2, 3].map((i) => {
      const id = newId();
      return { id, keyVersion: 1, ...encryptEntry(key, folderId, id, 1, { t: `t${i}`, u: "", w: "" }, { p: `p${i}`, n: "" }) };
    });
    const rot = rotateFolder({ folderId, oldKey: key, oldVersion: 1, entries, members: [{ userId: alice.id, boxPk: alice.pub.boxPk }], signSk: alice.secrets.signSk });
    assert.equal(rot.newVersion, 2);
    assert.equal(rot.entries.length, 3);
    assert.deepEqual(rot.wraps.map((w) => w.userId), [alice.id]);
    for (const [i, e] of rot.entries.entries()) {
      assert.equal(decryptPart<Secret>(rot.newKey, folderId, e.id, 2, "secret", e.secret).p, `p${i + 1}`);
      assert.throws(() => decryptPart(key, folderId, e.id, 2, "secret", e.secret), CryptoError); // old key is useless
      assert.throws(() => decryptPart(key, folderId, e.id, 1, "secret", e.secret), CryptoError);
      assert.notDeepEqual(e.secret, entries[i]!.secret);
    }
    // A corrupted entry stops the whole rotation.
    const bad = [...entries, { ...entries[0]!, secret: flip(entries[0]!.secret, 30) }];
    assert.throws(() => rotateFolder({ folderId, oldKey: key, oldVersion: 1, entries: bad, members: [], signSk: alice.secrets.signSk }), CryptoError);
  });
});
