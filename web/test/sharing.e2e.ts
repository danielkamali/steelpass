// End to end: the real client crypto against the real API (Go server from
// internal/app/e2e_server_test.go). Covers the brief's integration tests:
// a person without a wrapped key can't decrypt; after revocation the removed
// person can't decrypt new data; rotation re-encrypts every entry.
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import { after, before, test } from "node:test";

import { encodeDirectory, encodeRoot, fingerprint, hash32, resolveGenesis, signRoot, verifyChain, verifyDirectory, ZERO_HASH, type DirectoryEntry, type SignedRoot } from "../src/crypto/directory";
import { decryptPart, encryptEntry, newId, type Secret, type Summary } from "../src/crypto/entry";
import { acceptableWrapper, newFolderKey, openWrap, rotateFolder, signGenesis, verifyGenesis, wrapKey } from "../src/crypto/folder";
import { inviteFragment, inviteMac, newBindingKey, openBindingKey, parseInviteFragment, sealBindingKey, verifyInviteMac, type InviteLink } from "../src/crypto/invite";
import { deriveKek, generateUserKeys, kdfFallback, newRecoveryCode, newSalt, openBundle, sealBundle, type UserPublic, type UserSecrets } from "../src/crypto/keys";
import { CryptoError, initSodium, s } from "../src/crypto/sodium";

await initSodium();

// ---------- wire helpers ----------
const b64 = (u: Uint8Array) => s().to_base64(u, s().base64_variants.ORIGINAL);
const unb64 = (x: string) => s().from_base64(x, s().base64_variants.ORIGINAL);
function wire(v: unknown): unknown {
  if (v instanceof Uint8Array) return b64(v);
  if (Array.isArray(v)) return v.map(wire);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, wire(x)]));
  return v;
}
type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

let server: ChildProcess;
let urls: { pub: string; mgmt: string; ctl: string };

before(async () => {
  server = spawn(process.env.GO ?? "go", ["test", "-count=1", "-run", "^TestE2EServer$", "-v", "./internal/app"], {
    cwd: new URL("..", `file://${process.cwd()}/`).pathname, // npm runs this from web/
    env: { ...process.env, SP_E2E: "1" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  urls = await new Promise((resolve, reject) => {
    const rl = createInterface({ input: server.stdout! });
    rl.on("line", (l) => {
      const m = l.match(/^SP_E2E_READY (\S+) (\S+) (\S+)/);
      if (m) resolve({ pub: m[1]!, mgmt: m[2]!, ctl: m[3]! });
    });
    server.on("exit", (c) => reject(new Error(`test server exited with ${c}`)));
  });
});

after(async () => {
  await fetch(urls.ctl + "/stop", { method: "POST" }).catch(() => {});
});

type Listener = "pub" | "mgmt";

class Person {
  id = "";
  handle = "";
  cookies: Partial<Record<Listener, string>> = {};
  pub!: UserPublic;
  sec!: UserSecrets;
  readonly mp = "a long and unguessable master password " + newId();
  constructor(readonly email: string) {}

  async call(l: Listener, method: string, path: string, body?: unknown): Promise<{ status: number; json: Json }> {
    const res = await fetch(urls[l] + path, {
      method,
      headers: {
        Origin: l === "pub" ? "https://vault.example.org" : "https://mgmt.vault.example.org",
        "X-SteelPass": "1",
        "Cf-Access-Jwt-Assertion": "ok:" + this.email,
        "Content-Type": "application/json",
        Cookie: this.cookies[l] ? `${l === "pub" ? "__Host-sp" : "__Host-spm"}=${this.cookies[l]}` : "",
      },
      body: body === undefined ? null : JSON.stringify(wire(body)),
    });
    for (const c of res.headers.getSetCookie()) {
      const m = c.match(/^__Host-spm?=([^;]*)/);
      if (m) this.cookies[l] = m[1]!;
    }
    const text = await res.text();
    return { status: res.status, json: text ? JSON.parse(text) : null };
  }

  async ok(l: Listener, method: string, path: string, body?: unknown): Promise<Json> {
    const r = await this.call(l, method, path, body);
    assert.equal(r.status, 200, `${method} ${path}: ${r.status} ${JSON.stringify(r.json)}`);
    return r.json;
  }

  async login(l: Listener) {
    const b = await this.call(l, "POST", "/api/auth/login/begin", {});
    await this.ok(l, "POST", "/api/auth/login/finish", { ceremony: b.json.ceremony, credential: { ok: true, challenge: b.json.options.challenge, handle: this.handle } });
  }

  async stepUp() {
    const b = await this.ok("pub", "POST", "/api/auth/stepup/begin", {});
    await this.ok("pub", "POST", "/api/auth/stepup/finish", { ceremony: b.ceremony, credential: { ok: true, challenge: b.options.challenge } });
  }

  async proof(l: Listener, action: string, params: Record<string, string>) {
    const b = await this.ok(l, "POST", "/api/auth/action/begin", { action, params });
    return { ceremony: b.ceremony, credential: { ok: true, challenge: b.options.challenge } };
  }

  /** Verified view of the directory: chain from my pinned genesis, then each signed entry. */
  async directory(): Promise<{ chain: ReturnType<typeof verifyChain>; entries: Map<string, DirectoryEntry>; raw: Json[] }> {
    const roots = toRoots((await this.ok("pub", "GET", "/api/roots")).roots);
    const chain = verifyChain(roots, resolveGenesis(this.sec.genesis, this.id, this.pub.signPk, roots));
    const raw = (await this.ok("pub", "GET", "/api/directory")).entries as Json[];
    const entries = new Map<string, DirectoryEntry>();
    for (const e of raw) if (e.statement) entries.set(e.userId, verifyDirectory(unb64(e.statement), e.signerId, unb64(e.signature), chain));
    return { chain, entries, raw };
  }

  /** Opens my folder key, checking genesis, wrapper identity and wrapper role. */
  async folderKey(folderId: string): Promise<{ key: Uint8Array; version: number }> {
    const f = ((await this.ok("pub", "GET", "/api/folders")).folders as Json[]).find((x) => x.id === folderId);
    assert.ok(f, "folder not listed");
    const { entries } = await this.directory();
    const creator = entries.get(f.creatorId);
    const wrapper = entries.get(f.wrappedBy);
    assert.ok(creator && wrapper, "creator or wrapper not in the verified directory");
    assert.ok(verifyGenesis(f.id, f.creatorId, unb64(f.genesisSig), creator.signPk));
    const members = (await this.ok("pub", "GET", `/api/folders/${folderId}/members`)).members as Json[];
    const role = members.find((m) => m.userId === f.wrappedBy)?.role;
    assert.ok(acceptableWrapper(f.keyVersion, f.wrappedBy, f.creatorId, role), "wrapper not allowed");
    const key = openWrap({ userId: this.id, sealed: unb64(f.sealed), wrapSig: unb64(f.wrapSig) }, f.id, f.keyVersion,
      { id: this.id, boxPk: this.pub.boxPk, boxSk: this.sec.boxSk }, wrapper.signPk);
    return { key, version: f.keyVersion };
  }
}

function toRoots(raw: Json[]): SignedRoot[] {
  return raw.map((r) => ({ statement: unb64(r.statement), signatures: Object.fromEntries(Object.entries(r.signatures as Record<string, string>).map(([k, v]) => [k, unb64(v)])) }));
}

/** First-time setup (§5.2) with real keys; fake authenticator; Argon2 at the floor for speed. */
async function setup(p: Person, token: string, link: InviteLink | null) {
  const red = await p.ok("pub", "POST", "/api/setup/redeem", { token });
  let genesis = ZERO_HASH;
  if (link) {
    const roots = toRoots(red.roots);
    genesis = hash32(roots[0]!.statement);
    assert.ok(s().memcmp(genesis.subarray(0, 16), link.genesisPrefix!), "genesis prefix in the link does not match");
    verifyChain(roots, genesis);
  }
  const keys = generateUserKeys(genesis);
  p.pub = keys.pub;
  p.sec = keys.secrets;
  p.id = newId();
  const kdf = kdfFallback();
  const saltMp = newSalt();
  const saltRc = newSalt();
  const rc = newRecoveryCode();
  const wrappedMp = sealBundle(deriveKek(p.mp, saltMp, kdf), p.id, "mp", p.sec);
  const wrappedRc = sealBundle(deriveKek(rc.bytes, saltRc, kdf), p.id, "rc", p.sec);
  const begin = await p.ok("pub", "POST", "/api/setup/register/begin", { token });
  p.handle = begin.options.user;
  await p.ok("pub", "POST", "/api/setup/register/finish", {
    ceremony: begin.ceremony, token, userId: p.id, name: p.email.split("@")[0], passkeyName: "Laptop", passkeyKind: "platform",
    credential: { ok: true, challenge: begin.options.challenge },
    keys: { boxPk: p.pub.boxPk, signPk: p.pub.signPk, wrappedMp, saltMp, kdfOps: kdf.ops, kdfMem: kdf.mem, wrappedRc, saltRc, rcOps: kdf.ops, rcMem: kdf.mem },
    inviteMac: link ? inviteMac(link.bk!, p.id, p.email, p.pub.boxPk, p.pub.signPk) : undefined,
  });
  const b2 = await p.ok("pub", "POST", "/api/me/passkeys/begin", {});
  const fin = await p.ok("pub", "POST", "/api/me/passkeys/finish", { ceremony: b2.ceremony, name: "YubiKey", kind: "security-key", credential: { ok: true, challenge: b2.options.challenge } });
  assert.equal(fin.setupComplete, true);
  // Unlock from what the server stores: only the master password opens it.
  const k = await p.ok("pub", "GET", "/api/me/keys");
  const opened = openBundle(deriveKek(p.mp, unb64(k.saltMp), { ops: k.kdfOps, mem: k.kdfMem }), p.id, "mp", unb64(k.wrappedMp));
  assert.deepEqual(opened.boxSk, p.sec.boxSk);
  assert.throws(() => openBundle(deriveKek("wrong " + p.mp, unb64(k.saltMp), { ops: k.kdfOps, mem: k.kdfMem }), p.id, "mp", unb64(k.wrappedMp)), CryptoError);
}

function signEntry(signer: Person, target: Json, rootHash: Uint8Array) {
  const st = encodeDirectory({ userId: target.userId, email: target.email, boxPk: unb64(target.boxPk), signPk: unb64(target.signPk), issuedAt: Date.now(), rootHash });
  return signer.ok("pub", "POST", `/api/directory/${target.userId}/sign`, { statement: st, signature: s().crypto_sign_detached(st, signer.sec.signSk) });
}

async function readAll(p: Person, folderId: string, key: Uint8Array) {
  const list = (await p.ok("pub", "GET", `/api/folders/${folderId}/entries`)).entries as Json[];
  await p.stepUp();
  const out: { id: string; keyVersion: number; summary: Summary; secret: Secret; summaryCt: Uint8Array; secretCt: Uint8Array }[] = [];
  for (const e of list) {
    const sec = await p.ok("pub", "GET", `/api/folders/${folderId}/entries/${e.id}/secret?purpose=reveal`);
    out.push({
      id: e.id, keyVersion: e.keyVersion,
      summary: decryptPart<Summary>(key, folderId, e.id, e.keyVersion, "summary", unb64(e.summary)),
      secret: decryptPart<Secret>(key, folderId, e.id, e.keyVersion, "secret", unb64(sec.secret)),
      summaryCt: unb64(e.summary), secretCt: unb64(sec.secret),
    });
  }
  return out;
}

async function putEntry(p: Person, folderId: string, key: Uint8Array, version: number, i: number) {
  const id = newId();
  const ct = encryptEntry(key, folderId, id, version, { t: `Entry ${i}`, u: `user${i}`, w: "https://example.org" }, { p: `secret-${i}-${newId()}`, n: "" });
  return { id, res: await p.call("pub", "PUT", `/api/folders/${folderId}/entries/${id}`, { keyVersion: version, expectedRevision: 0, ...ct }) };
}

async function rotate(owner: Person, folderId: string, key: Uint8Array, remaining: Person[], remove: Person[]) {
  await owner.stepUp();
  const input = await owner.ok("pub", "GET", `/api/folders/${folderId}/rotation-input`);
  const { entries } = await owner.directory();
  const rot = rotateFolder({
    folderId, oldKey: key, oldVersion: input.keyVersion,
    entries: (input.entries as Json[]).map((e) => ({ id: e.id, keyVersion: e.keyVersion, summary: unb64(e.summary), secret: unb64(e.secret) })),
    members: remaining.map((m) => ({ userId: m.id, boxPk: entries.get(m.id)!.boxPk })), // keys from the verified directory, not the raw list
    signSk: owner.sec.signSk,
  });
  await owner.ok("pub", "POST", `/api/folders/${folderId}/rotate`, {
    fromVersion: input.keyVersion, expectedRevision: input.revision, removeUserIds: remove.map((r) => r.id),
    entries: rot.entries, wraps: rot.wraps,
  });
  return rot;
}

test("bootstrap, invites, sharing, revocation and rotation with real client crypto", async () => {
  const o1 = new Person("o1@example.org");
  const o2 = new Person("o2@example.org");
  const [alice, bob, carol, dave] = ["alice", "bob", "carol", "dave"].map((n) => new Person(`${n}@example.org`)) as [Person, Person, Person, Person];

  // ---- bootstrap: two founding owners, genesis signed by both ----
  const boot = await (await fetch(urls.ctl + "/bootstrap", { method: "POST", body: JSON.stringify({ Owners: [o1.email, o2.email] }) })).json();
  await setup(o1, boot.tokens[0], null);
  await setup(o2, boot.tokens[1], null);
  assert.equal((await o1.call("pub", "GET", "/api/folders")).status, 503); // nothing works until genesis

  const owners = [o1, o2].map((o) => ({ userId: o.id, signPk: o.pub.signPk }));
  const statement = encodeRoot({ seq: 1, prevHash: ZERO_HASH, owners, recoveryPk: null, issuedAt: Date.now() });
  await o1.ok("pub", "POST", "/api/roots/genesis", { statement, signature: signRoot(statement, o1.sec.signSk) });
  const pending = toRoots((await o2.ok("pub", "GET", "/api/roots")).roots)[0]!;
  // o2's device shows the statement; both founders compared fingerprints in person (P6).
  assert.deepEqual(pending.statement, statement);
  const done = await o2.ok("pub", "POST", "/api/roots/genesis", { statement, signature: signRoot(statement, o2.sec.signSk) });
  assert.equal(done.complete, true);
  const genesisHash = hash32(statement);
  for (const o of [o1, o2]) assert.deepEqual(resolveGenesis(o.sec.genesis, o.id, o.pub.signPk, toRoots((await o.ok("pub", "GET", "/api/roots")).roots)), genesisHash);

  // ---- founding owners' directory entries ----
  const dir0 = (await o1.ok("pub", "GET", "/api/directory")).entries as Json[];
  for (const e of dir0) await signEntry(o1, e, genesisHash);

  // ---- member invites: binding key sealed to every owner, link built on o1's device ----
  await o1.login("mgmt");
  const ownerEntries = (await o1.directory()).entries;
  for (const m of [alice, bob, carol, dave]) {
    const bk = newBindingKey();
    const sealedBk = Object.fromEntries([o1, o2].map((o) => [o.id, b64(sealBindingKey(bk, ownerEntries.get(o.id)!.boxPk))]));
    const inv = await o1.ok("mgmt", "POST", "/api/admin/invites", { email: m.email, expiry: "24h", sealedBk });
    await setup(m, inv.token, parseInviteFragment("#" + inviteFragment(inv.token, bk, genesisHash)));
  }

  // ---- o2 checks each newcomer's invite MAC, then signs them into the directory ----
  const pendingDir = ((await o2.ok("pub", "GET", "/api/directory")).entries as Json[]).filter((e) => !e.statement);
  assert.equal(pendingDir.length, 4);
  for (const e of pendingDir) {
    const bk = openBindingKey(unb64(e.sealedBk), o2.pub.boxPk, o2.sec.boxSk);
    assert.ok(verifyInviteMac(unb64(e.inviteMac), bk, e.userId, e.email, unb64(e.boxPk), unb64(e.signPk)));
    // A server swapping in its own key would fail this check:
    assert.ok(!verifyInviteMac(unb64(e.inviteMac), bk, e.userId, e.email, s().crypto_box_keypair().publicKey, unb64(e.signPk)));
    await signEntry(o2, e, genesisHash);
  }
  assert.equal((await alice.directory()).entries.size, 6);

  // ---- alice creates a folder with three entries ----
  const f = newId();
  const fk = newFolderKey();
  const own = wrapKey(fk, f, 1, alice.id, alice.pub.boxPk, alice.sec.signSk);
  await alice.ok("pub", "POST", "/api/folders", { id: f, name: "Finance", genesisSig: signGenesis(f, alice.id, alice.sec.signSk), sealed: own.sealed, wrapSig: own.wrapSig });
  for (let i = 1; i <= 3; i++) assert.equal((await putEntry(alice, f, fk, 1, i)).res.status, 200);

  // ---- share with bob (editor) and carol (viewer) using keys from the verified directory ----
  const aliceDir = (await alice.directory()).entries;
  for (const [m, role] of [[bob, "editor"], [carol, "viewer"]] as const) {
    const e = aliceDir.get(m.id)!;
    assert.deepEqual(fingerprint(m.id, e.boxPk, e.signPk), fingerprint(m.id, m.pub.boxPk, m.pub.signPk)); // what they read out on the call
    const w = wrapKey(fk, f, 1, m.id, e.boxPk, alice.sec.signSk);
    await alice.ok("pub", "POST", `/api/folders/${f}/members`, { userId: m.id, role, keyVersion: 1, sealed: w.sealed, wrapSig: w.wrapSig });
  }
  const bobV1 = await bob.folderKey(f);
  const carolV1 = await carol.folderKey(f);
  assert.equal((await readAll(bob, f, bobV1.key)).length, 3);
  assert.equal((await readAll(carol, f, carolV1.key)).length, 3);

  // ---- dave has no wrapped key: no access, and bob's wrap is useless to him ----
  assert.equal((await dave.call("pub", "GET", `/api/folders/${f}/entries`)).status, 404);
  const bobRow = ((await bob.ok("pub", "GET", "/api/folders")).folders as Json[])[0];
  assert.throws(() => openWrap({ userId: dave.id, sealed: unb64(bobRow.sealed), wrapSig: unb64(bobRow.wrapSig) }, f, 1, { id: dave.id, boxPk: dave.pub.boxPk, boxSk: dave.sec.boxSk }, alice.pub.signPk), CryptoError);

  // ---- alice removes carol: new key, every entry re-encrypted ----
  const before = await readAll(alice, f, fk);
  const rot = await rotate(alice, f, fk, [alice, bob], [carol]);
  assert.equal((await carol.call("pub", "GET", `/api/folders/${f}/entries`)).status, 404);
  const bobV2 = await bob.folderKey(f);
  assert.equal(bobV2.version, 2);
  const afterRot = await readAll(bob, f, bobV2.key);
  assert.equal(afterRot.length, 3);
  for (const e of afterRot) {
    assert.equal(e.keyVersion, 2, "an entry was not re-encrypted");
    const old = before.find((b) => b.id === e.id)!;
    assert.deepEqual(e.secret, old.secret); // same contents
    assert.notDeepEqual(e.secretCt, old.secretCt); // new ciphertext
    assert.throws(() => decryptPart(carolV1.key, f, e.id, 2, "secret", e.secretCt), CryptoError); // carol's cached key is useless
  }
  // New data after revocation: carol can't read it even with the ciphertext in hand.
  const fresh = await putEntry(alice, f, rot.newKey, 2, 4);
  assert.equal(fresh.res.status, 200);
  const freshCt = ((await bob.ok("pub", "GET", `/api/folders/${f}/entries`)).entries as Json[]).find((e) => e.id === fresh.id);
  assert.throws(() => decryptPart(carolV1.key, f, fresh.id, 2, "summary", unb64(freshCt.summary)), CryptoError);
  assert.throws(() => decryptPart(carolV1.key, f, fresh.id, 1, "summary", unb64(freshCt.summary)), CryptoError);

  // ---- an admin removes bob: access ends now, writes wait for rotation ----
  const removed = await o1.ok("mgmt", "POST", `/api/admin/users/${bob.id}/remove`, { passkey: await o1.proof("mgmt", "user.remove", { id: bob.id }) });
  assert.deepEqual(removed.foldersPendingRotation, [f]);
  assert.equal((await bob.call("pub", "GET", `/api/folders/${f}/entries`)).status, 401);
  const blocked = await putEntry(alice, f, rot.newKey, 2, 5);
  assert.equal(blocked.res.status, 409);
  assert.equal(blocked.res.json.error, "rotation_pending");
  const rot3 = await rotate(alice, f, rot.newKey, [alice], []);
  assert.equal(rot3.newVersion, 3);
  assert.equal((await putEntry(alice, f, rot3.newKey, 3, 6)).res.status, 200);
  const finalEntries = await readAll(alice, f, (await alice.folderKey(f)).key);
  assert.equal(finalEntries.length, 5);
  assert.ok(finalEntries.every((e) => e.keyVersion === 3));
});
