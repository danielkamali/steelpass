// The unlocked vault: keys, verified directory, folder keys and decrypted
// summaries, in memory only. lock() wipes it. Everything the server sends is
// checked here before use (docs/protocol.md §4–5).
import { api, ApiError, get, post, unb64 } from "./api";
import { decodeRoot, encodeDirectory, encodeRoot, fingerprint, hash32, resolveGenesis, signRoot, verifyChain, verifyDirectory, ZERO_HASH, type ChainState, type RootStatement, type SignedRoot } from "./crypto/directory";
import { decryptPart, encryptEntry, newId, type Secret, type Summary } from "./crypto/entry";
import { acceptableWrapper, newFolderKey, openWrap, rotateFolder, signGenesis, verifyGenesis, wrapKey } from "./crypto/folder";
import { openBindingKey, verifyInviteMac } from "./crypto/invite";
import { boxPublic, deriveKek, kdfDefault, kdfFallback, newSalt, openBundle, sealBundle, wipeSecrets, type UserPublic, type UserSecrets } from "./crypto/keys";
import { s, wipe } from "./crypto/sodium";
import { usePasskey } from "./webauthn";

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

export interface Me {
  user: { id: string; email: string; name: string; title: string; role: "member" | "admin" | "owner"; status: string };
  passkeys: number;
  orgReady: boolean;
  org: string;
  host: string;
  lockdown: { active: boolean; startedBy?: string; startedAt?: number; reason?: string; blockedAttempts: number };
  device: string;
  listener: "public" | "mgmt";
  publicOrigin: string;
  mgmtOrigin: string;
  emailDomain: string;
  policy: { passkeysMin: number; idleSeconds: number; clipboardSeconds: number };
  recovery: { id: string; startedAt: number; noticeUntil: number; reason: string } | null;
  decommissionAt: number;
  custodianShareWaiting: boolean;
}

export interface Person {
  id: string;
  email: string;
  name: string;
  role: string;
  boxPk: Uint8Array;
  signPk: Uint8Array;
  verified: boolean; // owner-signed directory entry checked against the chain
}

export interface FolderView {
  id: string;
  name: string;
  ownerId: string;
  creatorId: string;
  role: "owner" | "editor" | "viewer";
  keyVersion: number;
  revision: number;
  pending: boolean;
  created: number;
  lastActive: number;
  members: number;
  entries: number;
  key: Uint8Array | null;
  problem: string | null; // why the key couldn't be opened, if it couldn't
}

export interface EntryView extends Summary {
  id: string;
  folderId: string;
  keyVersion: number;
  revision: number;
  updatedAt: number;
  updatedBy: string;
}

export interface Member {
  userId: string;
  role: "owner" | "editor" | "viewer";
  addedAt: number;
}

class Vault {
  me: Me | null = null;
  orgName = ""; // shown before sign-in
  listenerHint = "public"; // which area this origin serves, before sign-in
  private keys: { id: string; pub: UserPublic; sec: UserSecrets } | null = null;
  chain: ChainState | null = null;
  genesis: Uint8Array | null = null; // the organization this person trusts (pinned at setup)
  people = new Map<string, Person>();
  folders = new Map<string, FolderView>();
  entries = new Map<string, EntryView>();
  loaded = false;
  private listeners = new Set<() => void>();

  onChange(fn: () => void): void {
    this.listeners.add(fn);
  }
  private changed(): void {
    for (const fn of this.listeners) fn();
  }

  get unlocked(): boolean {
    return this.keys !== null;
  }

  async refreshMe(): Promise<Me> {
    this.me = await get<Me>("/api/me");
    return this.me;
  }

  /** Opens the key bundle with the master password and loads everything. */
  async unlock(masterPassword: string): Promise<void> {
    const k = await get<Json>("/api/me/keys");
    const kek = deriveKek(masterPassword, unb64(k.saltMp), { ops: k.kdfOps, mem: k.kdfMem });
    let sec: UserSecrets;
    try {
      sec = openBundle(kek, this.me!.user.id, "mp", unb64(k.wrappedMp));
    } finally {
      wipe(kek);
    }
    const pub = { boxPk: unb64(k.boxPk), signPk: unb64(k.signPk) };
    // The bundle must match the public keys on file, or it isn't ours.
    if (!s().memcmp(boxPublic(sec), pub.boxPk) || !s().memcmp(sec.signSk.subarray(32), pub.signPk)) {
      wipeSecrets(sec);
      throw new Error("key mismatch");
    }
    this.keys = { id: this.me!.user.id, pub, sec };
    if (this.me!.orgReady) await this.load();
  }

  /** Used right after setup, while the new keys are still in memory. */
  adopt(id: string, pub: UserPublic, sec: UserSecrets): void {
    this.keys = { id, pub, sec };
  }

  lock(): void {
    if (this.keys) wipeSecrets(this.keys.sec);
    for (const f of this.folders.values()) wipe(f.key);
    this.keys = null;
    this.chain = null;
    this.genesis = null;
    this.people.clear();
    this.folders.clear();
    this.entries.clear();
    this.loaded = false;
    this.changed();
  }

  private sec(): UserSecrets {
    if (!this.keys) throw new Error("vault is locked");
    return this.keys.sec;
  }

  /** Root statements. Only complete ones count, unless all is set (genesis signing, proposals). */
  async roots(all = false): Promise<SignedRoot[]> {
    const r = await get<Json>("/api/roots");
    return (r.roots as Json[]).filter((x) => all || x.complete).map((x) => ({
      statement: unb64(x.statement),
      signatures: Object.fromEntries(Object.entries(x.signatures as Record<string, string>).map(([k, v]) => [k, unb64(v)])),
    }));
  }

  /** Verifies the chain and the directory, then opens folders and summaries. */
  async load(): Promise<void> {
    const sec = this.sec();
    const roots = await this.roots();
    this.genesis = resolveGenesis(sec.genesis, this.keys!.id, this.keys!.pub.signPk, roots);
    this.chain = verifyChain(roots, this.genesis);
    await this.loadDirectory();
    // Management has no route to vault contents (A2): only the chain and directory load there.
    if (this.me?.listener !== "mgmt") await this.loadFolders();
    this.loaded = true;
    this.changed();
    void this.ownerDuties();
  }

  private pendingDirectory: Json[] = [];

  async loadDirectory(): Promise<void> {
    const raw = (await get<Json>("/api/directory")).entries as Json[];
    this.people.clear();
    this.pendingDirectory = [];
    for (const e of raw) {
      let verified = false;
      if (e.statement) {
        try {
          const d = verifyDirectory(unb64(e.statement), e.signerId, unb64(e.signature), this.chain!);
          verified = d.userId === e.userId && s().memcmp(d.boxPk, unb64(e.boxPk)) && s().memcmp(d.signPk, unb64(e.signPk));
        } catch {
          verified = false;
        }
      } else {
        this.pendingDirectory.push(e);
      }
      this.people.set(e.userId, { id: e.userId, email: e.email, name: e.name, role: e.role, boxPk: unb64(e.boxPk), signPk: unb64(e.signPk), verified });
    }
  }

  person(id: string): Person | undefined {
    return this.people.get(id);
  }

  name(id: string): string {
    const p = this.people.get(id);
    return p ? p.name || p.email : "Unknown";
  }


  /**
   * Owners sign newcomers whose invite MAC checks out (§4). Founding owners'
   * entries are self-signed (each founder signs their own).
   */
  async ownerDuties(): Promise<void> {
    if (this.me?.user.role !== "owner" || !this.keys) return;
    let signed = 0;
    // Owners sign their own entry: it binds their encryption key to the
    // signing key that is in the root (and that founders compared in person).
    const mine = this.pendingDirectory.find((e) => e.userId === this.keys!.id);
    if (mine && this.chain?.head.owners.some((o) => o.userId === this.keys!.id)) {
      await this.signDirectoryEntry(mine).then(() => signed++).catch(() => {});
    }
    for (const e of this.pendingDirectory) {
      if (e.founding || !e.inviteMac || !e.sealedBk) continue;
      try {
        const bk = openBindingKey(unb64(e.sealedBk), this.keys.pub.boxPk, this.keys.sec.boxSk);
        const ok = verifyInviteMac(unb64(e.inviteMac), bk, e.userId, e.email, unb64(e.boxPk), unb64(e.signPk));
        wipe(bk);
        if (!ok) continue; // keys don't match what the invited person sent: never sign
        await this.signDirectoryEntry(e);
        signed++;
      } catch {
        // another owner may have signed meanwhile, or the entry is malformed
      }
    }
    if (signed > 0) {
      await this.loadDirectory();
      this.changed();
    }
  }

  /** Reloads the directory and, for owners, verifies and signs newcomers. */
  async refreshDirectory(): Promise<void> {
    await this.loadDirectory();
    await this.ownerDuties();
  }

  async signDirectoryEntry(e: Json): Promise<void> {
    const st = encodeDirectory({ userId: e.userId, email: e.email, boxPk: unb64(e.boxPk), signPk: unb64(e.signPk), issuedAt: Math.floor(Date.now() / 1000), rootHash: this.chain!.headHash });
    await post(`/api/directory/${e.userId}/sign`, { statement: st, signature: s().crypto_sign_detached(st, this.sec().signSk) });
  }


  // ---- organization genesis (founding owners only, before the org is ready) ----

  async genesisState(): Promise<{ statement: Uint8Array | null; owners: Person[]; signedByMe: boolean }> {
    const roots = await this.roots(true);
    const raw = (await get<Json>("/api/directory").catch(() => ({ entries: [] }))).entries as Json[];
    const owners = raw.filter((e) => e.role === "owner").map((e) => ({ id: e.userId, email: e.email, name: e.name, role: e.role, boxPk: unb64(e.boxPk), signPk: unb64(e.signPk), verified: false }));
    const first = roots[0];
    return { statement: first ? first.statement : null, owners, signedByMe: !!first?.signatures[this.keys!.id] };
  }

  async signGenesisRoot(owners: Person[]): Promise<boolean> {
    const existing = (await this.roots(true))[0];
    const statement = existing?.statement ?? encodeRoot({ seq: 1, prevHash: ZERO_HASH, owners: owners.map((o) => ({ userId: o.id, signPk: o.signPk })), recoveryPk: null, issuedAt: Math.floor(Date.now() / 1000) });
    const r = await post<{ complete: boolean }>("/api/roots/genesis", { statement, signature: signRoot(statement, this.sec().signSk) });
    return r.complete;
  }

  // ---- changes to the organization record (transfer, recovery) ----

  /** Builds and signs root n+1 from the verified head with the given owners and recovery key. */
  proposeRoot(owners: { userId: string; signPk: Uint8Array }[], recoveryPk: Uint8Array | null): { statement: Uint8Array; signature: Uint8Array } {
    const head = this.chain!;
    const statement = encodeRoot({ seq: head.head.seq + 1, prevHash: head.headHash, owners, recoveryPk, issuedAt: Math.floor(Date.now() / 1000) });
    return { statement, signature: signRoot(statement, this.sec().signSk) };
  }

  /**
   * Checks a proposal another owner made before this owner signs it: it must
   * follow the verified head and change exactly what the request says.
   */
  checkProposal(kind: string, statement: Uint8Array, requestedBy: string, params: Record<string, string>): string | null {
    let r: RootStatement;
    try {
      r = decodeRoot(statement);
    } catch {
      return "The proposed record is malformed.";
    }
    const head = this.chain!.head;
    if (r.seq !== head.seq + 1 || !s().memcmp(r.prevHash, this.chain!.headHash)) return "The proposal doesn't follow the current record.";
    const same = (a: { userId: string; signPk: Uint8Array }[], b: { userId: string; signPk: Uint8Array }[]) =>
      a.length === b.length && a.every((o) => b.some((x) => x.userId === o.userId && s().memcmp(x.signPk, o.signPk)));
    if (kind === "transfer-ownership") {
      const target = this.people.get(params.userId ?? "");
      if (!target?.verified) return "The new owner's keys aren't verified.";
      const want = [...head.owners.filter((o) => o.userId !== requestedBy), { userId: target.id, signPk: target.signPk }];
      if (!same(r.owners, want)) return "The proposal changes owners other than the ones requested.";
      const keep = (head.recoveryPk === null && r.recoveryPk === null) || (head.recoveryPk !== null && r.recoveryPk !== null && s().memcmp(head.recoveryPk, r.recoveryPk));
      if (!keep) return "The proposal changes the recovery key.";
      return null;
    }
    if (kind === "recovery-setup") {
      if (!same(r.owners, head.owners)) return "A recovery setup must not change owners.";
      if (!r.recoveryPk) return "The proposal has no recovery key.";
      return null;
    }
    return "This kind of request doesn't change the record.";
  }

  signStatement(statement: Uint8Array): Uint8Array {
    return signRoot(statement, this.sec().signSk);
  }

  /** Opens something sealed to this person (recovery shares). */
  openSealed(sealed: Uint8Array): Uint8Array {
    return s().crypto_box_seal_open(sealed, this.keys!.pub.boxPk, this.sec().boxSk);
  }

  myFingerprint(): string[] {
    return fingerprint(this.keys!.id, this.keys!.pub.boxPk, this.keys!.pub.signPk);
  }

  // ---- folders and entries ----

  async loadFolders(): Promise<void> {
    const list = (await get<Json>("/api/folders")).folders as Json[];
    for (const f of this.folders.values()) wipe(f.key);
    this.folders.clear();
    this.entries.clear();
    for (const f of list) {
      const view: FolderView = {
        id: f.id, name: f.name, ownerId: f.ownerId, creatorId: f.creatorId, role: f.role, keyVersion: f.keyVersion, revision: f.revision,
        pending: f.rotationPending, created: f.createdAt, lastActive: f.lastActivityAt, members: f.members, entries: f.passwords, key: null, problem: null,
      };
      try {
        view.key = await this.openFolderKey(f);
      } catch (e) {
        view.problem = e instanceof Error ? e.message : "key could not be opened";
      }
      this.folders.set(f.id, view);
      if (view.key) await this.loadEntries(view);
    }
  }

  private async openFolderKey(f: Json): Promise<Uint8Array> {
    const creator = this.people.get(f.creatorId);
    const wrapper = this.people.get(f.wrappedBy);
    if (!creator?.verified || !wrapper?.verified) throw new Error("folder creator or key sender is not verified");
    if (!verifyGenesis(f.id, f.creatorId, unb64(f.genesisSig), creator.signPk)) throw new Error("folder signature is wrong");
    let wrapperRole: string | undefined;
    if (f.keyVersion > 1) {
      const members = await this.members(f.id);
      wrapperRole = members.find((m) => m.userId === f.wrappedBy)?.role;
    }
    if (!acceptableWrapper(f.keyVersion, f.wrappedBy, f.creatorId, wrapperRole)) throw new Error("key sent by someone not allowed to");
    return openWrap({ userId: this.keys!.id, sealed: unb64(f.sealed), wrapSig: unb64(f.wrapSig) }, f.id, f.keyVersion,
      { id: this.keys!.id, boxPk: this.keys!.pub.boxPk, boxSk: this.sec().boxSk }, wrapper.signPk);
  }

  private async loadEntries(f: FolderView): Promise<void> {
    const list = (await get<Json>(`/api/folders/${f.id}/entries`)).entries as Json[];
    for (const e of list) {
      try {
        const sum = decryptPart<Summary>(f.key!, f.id, e.id, e.keyVersion, "summary", unb64(e.summary));
        this.entries.set(e.id, { ...sum, id: e.id, folderId: f.id, keyVersion: e.keyVersion, revision: e.revision, updatedAt: e.updatedAt, updatedBy: e.updatedBy });
      } catch {
        // tampered or for another key version: never shown
      }
    }
  }

  async members(folderId: string): Promise<Member[]> {
    return ((await get<Json>(`/api/folders/${folderId}/members`)).members as Member[]) ?? [];
  }

  /** Runs fn; if the server asks for a fresh passkey check, does one and retries once. */
  async withStepUp<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "stepup_required") throw e;
      await this.stepUp();
      return fn();
    }
  }

  async stepUp(): Promise<void> {
    const b = await post<Json>("/api/auth/stepup/begin");
    await post("/api/auth/stepup/finish", { ceremony: b.ceremony, credential: await usePasskey(b.options) });
  }

  /** A passkey check bound to one action (docs/protocol.md §6). */
  async actionProof(action: string, params: Record<string, string>): Promise<Json> {
    const b = await post<Json>("/api/auth/action/begin", { action, params });
    return { ceremony: b.ceremony, credential: await usePasskey(b.options) };
  }

  async secret(entryId: string, purpose: "reveal" | "copy"): Promise<Secret> {
    const e = this.entries.get(entryId)!;
    const f = this.folders.get(e.folderId)!;
    const r = await get<Json>(`/api/folders/${f.id}/entries/${e.id}/secret?purpose=${purpose}`);
    return decryptPart<Secret>(f.key!, f.id, e.id, r.keyVersion, "secret", unb64(r.secret));
  }

  async saveEntry(existing: EntryView | null, folderId: string, sum: Summary, sec: Secret): Promise<string> {
    const f = this.folders.get(folderId)!;
    const moving = existing && existing.folderId !== folderId;
    const id = existing && !moving ? existing.id : newId();
    const ct = encryptEntry(f.key!, f.id, id, f.keyVersion, sum, sec);
    await api("PUT", `/api/folders/${f.id}/entries/${id}`, { keyVersion: f.keyVersion, expectedRevision: existing && !moving ? existing.revision : 0, ...ct });
    // Moving re-encrypts under the new folder's key, then removes the old copy.
    if (existing && moving) await api("DELETE", `/api/folders/${existing.folderId}/entries/${existing.id}`);
    await this.reloadFolder(folderId);
    if (moving) await this.reloadFolder(existing!.folderId);
    return id;
  }

  async deleteEntry(entryId: string): Promise<void> {
    const e = this.entries.get(entryId)!;
    await api("DELETE", `/api/folders/${e.folderId}/entries/${e.id}`);
    this.entries.delete(entryId);
    this.changed();
  }

  async reloadFolder(folderId: string): Promise<void> {
    await this.loadFolders();
    this.changed();
    void folderId;
  }

  async createFolder(name: string): Promise<string> {
    const id = newId();
    const key = newFolderKey();
    const me = this.keys!;
    const w = wrapKey(key, id, 1, me.id, me.pub.boxPk, me.sec.signSk);
    await post("/api/folders", { id, name, genesisSig: signGenesis(id, me.id, me.sec.signSk), sealed: w.sealed, wrapSig: w.wrapSig });
    wipe(key);
    await this.loadFolders();
    this.changed();
    return id;
  }

  async renameFolder(id: string, name: string): Promise<void> {
    await api("PATCH", `/api/folders/${id}`, { name });
    await this.loadFolders();
    this.changed();
  }

  /** Shares with a verified person: their key comes from the signed directory, never the raw list. */
  async share(folderId: string, userId: string, role: "editor" | "viewer"): Promise<void> {
    const f = this.folders.get(folderId)!;
    const p = this.people.get(userId);
    if (!p?.verified) throw new Error("this person's keys are not verified yet");
    const w = wrapKey(f.key!, f.id, f.keyVersion, p.id, p.boxPk, this.sec().signSk);
    await post(`/api/folders/${f.id}/members`, { userId, role, keyVersion: f.keyVersion, sealed: w.sealed, wrapSig: w.wrapSig });
    await this.loadFolders();
    this.changed();
  }

  async setMemberRole(folderId: string, userId: string, role: "editor" | "viewer"): Promise<void> {
    await api("PATCH", `/api/folders/${folderId}/members/${userId}`, { role });
  }

  /**
   * Removes people (or just finishes a pending rotation) by rotating the folder
   * key: every entry re-encrypted, new key wrapped for the remaining members.
   * onStep reports progress for the design's progress dialog.
   */
  async rotate(folderId: string, remove: string[], onStep: (i: number) => void = () => {}): Promise<void> {
    const f = this.folders.get(folderId)!;
    const input = await this.withStepUp(() => get<Json>(`/api/folders/${folderId}/rotation-input`));
    onStep(1);
    const members = (await this.members(folderId)).filter((m) => !remove.includes(m.userId));
    const remaining = members.map((m) => {
      const p = this.people.get(m.userId);
      if (!p?.verified) throw new Error(`${this.name(m.userId)} is not verified`);
      return { userId: p.id, boxPk: p.boxPk };
    });
    const rot = rotateFolder({
      folderId, oldKey: f.key!, oldVersion: input.keyVersion,
      entries: (input.entries as Json[]).map((e) => ({ id: e.id, keyVersion: e.keyVersion, summary: unb64(e.summary), secret: unb64(e.secret) })),
      members: remaining, signSk: this.sec().signSk,
    });
    onStep(2);
    await this.withStepUp(() => post(`/api/folders/${folderId}/rotate`, { fromVersion: input.keyVersion, expectedRevision: input.revision, removeUserIds: remove, entries: rot.entries, wraps: rot.wraps }));
    wipe(rot.newKey);
    onStep(3);
    await this.loadFolders();
    this.changed();
  }

  /** Re-seals the same bundle under a new master password (§5.10). */
  async changeMasterPassword(current: string, next: string): Promise<void> {
    const k = await get<Json>("/api/me/keys");
    const oldKek = deriveKek(current, unb64(k.saltMp), { ops: k.kdfOps, mem: k.kdfMem });
    let check: UserSecrets;
    try {
      check = openBundle(oldKek, this.me!.user.id, "mp", unb64(k.wrappedMp));
    } finally {
      wipe(oldKek);
    }
    wipeSecrets(check);
    const salt = newSalt();
    let params = kdfDefault();
    let kek: Uint8Array;
    try {
      kek = deriveKek(next, salt, params);
    } catch {
      params = kdfFallback(); // not enough memory for 256 MiB on this device
      kek = deriveKek(next, salt, params);
    }
    const wrapped = sealBundle(kek, this.me!.user.id, "mp", this.sec());
    wipe(kek);
    const passkey = await this.actionProof("mp.change", {});
    await api("PUT", "/api/me/keys/master-password", { wrappedMp: wrapped, saltMp: salt, kdfOps: params.ops, kdfMem: params.mem, passkey });
  }

  folderEntries(folderId: string): EntryView[] {
    return [...this.entries.values()].filter((e) => e.folderId === folderId);
  }

  allEntries(): EntryView[] {
    return [...this.entries.values()].sort((a, b) => b.updatedAt - a.updatedAt);
  }
}

export const vault = new Vault();
export { hash32 };
