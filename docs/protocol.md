# SteelPass data model and crypto protocol (v1, "sp1")

Status: draft for review. No code exists yet. **⚠ marks a security assumption or something a reviewer should check.**

## 1. Primitives (libsodium only, no custom constructions)

| Use | libsodium function | Notes |
|---|---|---|
| Password KDF | `crypto_pwhash` (Argon2id 1.3) | 16-byte random salt. Default `OPSLIMIT_MODERATE` (3) and `MEMLIMIT_MODERATE` (256 MiB), stored per user. ⚠ 256 MiB in a browser tab; fall back to the next lower memory setting if allocation fails, recorded per user. |
| Symmetric AEAD | `crypto_aead_xchacha20poly1305_ietf_*` | 24-byte random nonce for every encryption. 32-byte keys from `*_keygen`. |
| Key wrapping to a person | `crypto_box_seal` | Sealed boxes are anonymous, so every wrap is also signed (§6). |
| Signatures | `crypto_sign_detached` / `crypto_sign_verify_detached` (Ed25519) | |
| Hash / fingerprint | `crypto_generichash` (BLAKE2b) client-side; SHA-256 server-side for tokens and the audit chain | |
| MAC | `crypto_auth` (HMAC-SHA512-256) | Invite binding (§5). |
| Padding | `sodium_pad` / `sodium_unpad`, block 64 | Hides exact entry lengths. |
| Randomness | `randombytes_buf`, `randombytes_uniform` | Never `Math.random`. |
| Secret sharing | `shamir-secret-sharing` (Privy) | Recovery only. |
| Server | Go stdlib `crypto/rand`, `crypto/sha256`, `crypto/ed25519`, `crypto/subtle`; `go-webauthn`; `golang-jwt`; `age` | |

Text is UTF-8. Master passwords are NFKC-normalized before hashing.

### 1.1 Canonical encoding `enc(...)`

Every byte string that is signed, MACed, hashed into the chain, or used as AEAD associated data is built the same way. It is the ASCII domain label followed by each field, every one written as `u32be(len) ‖ bytes` (the label too). Integers are `u64be` (8 bytes) and then length-prefixed like any field. Fixed labels make each signature valid only for its purpose, and the length prefixes make the encoding unambiguous. ⚠ This is an encoding, not a new primitive; reviewers should still check that no two labels collide.

IDs are 16 random bytes, shown as 32 lowercase hex characters. Clients make entry and folder IDs; the server rejects duplicates.

## 2. Key hierarchy

```
master password ──Argon2id(salt_mp)──▶ KEK_mp ─┐
recovery code  ──Argon2id(salt_rc, INTERACTIVE)▶ KEK_rc ─┤ each wraps the same bundle
                                                 ▼
               user key bundle = box_sk(32) ‖ sign_sk(64) ‖ pinned_genesis_hash(32)
                     │ box_pk opens sealed folder keys      │ sign_sk signs wraps / directory
                     ▼
     folder key FK(folder, version) ──XChaCha20-Poly1305──▶ entry summary + entry secret

owner sign keys ──▶ directory root chain ──▶ signed directory entries (everyone's public keys)
recovery key (Ed25519, split 2-of-3) ──▶ may sign one root change: "add a new owner"
server audit key (Ed25519, file on server) ──▶ signs audit exports only
```

There is **no organization key, admin key, or escrow key**. Recovery keys sign; they never decrypt.

## 3. Formats

**User key bundle** (stored twice: `wrapped_mp`, `wrapped_rc`)
`0x01 ‖ nonce(24) ‖ AEAD(KEK, plaintext=bundle, ad=enc("sp1-bundle", userId, kdfPurpose))`. `kdfPurpose` is `"mp"` or `"rc"`.
The pinned genesis hash lives inside the bundle, so the server can't change which org root the user trusts (§4). ⚠ Malicious served JS can still bypass all of this (see the threat model).

**Recovery code** (B7): 16 random bytes, shown as 26 Crockford base32 characters in groups of 4 or 5. Shown once, and can be copied (the clipboard clears per policy).

**Entry**
```
summary_pt = sodium_pad(JSON{"t":title,"u":username,"w":url}, 64)
secret_pt  = sodium_pad(JSON{"p":password,"n":notes}, 64)
part_ct    = 0x01 ‖ nonce(24) ‖ AEAD(FK_v, part_pt,
             ad = enc("sp1-entry", folderId, entryId, u64(keyVersion), part))   part ∈ {"summary","secret"}
```
Swapping parts, entries, folders, or key versions fails authentication. ⚠ Rolling back to an older valid ciphertext for the same entry and version isn't detected (threat model).

**Folder key wrap**
```
sealed   = crypto_box_seal(FK_v, recipient.box_pk)
wrap_sig = sign_detached(enc("sp1-wrap", folderId, u64(keyVersion), recipientId, sealed), wrapper.sign_sk)
```
A client accepts a folder key only if: the seal opens; the wrapper's signature verifies against the wrapper's **directory-verified** key; the wrapper was allowed to wrap (the folder creator for version 1, otherwise a member with owner or editor role per the server-attested membership ⚠); and the key version is at least the highest version this session has seen.

**Folder genesis:** `genesis_sig = sign(enc("sp1-folder", folderId, creatorId), creator.sign_sk)`. The server stores `creator_id` separately from `owner_id`, because ownership can pass on (P2) but the genesis signer never changes. It ties every folder to a real person, so the server can't invent folders and slip them into someone's vault.

**Fingerprint** (share screen, Security page): `BLAKE2b-256(enc("sp1-fp", userId, box_pk, sign_pk))`. The first 16 bytes show as 8 groups of 4 uppercase hex characters, the layout in the design.

## 4. Directory and root chain (key verification)

**Root statement** `R_n = enc("sp1-root", u64(n), prevRootHash, ownerSet[(userId, sign_pk)...], recoveryPk or empty, u64(issuedAt))`.
`rootHash_n = BLAKE2b-256(R_n)`. The genesis root `R_1` has `prevRootHash` = 32 zero bytes.

**Validity**
- `R_1` needs signatures from every owner in its own owner set (both founding owners).
- `R_n` (n > 1) needs signatures from **two distinct owners in `R_{n-1}`**, which is the four-eyes rule in crypto form. The one exception is a statement signed by the recovery key in `R_{n-1}`; that statement may only *add* one owner and must set `recoveryPk` to empty, forcing a new ceremony (§10).

**Directory entry** `D = enc("sp1-dir", userId, email, box_pk, sign_pk, u64(issuedAt), rootHash)`. It's signed by any owner of the root named by `rootHash`. Clients verify the chain from their pinned genesis hash forward to the current root, then each `D` they use. Users who are not owners aren't trusted to sign anything about other people.

**Invite binding:** this stops the server from planting its own keys when a new user's entry is signed.
1. When creating an invite, the inviter's client picks `token` (20 random bytes, sent to the server and stored as SHA-256) and `bk` (32 random bytes, never sent in the clear). It uploads `crypto_box_seal(bk, owner.box_pk)` once for each current owner.
2. The link is `https://<host>/i#<token-b32>.<bk-b32>.<genesisHash[0..16]-b32>`. Everything is in the **fragment**, so it never reaches server logs, Referer headers or Cloudflare logs. Shown once.
3. During setup the new client checks the genesis prefix against the chain the server presents, then sends its public keys with `mac = crypto_auth(enc("sp1-invite", userId, email, box_pk, sign_pk), bk)`.
4. When an owner next unlocks, their client opens `bk`, checks the MAC, and only then signs `D`. Until then the user shows as "waiting for directory signature" and can't be shared with.

⚠ Founding owners (bootstrap) trust the server once, at install. During bootstrap setup they compare each other's fingerprints in person (a small screen added to setup, recorded as a deviation).

## 5. Flows

### 5.1 Bootstrap (B9)
`steelpass bootstrap --owner a@org --owner b@org` creates two owner invites (with `bk` known to no one else, so the MAC step is replaced by the in-person fingerprint check) and prints the two links. Each founding owner runs setup (§5.2). After their first passkey, and before the backup passkey (which already needs an enrolled device when "Require enrolled device" is on), the operator enrolls their device with `steelpass device-add`. That command refuses once the organization is ready. Founding owners set up before `R_1` exists, so their bundles pin 32 zero bytes as the genesis hash. For them the rule is: trust the root 1 that lists your own signing key and carries your own signature (the server can't forge it); the other founder's key is checked in person (P6). One owner submits `R_1` with their signature (`POST /api/roots/genesis`); the server checks it lists exactly the active owners and their real keys. The other owner signs the same bytes. Once `R_1` is complete, each owner signs **their own** directory entry: that binds their encryption key to the signing key in the root, which the founders compared in person. Until `R_1` has every founder's signature, every endpoint except setup, unlock and genesis signing returns 503 "organization setup incomplete".

### 5.2 Invite and setup (route `/setup`, steps as designed)
1. **Confirm invite:** the client reads the fragment, and `POST /api/setup/redeem {token}` checks it's single-use, unexpired, for this Access identity, and not locked down. The server returns the email, role, expiry and the root chain. The client checks that the first root hashes to the link's genesis prefix, verifies the chain, and pins the full genesis hash.
2. **Master password:** at least 14 characters, at least 80 bits by the design's estimate, and passes the blocklist. The client picks the user ID (the bundle's AD binds it, so it must exist before the account does), creates `box`/`sign` key pairs, `salt_mp`, `KEK_mp`, the recovery code, `salt_rc` and `KEK_rc`, then seals the bundle twice.
3. **Passkey 1:** WebAuthn registration (UV required, resident key preferred, `attestation: none`). The server creates the user only now, in one transaction with the keys, the wrapped bundles, the passkey, and the invite marked used.
4. **Passkey 2:** a second registration is required. The account stays `setup_incomplete`, and can't sign in, until it has two passkeys.
5. **Recovery info:** shown once. Then `KEK_*` and the master password are wiped from memory.

### 5.3 Sign-in
`POST /api/auth/begin` → `navigator.credentials.get` (discoverable credential, UV required) → `POST /api/auth/finish`. The server checks the signature, UV flag, sign counter (warning only, because synced passkeys report 0), user status, lockdown, and the device rule (§8). It then issues a session. A failure returns one generic error and counts towards rate limiting (§9).

### 5.4 Unlock
`GET /api/me/keys` returns `wrapped_mp`, `salt_mp`, the KDF settings and the root chain. The client derives `KEK_mp` and opens the bundle; a failure shows the error and starts the client-side delay (A13). It verifies the root chain against the pinned genesis hash, then loads folders: it opens and checks wraps (§3) and decrypts summaries only. Lock (manual, idle, or session end) wipes every key, decrypted summary and generator value with `memzero` and drops references.

### 5.5 Create or edit an entry
The client picks an `entryId` (new entries only), encrypts both parts under the current `FK_v`, and sends `PUT /api/folders/{f}/entries/{e} {keyVersion, expectedRevision, summary, secret}`. The server checks: the caller is the folder owner or an editor; `keyVersion` equals the folder's current version; the folder has no pending rotation; and `expectedRevision` matches (no lost updates). Moving an entry to another folder means re-encrypting under the new folder's key with the new AD, as one request that also deletes the old row.

### 5.6 Reveal or copy (A3)
`POST /api/auth/stepup` starts a WebAuthn ceremony; on success the session's `stepup_at` is set to now. `GET /api/folders/{f}/entries/{e}/secret?purpose=reveal|copy` needs `now − stepup_at ≤ 5 min`, is logged as `entry.reveal` or `entry.copy`, and returns the secret ciphertext. Purpose is a fixed word, never a secret. The copied value is cleared from the clipboard after the policy time.

### 5.7 Share
1. The owner chooses a person. The client fetches that person's directory entry, verifies it (§4), and shows the fingerprint.
2. Once the owner ticks "I verified", the client seals `FK_v` to the person, signs the wrap, and sends `POST /api/folders/{f}/members {userId, role, keyVersion, sealed, wrap_sig}`.
3. The server checks the caller is the folder owner, the target is active and has an owner-signed directory entry, `keyVersion` is current, and the wrap signature verifies with the caller's signing key. Membership and wrap go in one transaction.

Viewers get the key too. "Viewer" is enforced by the server refusing their writes, because cryptography can't limit a key holder to reading. ⚠

### 5.8 Revoke and rotate (owner-initiated)
Both steps need a passkey check in the last 5 minutes. The client first fetches `GET /api/folders/{f}/rotation-input` (every entry with both parts, for owners and editors; audited once as `folder.rotate_prepare`).
1. The client builds `FK_{v+1}`.
2. It decrypts every entry under `FK_v` and re-encrypts with fresh nonces and AD for version v+1.
3. It wraps `FK_{v+1}` for each remaining member, after checking each against the directory.
4. One request: `POST /api/folders/{f}/rotate {fromVersion, expectedRevision, removeUserIds, entries[], wraps[]}`.

The server accepts it only if: the entry ID set equals the folder's current set; the wrap set equals the remaining members, each wrap signed by the caller for version v+1; and the version and revision match. Removing someone needs the folder owner; a rotation without removals (after §5.9) can come from an owner or editor. In one transaction it replaces every entry, deletes all version-v wraps, removes the members and bumps the version. Otherwise nothing changes and the client retries. The design's progress dialog maps to steps 1–4.

### 5.9 Rotation after a user is removed (A4)
`user.remove` (by an admin or owner) does several things in one transaction:
- revokes the user's sessions, passkeys and devices;
- deletes their wrapped keys and memberships;
- deletes the personal folders they alone owned;
- sets `rotation_pending = 1` on every folder they were in.

Pending folders reject entry writes and new shares. When any folder owner or editor unlocks, their client runs §5.8 with `removeUserIds = []` and clears the flag. If the removed user owned a shared folder, ownership passes to the longest-standing editor, or to a viewer if there are no editors. ⚠ Please confirm.

### 5.10 Master password change and KDF upgrade
The client re-derives `KEK_mp` with a new salt (and stronger settings, if the server's policy asks), re-wraps the same bundle, and sends it after a step-up check. The keys themselves don't change, so nothing else needs re-encrypting.

## 6. Server authentication, sessions, step-up

- **Cloudflare Access:** every request on the public listener needs `Cf-Access-Jwt-Assertion`. The app checks: RS256 signature against keys in the local JWKS file (B3); `aud` equals the configured audience tag; `iss` equals `https://<team>.cloudflareaccess.com`; `exp` and `nbf` with 30 s of leeway; and the JWT `email` matches the session user's email once signed in. Failures get a generic 403 and are rate-limited. ⚠ On the **management listener there is no Cloudflare and no JWT**; see §14 Q1.
- **Sessions:** token = 32 bytes from `crypto/rand`, sent as cookie `__Host-sp` (`HttpOnly; Secure; SameSite=Strict; Path=/`), stored as SHA-256. Absolute and idle limits come from policy. Each listener keeps its own sessions. State-changing requests must also send `X-SteelPass: 1` and a matching `Origin`.
- **Step-up:** time-window step-up (5 min) covers reveal and copy only. **Action-bound step-up** covers role changes, approvals, lockdown start and lift, transfer, revoking devices, removing users, removing passkeys and policy requests. In that mode the WebAuthn challenge is stored with `SHA-256(enc(actionKind, params))`, lasts 2 minutes, is single-use, and only that exact action can consume it.

## 7. Roles, approvals, lockdown, transfer

- **Middleware order:** listener check → Cloudflare JWT (public listener) or IP allowlist (management) → session → lockdown → role → resource (folder membership) → step-up.
- **Admin and owner APIs** exist only on the management listener. A member's management requests return 403.
- **Approvals:** a request holds its kind, parameters, requester and an expiry 24 h out. Only an owner who is **not the requester** can approve, with an action-bound step-up. The action then runs in the same transaction as the approval. A background check marks expired requests every minute and logs `approval.expire`. Kinds: `appoint-admin`, `remove-admin`, `revoke-all-devices`, `restore-backup`, `change-policy`, `transfer-ownership`, `recovery-setup`, `rotate-directory-key`, `decommission`. Kinds that change the root chain carry a new `R_n` that the requester signed at request time and the approver signs at approval.
- **Lockdown (A14):** an owner with action-bound step-up starts it. It sets `org.lockdown_*`; revokes every session except the caller's; pauses invites, setup and device registration; and makes sign-in fail for everyone who isn't an owner. Blocked attempts are counted. Lifting it needs an owner, both checklist boxes ticked in the client, the phrase, and step-up. Neither step needs four-eyes (speed matters).
- **Transfer (A8):** three-step UI → `transfer-ownership` approval request with the new `R_n` (target added, requester removed) → the other owner approves → the target accepts within 48 h with step-up, signing `R_n` as well → the root takes effect and the requester becomes an admin.

## 8. Devices (A5)

Cloudflare Access enforces mTLS (and posture). Cloudflare adds the client certificate's SHA-256 fingerprint as a header; the header name is set in config. ⚠ The exact header name depends on your Cloudflare Managed Transforms; check it at deployment. Admins enroll a device by registering its fingerprint (you issue certificates from your own small CA (README has an openssl recipe) and register the fingerprint; the app holds no CA key). When the "Require enrolled device" policy is on, sign-in and every request need a fingerprint that matches an active device record of *that user*. Otherwise the request is rejected and the client shows `/state/device` with that fingerprint as the device ID.

## 9. Rate limits and lockout

These limits are in memory and keyed by `(Cf-Connecting-IP, credential or user)`:
- Auth endpoints: 10 per minute per IP.
- 5 failures within 10 minutes locks that user's sign-in for 15 minutes, and the lock doubles on each repeat (capped at 24 h). This shows as "Locked" in admin.
- Invite links: 5 *failed* lookups per IP per hour, 120 requests per IP per hour overall (one person's setup takes three requests, and an office may share an address).
- `/recover`: 5 per day.

Lockout status is also written to SQLite so restarts don't reset it. Error text stays generic. Secret comparisons use `subtle.ConstantTimeCompare` or hash-then-lookup.

## 10. Recovery (2 of 3)

- **Setup ceremony** (an approval kind):
  1. The owner's client makes a recovery Ed25519 key pair.
  2. It splits the 32-byte seed with Shamir into 3 shares, threshold 2.
  3. It seals each share to its custodian's `box_pk`.
  4. It builds `R_n` with the new `recoveryPk`.
  5. Each custodian opens their share on their own device and writes it down as words. The 33-byte share plus a 2-byte BLAKE2b checksum is shown as EFF words in base 7776, 22 words in all. They confirm by typing the share's fingerprint, and the server then deletes the sealed share.
  6. The server stores only `recoveryPk` (in the root) and share fingerprints.
- **Drill:** two custodians type their words into one browser. The client combines them, derives the public key, compares it with `recoveryPk`, and then wipes everything. The server logs `recovery.drill` with the result. Nothing is unlocked.
- **Use (`/recover`, A9):** state the reason, then `POST /api/recovery/start`. This starts a 15-minute notice with banners, and any signed-in owner or admin can cancel. After that the user enters two shares and the phrase. The client signs `R_n`, which adds one new owner entry: a fresh bootstrap-style invite for the person running recovery. The server checks the signature against `recoveryPk` and returns that invite once. `R_n` empties `recoveryPk`, so a new ceremony is needed. **No vault key is involved.** Design deviation: the design's "Confirm with custodian passkeys" becomes "Confirm with shares", because custodians may be the owners who lost their passkeys.

## 11. Audit log

Columns: `seq, at, actor_id, actor_label, action, target_type, target_id, device_label, network_label, detail_json, prev_hash, hash`.
`hash = SHA-256(enc("sp1-audit", u64(seq), prev_hash, at, actor_id, action, target_type, target_id, device_label, network_label, detail_json))`. The first event's `prev_hash` is 32 zero bytes.

- Inserts run in a single serialized writer (SQLite transaction). No UPDATE or DELETE statement exists for this table, and a trigger rejects them.
- `steelpass audit verify` recomputes the whole chain.
- `steelpass audit export` writes JSON Lines plus a trailer signed with the server's Ed25519 key.
- The Verify button runs the same check in the server.
- `detail_json` never holds secrets, titles or plaintext.

⚠ Rewriting the whole chain is only detectable against a head hash held elsewhere, such as an earlier export.

**Actions:**
- auth: `auth.signin`, `auth.fail`, `auth.lockout`, `auth.reauth`, `auth.signout`
- sessions: `session.end`, `session.end_all`
- vault: `vault.unlock`, `vault.unlock_fail` (client-reported)
- entries: `entry.create`, `entry.edit`, `entry.delete`, `entry.reveal`, `entry.copy`
- folders: `folder.create`, `folder.rename`, `folder.share`, `folder.role`, `folder.revoke`, `folder.rotate`
- invites: `invite.create`, `invite.renew`, `invite.revoke`, `invite.use`
- users: `user.role`, `user.suspend`, `user.force_signout`, `user.remove`
- devices: `device.enroll`, `device.revoke`, `device.revoke_all`
- passkeys: `passkey.add`, `passkey.rename`, `passkey.remove`
- master password: `mp.change`
- directory: `directory.sign`, `root.update`
- approvals: `approval.request`, `approval.approve`, `approval.reject`, `approval.expire`
- `policy.change`
- recovery: `recovery.setup`, `recovery.drill`, `recovery.start`, `recovery.cancel`, `recovery.complete`
- transfer: `transfer.request`, `transfer.accept`, `transfer.cancel`
- lockdown: `lockdown.start`, `lockdown.lift`, `lockdown.blocked` (counted, sampled)
- backups: `backup.start`, `backup.complete`, `backup.fail`, `restore.test`
- audit: `audit.verify`, `audit.export`
- `org.decommission_request`

## 12. SQLite schema (summary)

Pragmas: `journal_mode=WAL`, `foreign_keys=ON`, `synchronous=FULL`, `secure_delete=ON`, `busy_timeout=5000`. Every query is a prepared statement.

| Table | Key columns |
|---|---|
| `org` | single row: name, email_domain, public_host, mgmt_host, tz, created_at, lockdown_active, lockdown_by, lockdown_at, lockdown_reason, lockdown_blocked, decommission_at |
| `policy` | key, value |
| `users` | id, email, name, title, role (member/admin/owner), status (setup_incomplete/active/locked/suspended/removed), created_at, last_seen_at, last_network |
| `user_keys` | user_id, box_pk, sign_pk, wrapped_mp, salt_mp, kdf_ops, kdf_mem, wrapped_rc, salt_rc |
| `roots` | seq, statement, signatures (JSON: signer → sig), hash |
| `directory` | user_id, statement, signer_id, signature, root_hash |
| `passkeys` | id, user_id, credential_id, public_key, sign_count, aaguid, transports, flags, name, kind, created_at, last_used_at |
| `sessions` | token_hash, user_id, listener, created_at, last_seen_at, absolute_expiry, stepup_at, device_id, client_label, network_label, revoked_at |
| `webauthn_challenges` | id, user_id, kind, session_data, action_hash, expires_at, used_at |
| `invites` | id, token_hash, email, role, created_by, created_at, expires_at, used_at, revoked_at, sealed_bk (JSON per owner), is_bootstrap |
| `devices` | id, user_id, name, platform, cert_sha256, enrolled_at, last_seen_at, revoked_at |
| `folders` | id, name, owner_id, created_at, last_activity_at, key_version, revision, rotation_pending, genesis_sig |
| `folder_members` | folder_id, user_id, role, added_at |
| `wrapped_keys` | folder_id, user_id, key_version, sealed, wrapped_by, wrap_sig |
| `entries` | id, folder_id, key_version, revision, summary_ct, secret_ct, updated_at, updated_by |
| `approvals` | id, kind, params, new_root, requested_by, requested_at, expires_at, status, decided_by, decided_at, reason |
| `recovery` | single row: scheme, share_fingerprints, created_at, last_drill_at, last_drill_result, active_request_id |
| `custodians` | user_id, share_no, sealed_share (deleted after confirmation), confirmed_at |
| `transfers` | id, approval_id, to_user, sent_at, expires_at, status |
| `audit_events` | see §11 |
| `backups` | id, started_at, kind, bytes, result, note |
| `auth_lockouts` | key, failures, locked_until |

## 13. Client storage

- **Kept:** the theme choice in `localStorage` (not secret) and the `__Host-sp` cookie (HttpOnly, so scripts can't read it). That's all.
- **Never persisted:** keys, passwords, entry content, drafts, the generator value, the recovery code, invite fragments. The invite fragment is cleared from the address bar with `history.replaceState` as soon as it's read.

## 14. Open questions for this review

1. **The management listener has no Cloudflare JWT.** Traffic there comes over WireGuard, not through Cloudflare, so "validate the JWT on every request" can't apply. Its controls are the WireGuard peer allowlist, TLS, passkeys, sessions and step-up. The alternative is to also publish the management hostname through Cloudflare Access and require *both* a JWT and a source IP from an allowlist. That only works if WireGuard clients reach Cloudflare via a fixed egress IP, which is more ops work. **Recommendation: WireGuard only, documented.**
2. **Shared-folder owner removed (§5.9):** ownership passes to the longest-standing editor, or to a viewer if there are no editors. If the folder has no members left, it's deleted. Is that OK?
3. **Argon2id default:** MODERATE (256 MiB, ops 3). INTERACTIVE (64 MiB, ops 2) is the brief's minimum and much faster on old laptops. **Recommendation: MODERATE.**
4. **Invite link format:** the link carries the token, the binding key and the root prefix in the fragment, so it's longer than the design's `…/i/INV-XXXX-XXXX-XXXX` (about 110 characters). Is that OK?
5. **Decommission copy** says people "can export their own vaults". No export screen exists in the design. **Recommendation:** drop that sentence for v1 (export is a feature, and needs your approval).
6. **Bootstrap fingerprint check:** add one small step to founding-owner setup where both owners compare fingerprints. This screen isn't in the design.
