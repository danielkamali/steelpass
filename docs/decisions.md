# Decisions

Accepted by the user on 2026-12-08: every recommendation in `docs/plan.md` sections A–C. Where the plan offered a choice, the recommended option was taken. This file is the record future sessions follow. Add new decisions at the bottom, with dates.

## Deviations from the design (`design/prototype.html`)

| ID | Decision |
|---|---|
| A1 | The whole entry is encrypted. The server sees only id, folder id, key version, revision, updated-at and updated-by. The spec's `Entry` shape is replaced by the one in `docs/protocol.md`. |
| A2 | Audit stores entry IDs, never titles. Admin audit shows "entry `<id>` in `<folder name>`". My activity decrypts titles on the device. Folder names are plaintext public metadata. |
| A3 | Each entry has two ciphertexts: *summary* (title, username, URL) and *secret* (password, notes). The server returns the secret only within 5 minutes of a passkey check, for both reveal and copy, and logs each fetch. |
| A4 | Admin "Remove user" revokes access and wrapped keys immediately and marks folders **rotation pending** (writes blocked). The next folder owner or editor to unlock rotates on their device. "Rotate organization keys" is replaced by "Rotate directory signing key"; no key exists that can decrypt every folder. |
| A5 | Device certificates and posture belong to Cloudflare Access (mTLS, optional WARP posture). The app maps the certificate fingerprint header to an enrolled-device record. Enrollment means an admin registers a certificate fingerprint (from your own small CA; README has an openssl recipe). Health values: healthy, new, not-seen-60d, revoked. "Disk not encrypted" and "OS out of date" are dropped. |
| A6 | Default session limits: 8 h absolute, 15 min idle. Policy options stay as designed. |
| A7 | Passkeys per user: 2 or 3 (no 1). Setup can't finish with fewer than 2. |
| A8 | Transfer ownership and revoke-all-devices always need a different owner's approval. Transfer also needs the new owner's acceptance. The org always has at least 2 owners. |
| A9 | Unauthenticated `/recover` page on the management listener only, rate-limited. Shares are combined in the browser. |
| A10 | No drafts survive lock or expiry. Copy changes to "Unsaved edits were discarded." |
| A11 | No offline cache. The offline state shows the banner; an already-unlocked vault stays readable in memory while editing is paused. |
| A12 | The generator "Recent" list is removed. Nothing generated is kept beyond the current value, which is wiped on lock and navigation. |
| A13 | The unlock attempt delay is client-side only. Failed unlocks are reported to the audit log. Documented as a limitation. |
| A14 | Lockdown revokes every session except the starting owner's current one. Owners can still sign in. |
| A15 | No email. Alerts are in-app banners plus audit. "Emailed" is dropped from the decommission copy. "Resend invite" becomes "New link": the old link is revoked and the new one is shown once. |
| A16 | Master password: at least 14 characters, at least 80 bits by the design's estimate, plus a small blocklist of obvious patterns. The estimate is documented as rough. |
| B1 | Health shows SQLite facts. No "Latest" version badge. Tunnel health is read from cloudflared's metrics endpoint on `127.0.0.1` (approved local call). |
| B2 | Two listeners. Public: `127.0.0.1` behind Cloudflare Tunnel. Management: WireGuard IP, own hostname, TLS from operator-provided files. RP ID is the parent domain. Separate sessions per listener. |
| B3 | Cloudflare Access signing keys are read from a local JWKS file and reloaded on change. A systemd timer outside the app refreshes it. |
| B4 | Invite folder presets are dropped in v1. |
| B5 | Org name, email domain, hosts, timezone and network labels (CIDR → name) come from config. |
| B6 | Backup restore: an approved request produces a one-time restore token; `steelpass restore` runs on the server with the service stopped. |
| B7 | Per-user recovery code at setup (128-bit random). The private key bundle is also wrapped under it. |
| B8 | Inter and JetBrains Mono are self-hosted as subset woff2 files (OFL). |
| B9 | `steelpass bootstrap` prints two single-use founding-owner invite links. Nothing else works until both owners finish setup and sign the first directory root. |

## Approved dependencies

Go: `modernc.org/sqlite`, `github.com/go-webauthn/webauthn`, `filippo.io/age`, `github.com/golang-jwt/jwt/v5`, `golang.org/x/crypto` (only if needed).
Browser: `libsodium-wrappers-sumo`, `shamir-secret-sharing` (Privy), EFF large wordlist (CC BY 3.0, attributed).
Dev/CI: `typescript`, `esbuild`, `@playwright/test`, `staticcheck`, `gosec`, `govulncheck`. Web unit tests use `node --test`.
Anything else: ask first.

## Phase 2 answers (accepted 2026-12-08, protocol.md §14)

| ID | Decision |
|---|---|
| P1 | Management listener: WireGuard allowlist + TLS + passkeys + sessions; no Cloudflare JWT there. Documented as a deliberate exception to "JWT on every request". |
| P2 | Removed owner of a shared folder: ownership passes to the longest-standing editor, else viewer; a folder with no members left is deleted. |
| P3 | Argon2id default: MODERATE (ops 3, 256 MiB). |
| P4 | Invite links carry token, binding key and root prefix in the URL fragment (~110 chars). |
| P5 | Decommission copy drops the "export their own vaults" sentence. |
| P6 | Founding-owner setup gets one extra step: compare fingerprints in person. |

## Phase 3 build decisions (2026-12-08)

| ID | Decision |
|---|---|
| D1 | A session stays on the enrolled device it started on; the same cookie from another certificate is refused. |
| D2 | The Cloudflare Access email must equal the invited email (setup) and the person's email (every public request), so a leaked invite link or cookie is useless under another Access identity. |
| D3 | Accounts with one passkey are `setup_incomplete`: they keep their session but every route except "add passkey", "me" and "keys" returns 403 `setup_incomplete`. |
| D4 | Admins suspend, sign out and remove **members** only. Owners can also act on admins. Nobody acts on an owner here. Removing an admin means a remove-admin approval first, then removal as a member. |
| D5 | SQLite runs on one connection: writes serialize, the audit chain can't fork, SQLITE_BUSY can't happen. Fine for ~50 people. |
| D6 | Approval kinds whose flows come later (restore, transfer, recovery setup, directory key, decommission) return 501 until their phase. Four kinds work now: appoint admin, remove admin, revoke all devices, change policy. |
| D7 | API tests use a fake passkey authenticator that still enforces single-use, ceremony-bound challenges. Real WebAuthn ceremonies (go-webauthn) are covered by the phase 5 browser tests with Chromium's virtual authenticator. |
| D8 | CI tools pinned: staticcheck v0.8.2, gosec v2.30.0, govulncheck v1.10.0. Go 1.27.4 (Homebrew). |
| D9 | Founding owners' devices are enrolled on the server with `steelpass device-add` (certificate PEM or SHA-256 fingerprint). It only accepts owners, only works until the organization is ready, and is audited as `device.enroll` by `system`. Afterwards devices are enrolled in Management with an admin's passkey. Accepted 2026-12-08. |

## Phase 4 build decisions (2026-12-08)

| ID | Decision |
|---|---|
| D10 | Founding owners pin zeros as genesis; they trust the root 1 that lists their own key and carries their own signature (`resolveGenesis`). Protocol §5.1 updated. |
| D11 | The client chooses its user ID at setup, because the key bundle's associated data binds it before the account exists. |
| D12 | The invite check returns the root chain so the newcomer pins the full genesis hash from the link's 16-byte prefix. |
| D13 | Folder genesis signs `(folderId, creatorId)` only (no time); `creator_id` is stored apart from `owner_id`. |
| D14 | Rotation and the fetch of all ciphertexts for it (`rotation-input`) need a passkey check in the last 5 minutes; the fetch is audited once (`folder.rotate_prepare`). |
| D15 | The server double-checks client signatures it can (genesis roots, directory entries, folder genesis, key wraps) with the signer's key on file. Clients remain the real verifiers. |
| D16 | Invite links: only failed lookups are tightly limited (5 per IP per hour). The old 5-per-hour cap on all requests would have let one shared office address onboard one person an hour. |
| D17 | Web tests run on Node's built-in runner after esbuild bundling; they are not type-checked (that would need `@types/node`, not approved). `src/` is type-checked with `tsc`. |
| D18 | JavaScript strings can't be wiped. Byte buffers (keys, padded plaintext) are zeroed with `memzero`; decrypted field values and generated passwords are strings and are only dropped for the garbage collector. Known limitation. |
| D19 | EFF wordlist stored as `web/src/generator/wordlist.ts` with its source URL, SHA-256 and CC BY 3.0 credit. Some EFF words contain "-"; with the "-" separator a passphrase can't always be split back into words, but entropy is unaffected because words are chosen independently. |

## Phase 5 build decisions (2026-12-08)

| ID | Decision |
|---|---|
| D20 | CSP `script-src 'self' 'wasm-unsafe-eval'`. libsodium runs as WebAssembly and has no fallback; this allows WebAssembly compilation only, not JavaScript eval or inline scripts. Approved by the user 2026-12-08. Flag for the external review. |
| D21 | Session cookies are named per listener (`__Host-sp`, `__Host-spm`) so the two never collide. |
| D22 | The frontend is served from the binary (go:embed) with an app-route fallback to index.html; `index.html` carries Subresource Integrity hashes and `web/dist/BUNDLE-SHA384.txt` records them. |
| D23 | Fonts self-hosted from the Google Fonts Latin files (80 KB total); sources and hashes in `web/static/fonts/SOURCES.md`. |
| D24 | Browser tests: Playwright 1.65.1 + Chromium's virtual authenticator against the real server and real go-webauthn (`make e2e`). The dev server and its Access stand-in (a `dev_access` cookie) exist only in a `_test.go` file. |
| D25 | Owners sign their own directory entry once root 1 is complete; founding owners' keys are thereby bound to the signing keys they compared in person. |
| D26 | The directory is readable before the org is ready (only founding owners exist then). `GET /api/info` returns the org name for the sign-in page (still behind Access). |

## Phase 5a: deviations from the prototype

| Screen | Deviation | Why |
|---|---|---|
| All | Real URL paths (`/vault/<id>`) instead of `#vault-e4` anchors; entry and folder IDs are 32 hex characters. | Production routing; IDs from the protocol. |
| All | No "Prototype controls" button, "All screens" link, screen map, component sheet or spec routes. | Prototype tooling. |
| All | Gap utilities renamed `gapN` (the design's `.g4`/`.g6` are grid classes). | Inline styles are blocked by CSP. |
| Sign-in | Organization name from the server. | Config, not sample data (B5). |
| Setup | Display name derived from the email ("eric.habimana" → "Eric Habimana"). | The design has no name field. |
| Setup | Typed master password kept in the fields after a validation error, wiped once keys are made. | Matches the design's behavior. |
| Setup | New screen `/setup/organization` for founding owners: fingerprints and signing the organization record. | Decision P6. |
| Unlock | Note says "Unsaved edits were discarded." and states the real idle time; clipboard note only if something was cleared. | A10. |
| Unlock | Wrong-password message counts real attempts (5, then a 5-minute wait on this device). | A13. |
| Password detail | Notes are shown only after a reveal. | Notes are in the protected secret part (A3). |
| Password detail | Copy and reveal share one passkey check for 5 minutes. | A3. |
| Edit password | A passkey check loads the current password and notes before editing. | A3. |
| Vault | Banner when a folder waits for a key rotation; first save without folders creates "Personal". | A4; entries must live in a folder. |
| Folder settings | "Rotate key now" banner for pending rotations; progress dialog driven by the real rotation. | A4. |
| Share | People not yet verified by an Owner are listed but disabled. | Protocol §4. |
| Generator | No "Recent" list. | A12. |
| Security | Adds "Your key fingerprint" so people can read it out at share time. | The share screen tells them to. |
| Security | Session list shows browser and network; no "SteelPass app" entries. | No mobile app in v1. |
| Activity | Item names are decrypted on the device; removed or hidden entries show as "A password you can no longer see". | A2. |
| States | "Server unreachable" is not a route: API failures show the design's error card and toasts; no offline cache. | A11. |

## Phase 5b: management and owner screens (2026-12-08)

| ID | Decision |
|---|---|
| D27 | The management area needs unlocking with the master password too. Invites seal the binding key to every owner's key, and those keys must be checked against the owner chain; without that the server could swap an owner's key and learn the binding key. Management loads only the chain and directory, never folders. |
| D28 | Owners verify and sign newcomers' keys whenever they open Users (and on unlock), not only at unlock. |
| D29 | New read-only endpoints for management: dashboard counts and a 14-day sign-in chart, user detail (devices, sessions, recent events, folder names), health (version, uptime, database size, backup history, tunnel status from cloudflared on loopback), lockdown impact counts. All metadata; a test checks none returns ciphertext. |
| D30 | "Lock now" stays visible on phones (the design hides it at that width). |

### Phase 5b deviations from the prototype

| Screen | Deviation | Why |
|---|---|---|
| All management | Lives on its own origin with its own sign-in and unlock; the Member/Management switch is a link between origins, replaced by "Open admin console" / "My vault" and hidden from members in D47. | B2, D27, D47. |
| All management | Phone sidebar items don't shrink (the design's `min-width: 0` squeezed them). | Layout bug in the design CSS at 375 px. |
| Dashboard | Tiles show real counts; "Needs attention" lists only conditions the server can know (expiring invites, devices unseen 60 days, people under two passkeys, folders waiting for rotation, no backup). | Real data. |
| Users | Status "Setting up" for people between their first and second passkey; no "Invited" status (invites are a separate list). | Server states. |
| User detail | "Revoke all devices" always goes to an Owner for approval, also when an Owner asks (A8). "Remove user" is disabled for admins until their admin role is removed. | A8, D4. |
| Invite dialog | No folder preset (B4). Email domain from config. Expiry capped by policy. | B4, B5. |
| Invites | "Resend" is "New link": revokes the old link and shows a new one once (A15). | No email. |
| Devices | Enroll dialog registers a certificate fingerprint instead of the 4-step code and health check; health badges limited to what the app knows. | A5. |
| Audit log | Targets show IDs, not entry titles; filters are applied on the server. Export shows the signed export. | A2. |
| Backups and health | Database is SQLite, not PostgreSQL; no "Latest" version; tunnel status from cloudflared on loopback. "Back up now" and "Run restore test" are disabled until phase 6. | B1. |
| Admins and roles | Permission matrix shows "With approval" for revoke-all and transfer for Owners too. "Appointed" comes from the audit log. | A8. |
| Approvals | Reason shown on every request. Self-requests say "Waiting for another Owner". | Four-eyes. |
| Recovery, Transfer | Screens present but actions disabled with a phase 6 note. | Server flows not built yet. |
| Lockdown | Blocked attempts update on refresh (no simulated live counter). Starting owner keeps their session (A14). | Real data, A14. |
| Danger zone | "Rotate organization keys" became "Rotate directory signing key" (A4); it and Decommission are disabled until phase 6. Export works. | A4. |

## Phase 6a: operations (2026-12-08)

| ID | Decision |
|---|---|
| D31 | Backups: `VACUUM INTO` snapshot, SHA-256 recorded, age-encrypted to `backup_recipient` (post-quantum hybrid keys only), 30-day pruning. The server never holds a decryption key; `restore-test` and `restore` take the identity file at run time. |
| D32 | Restore needs an approved `restore-backup` request. The approver gets a one-time token (24 h, stored hashed) shown once. `steelpass restore` also needs the data-directory lock, so it can't run beside the server, and keeps the previous database aside. |
| D33 | The app holds no device CA. Device certificates come from your own small CA (README recipe); `steelpass device issue` from the original plan was dropped. |
| D34 | systemd sandbox adds `IPAddressDeny=any` (loopback and the WireGuard range allowed) so "no outbound calls" is enforced by the kernel. Access-key refresh is a separate small unit that may reach Cloudflare. |
| D35 | CI actions pinned to commit SHAs of releases at least two weeks old. |

## Phase 6b: recovery, transfer, decommission (2026-12-08)

| ID | Decision |
|---|---|
| D36 | Recovery setup: the requesting Owner's browser makes a fresh Ed25519 recovery key, splits its seed 2-of-3 (Shamir, `shamir-secret-sharing`), and seals each share to a custodian's box key. The proposal is root n+1 with the recovery public key; it needs a second Owner's approval and signature like any root change. The server stores the sealed shares only until each custodian confirms. |
| D37 | Custodians pick up their share on their own Security page (member area): 22 words with a 2-byte checksum, written down on paper. They confirm by typing the share fingerprint back; only then is the sealed copy deleted. |
| D38 | Drills are checked by the server: two shares rebuild the key in the browser, which signs a fresh single-use challenge (15 min). The server verifies against the recovery key in the head root. The rebuilt key is wiped right after. |
| D39 | Recovery use is the `/recover` page on the management listener only, with no sign-in (no Owner can sign in, by definition). It needs WireGuard and the allowlist, starts a 15-minute notice that any signed-in person can cancel, is rate limited (5 starts a day) and audits every step. After the notice, two shares authorize one Owner invite (1 hour) and then sign root n+1, which adds that one Owner and clears the recovery key. A new ceremony is needed afterwards. It never decrypts anything. |
| D40 | Ownership transfer: the Owner signs root n+1 replacing themselves with an active Admin; a second Owner approves and signs; the Admin accepts with their passkey and signature within 48 hours. Only then do the roles swap. Any party can cancel; expiry removes the unfinished root. One root change at a time. |
| D41 | Decommission: an approved request starts a 7-day hold that any Owner can cancel. After it, every route answers 410 and sign-in is refused; `steelpass destroy -confirm "<org name>"` (service stopped, data-directory lock) deletes the database, audit key, Access keys and backups. |
| D42 | Directory signing-key rotation (the "Rotate directory signing key" button) is not in v1; it stays disabled. Owner keys change only through transfer or recovery. |
| D43 | After sign-in and unlock the app returns to the page you asked for, not always to All passwords. Clicking the link for the page you're on reloads its data. |
| D44 | Share boxes keep what you typed when an error is shown, so one typo doesn't mean retyping 44 words. The words live only in those fields. |
| D45 | The browser-test server has a clock control (`/advance`, test build only) to get past the 15-minute notice. It is compiled only into the test binary. |
| D46 | Sign-in rate limit (found by the load test: an office behind one IP got 5 sign-ins a minute). Public listener: 10 passkey attempts a minute per Cloudflare Access identity, which Access verified before the request arrived, plus 300 requests a minute per IP against floods. Management listener: 10 a minute per IP, as before (no Access there; each person has their own WireGuard address). Account lockout after failed passkeys is unchanged. |
| D47 | Members see no admin side. The design's Member/Management switch is gone for them (it showed a greyed-out Management button). Admins and Owners get "Open admin console" in the top bar and an Admin console card on Security; in the console a "My vault" link goes back. The server refuses members at management sign-in (403 `admin_only`, audited as `auth.denied`, not counted toward lockout), ends a management session whose owner was demoted to member, and doesn't send members the console address in `/api/me`. A member who types an admin path in the vault lands on All passwords. |
| D48 | A refused master password says why: part of your email or the organization name, a common password word, a keyboard or alphabet run, a repeated character, or too few different characters (the generic "under 80 bits" message is for the rest). The strength meter uses the same check, so a refused password reads "Too guessable" instead of "Very strong". Found by running the app locally. |
