# SteelPass plan (phase 1)

Status: phase 1 approved 2026-12-08 (all recommendations accepted; see `docs/decisions.md`). Phases 2 and 3 approved 2026-12-08. Phase 4 accepted. Phase 6a done. **Phase 6b done, waiting for review:** recovery (setup, custodian pickup, drill, use), ownership transfer and decommission, server and client side. Go, web unit, Node end-to-end and the three browser tests pass; linters clean. Directory signing-key rotation is deliberately not in v1 (D42). Load test and Linux cross-build done (docs/security-review.md); the sign-in rate limit refuses offices behind one shared IP and needs a decision.

There was no `/design` folder. The design is one file, `SteelPass prototype.html` (from Downloads). I copied it to `design/prototype.html`. Its `#spec` route is the handoff spec (tokens, components, routes, data shapes, dialogs, copy deck, responsive rules). I read all of it.

---

## A. Where the design and the brief disagree on security (your call)

Each item says what the design shows, why it is a problem, and what I recommend.

| # | Design shows | Problem | Recommendation |
|---|---|---|---|
| A1 | Spec `Entry` shape keeps title, username, website and notes in plaintext; only the password is ciphertext. | The server could read everything except the password. | Encrypt the whole entry (title, username, URL, notes, password). The server sees only id, folder, key version, updated-at and updated-by. |
| A2 | Admin audit log shows entry titles ("entry.copy · AWS root account") and folder→person sharing. | That needs titles in plaintext on the server. | Audit stores entry IDs. Admins see "entry e4 in IT Infrastructure". A member's own My activity page decrypts titles on their device. **Folder names stay plaintext** (public metadata), because the admin Folders screen shows them. Please confirm that. |
| A3 | Copy password needs no passkey check, but Reveal does. | Copying gives away the secret without the check. The reveal/copy audit events also depend on an honest client. | Store each entry as two ciphertexts: a summary (title, username, URL) and a secret (password, notes). The server sends the secret only after a passkey check in the last 5 minutes, for both copy and reveal, and logs each fetch on the server. The look of the screens stays the same. |
| A4 | Admin "Remove user" and owner "Rotate organization keys" show key rotation running in the admin's browser. | Admins don't hold folder keys, so they can't re-encrypt anything. Also, an "organization key" that wraps every folder key would let owners decrypt vaults. | Removing a user deletes their wrapped keys and blocks access right away. Each affected folder is marked **rotation pending** and locked for writes. The next folder owner or editor to unlock rotates it on their device. The progress dialog wording changes to say so. **Remove "Rotate organization keys"**, or swap it for "Rotate directory signing key". There must be no org key that can decrypt. |
| A5 | Devices: enrollment code typed on the device, a 4-step health check (disk encryption, OS version, screen lock), certificate issued. | A browser can't check disk encryption or OS posture, and it can't install a client certificate. | Device certificates and posture are handled by Cloudflare Access (mTLS, and WARP posture if you use it). Cloudflare passes the certificate fingerprint and serial in headers. The app maps those to an enrolled-device record. Enrollment means an admin registers a certificate fingerprint, made with `steelpass device issue` on the server or brought from your own CA. Health badges become things the app actually knows: active, new, not seen 60+ days, revoked. Drop "Disk not encrypted" and "OS out of date". **This is the biggest change from the design.** |
| A6 | Sessions default to 12 h absolute and 15 min idle. Your brief says 8 h and 30 min. | The two conflict. | Use the stricter value of each: **8 h absolute, 15 min idle**. Policy choices stay as designed. |
| A7 | The "Passkeys per user" policy offers 1. Dashboard warns "1 person has only one passkey". | The brief says to enforce two. | Allowed values become 2 or 3. Nobody can finish setup with fewer than 2. |
| A8 | Transfer ownership: the owner acts alone (matrix row) and the new owner accepts. Revoke all devices: an owner acts directly. | The brief lists both as four-eyes actions. | Both go to the **other owner** for approval first. Transfer then also needs the new owner to accept. This means the org always needs at least 2 owners; bootstrap enforces that. |
| A9 | Recovery is under `/owner/recovery`, which needs an owner session. Yet it's "only when no Owner can sign in". | Nobody could reach it when it's needed. | Add one unauthenticated `/recover` page, on the management listener only, rate-limited, behind Cloudflare Access and the WireGuard allowlist. Shares are combined in the browser and never sent. The rebuilt key signs a "new owner" statement that the server checks against the stored public key. |
| A10 | Lock screen: "Unsaved edits were kept as a draft". Session expired: "kept as a draft on this device". | Keeping a draft means plaintext lives on after lock. | Throw away drafts on lock and expiry, and change the copy to "Unsaved edits were discarded." |
| A11 | Server unreachable: "You can read passwords saved on this device" (offline cache). | That needs ciphertext stored on the device, which adds complexity and a new attack surface. | No offline cache in v1. Show the offline banner and keep the vault read-only only while it is still unlocked in memory. |
| A12 | Generator "Recent" list (last 6 passwords, this tab only). | Your first brief said no generator history. | Either keep it in memory only, wiped on lock and navigation, or remove it. I lean towards **removing it** (simpler, nothing lingers), but it's in the design. |
| A13 | Unlock: "4 attempts left before a 5-minute wait". | Unlocking happens on the device, so the server can't enforce the limit. Someone with the blob can guess offline. | Keep it as a client-side delay and report failed unlocks to the audit log. Real protection comes from Argon2id plus the 80-bit master password rule. I'll document this as a limitation. |
| A14 | Lockdown: "All sessions were revoked". The owner stays signed in. | It's unclear whether the owner who started it is kept signed in. | Revoke every session except the starting owner's current one. Owners can still sign in. |
| A15 | Lockdown and recovery "alert every Owner and Admin". Decommission "people are emailed today". Invite "Resend". | There is no email and no outbound calls. | Alerts are in-app banners plus audit only (a limitation: nobody is told while signed out). Decommission copy drops "emailed". "Resend invite" becomes "New link", which revokes the old link and shows the new one once. |
| A16 | Master password strength meter counts character classes. | It overrates patterns like `Password1234!!`, and zxcvbn is not allowed. | Keep the design's meter with 14+ characters and 80 bits. Add a small blocklist of obvious patterns (repeats, keyboard rows). Document that the estimate is rough. |

## B. Non-security questions (they change the build, not the safety)

| # | Question | Recommendation |
|---|---|---|
| B1 | Health screen says "PostgreSQL 16 · replication lag", "Version · Latest", "1 of 2 connectors". | Show SQLite facts. Drop "Latest", since checking for updates would be an outbound call. Read tunnel health from cloudflared's **loopback** metrics endpoint (`127.0.0.1`). OK to make that one local call? |
| B2 | Management on a separate listener. WebAuthn can't use an IP address as its relying party. | Public listener `127.0.0.1:8080` behind the tunnel. Management listener on the WireGuard IP with its own hostname (for example `mgmt.vault.example`) and TLS cert files you provide. The RP ID is the parent domain, so the same passkeys work on both. Each listener has its own session (sign in again on mgmt). The top-bar Member/Management switch becomes a link between the two origins. |
| B3 | Cloudflare Access signing keys rotate. Fetching them is an outbound call. | The app reads keys from a local JWKS file and reloads it when it changes. A systemd timer with `curl` refreshes that file (ops script, not the app). |
| B4 | Invite "Folder access preset" (Finance team, IT team). | Folders can't be shared without the folder owner wrapping the key. A preset becomes "share requests" that folder owners see and approve, with fingerprint check. Or drop presets in v1 (my lean). |
| B5 | Org-specific copy (Umoja Logistics, `@umoja.rw`, Kigali time). | Org name, email domain, host, timezone and network labels (CIDR → name) come from config. |
| B6 | "Restore a backup" approval. | Approval in the UI produces a signed, one-time restore token. The restore itself runs with `steelpass restore` on the server with the service stopped. |
| B7 | Per-user "recovery info" at setup (account ID plus recovery code). | The private key is wrapped a second time under a key derived from a random recovery code (about 128 bits, shown once). This is standard practice and needs no new primitive. Confirm you want it. |
| B8 | Fonts | Self-host Inter and JetBrains Mono (both OFL), as subset woff2 files of about 150 KB together. The alternative is system fonts only. |
| B9 | Org bootstrap (first owners) isn't in the design. | `steelpass bootstrap` on the server prints two single-use owner invite links. The org isn't usable until both owners finish setup. |

## C. Dependencies I'm asking to add

**Go (direct, target < 10):**
1. `modernc.org/sqlite`: required by the brief
2. `github.com/go-webauthn/webauthn`: required by the brief
3. `filippo.io/age`: required by the brief
4. `github.com/golang-jwt/jwt/v5`: Cloudflare Access JWT checks (go-webauthn already pulls it in)
5. `golang.org/x/crypto`: only if needed. Ed25519, SHA-256 and HKDF are in the stdlib.

**Browser (bundled):**
6. `libsodium-wrappers-sumo`: the **sumo** build is required because the standard build has no `crypto_pwhash` (Argon2id). It adds about 1 MB to the bundle.
7. Shamir secret sharing, combined in the browser (shares are "typed on this device, never sent"). Options:
   - **`shamir-secret-sharing` by Privy (recommended):** TypeScript, no dependencies, audited by Cure53 and Zellic
   - `hashicorp/vault/shamir`, vendored as one file: widely used, but Go, so shares would reach the server
   - `corvus-ch/shamir`: small Go port, less reviewed
8. EFF large wordlist (7,776 words, CC BY 3.0, with attribution)

**Dev and CI only:**
9. `typescript`, `esbuild`: compile and bundle
10. `@playwright/test`: end-to-end tests. Chromium's virtual authenticator handles passkeys.
11. `staticcheck`, `gosec`, `govulncheck`, pinned in CI

Web unit tests use `node --test` on esbuild output, with no test framework.

**Local setup:** Go isn't installed on this Mac (`go: command not found`). Node 25 and npm 11 are. Phase 3 needs Go. Install it with `brew install go`, or tell me which version to pin.

---

## D. Phase plan

**Phase 2: threat model and protocol (docs only).**
- `docs/threat-model.md` (one page): assets, attackers (outsider, stolen laptop, malicious member, malicious admin, compromised server or DB dump, malicious Cloudflare, lost owner), trust boundaries, and a table of what each layer stops and doesn't stop (Cloudflare Access, WireGuard, passkeys, app authz, client crypto, audit chain).
- `docs/protocol.md`:
  - Key hierarchy: user X25519 box key and Ed25519 signing key; wrapped under Argon2id(MP) and under the recovery code; folder keys per version; `crypto_box_seal` wraps.
  - Directory: owners' Ed25519 keys are the trust root. The invite link carries the root fingerprint, so a new user pins it before trusting the server. Each directory entry is signed by an owner.
  - Exact byte formats and AD layout (`"sp1" ‖ folderId ‖ entryId ‖ keyVersion ‖ part`).
  - Flows: bootstrap, invite and signup, sign-in, unlock, create and edit entry, share, revoke and rotate (owner-initiated and pending-after-removal), master password change, Argon2 parameter upgrade, step-up, approvals, recovery setup, drill and use, lockdown, transfer.
  - SQLite schema.
  - Audit event list mapped to every design screen.

**Phase 3: backend skeleton.**
- Config, DB and migrations, the two listeners, Cloudflare Access middleware (JWKS from file), WebAuthn register and login with UV required and a 2-passkey minimum, sessions (hashed tokens, idle and absolute limits, revocation), step-up, invites (single-use, expiring, hashed), role middleware on every route, approvals engine (different owner, fresh passkey, 24 h expiry), lockdown, hash-chained audit log with `audit verify` and `audit export`.
- Go tests for authz, approvals, lockdown and expiry.

**Phase 4: client crypto and generator.**
- `web/src/crypto` covers keygen, wrapping, entry encrypt and decrypt, seal, rotate, directory signature checks, fingerprints, and memzero helpers.
- `web/src/generator` covers random mode with rejection sampling and the required-set retry, passphrase mode, and entropy.
- Tests: tampered ciphertext, wrong key, swapped entry or folder IDs, wrong key version, charset and length always hold, required sets always present, a chi-squared bias test, and passphrase words come only from the list.
- Integration tests (Node against a running server): no wrapped key means no decryption; after revocation the removed user can't decrypt new data; rotation re-encrypts every entry.

**Phase 5: frontend, route by route,** in the order of your brief. Tokens and CSS are copied from the spec. The copy deck goes into `copy.ts`. Each route is checked against the prototype in a browser side by side, with deviations logged in `docs/decisions.md`. Playwright covers the main flows.

**Phase 6: hardening and ops.**
- CSP and headers, rate limits and progressive lockout, `backup` (age to a configured recipient) and `restore-test` (restore into a temp dir and verify the audit chain and integrity check).
- systemd unit with `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `CapabilityBoundingSet=` and similar, a `steelpass` user, `StateDirectory` at mode 0700.
- cloudflared example config, CI workflow, README with deployment steps.
- Final list of known limitations and what a reviewer should check first.

## E. Security assumptions so far (to be expanded in phase 2)

- The browser and device running the client are not compromised. Client-side crypto can't protect against malware or a malicious extension on an unlocked device.
- The server delivers the JS bundle. **A compromised server could serve malicious JS that steals the master password.** That is the main limit of any web-based zero-knowledge vault. Mitigations: CSP, Subresource Integrity on the single bundle, and documenting the bundle hash. No full fix without a native client or extension, which are out of scope.
- Cloudflare terminates TLS and could see traffic. It can't read secrets, because they are encrypted before they leave the device.
- Fingerprint checks at share time only help if people actually compare them out of band.
