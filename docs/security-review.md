# Security review notes

For whoever reviews SteelPass before it holds real passwords. Read [threat-model.md](threat-model.md) and [protocol.md](protocol.md) first.

## Where to look first

1. **Client crypto, `web/src/crypto/`** (about 600 lines). This is the whole confidentiality story.
   - Associated data for entries (`entry.ts`): folder ID, entry ID, key version and part. Check nothing can be swapped or replayed across those.
   - Key bundle sealing (`keys.ts`): the AD binds the user ID and purpose; check the Argon2id parameters.
   - Wrap signing and checking (`folder.ts`): `openWrap` and `acceptableWrapper`. The rule for versions above 1 trusts the server's member roles.
   - Chain verification (`directory.ts`): the `verifyChain` rules, the recovery-key exception, and `resolveGenesis` for founding owners (the root 1 they signed themselves).
   - Invite binding (`invite.ts`): the MAC over the newcomer's keys with a key that travels only in the link fragment.
2. **Canonical encoding (`web/src/crypto/enc.ts`, `internal/enc/`).** Every signed or authenticated byte string goes through it. Check that no two labels collide, that the length prefixes hold, and that the Go and TypeScript encoders match (a shared test vector exists).
3. **Authorization in `internal/app/`:**
   - `auth_ctx.go` (the check order on every request), `share_handlers.go` (share, rotate, rotation-input), `vault_handlers.go` (secret release after a passkey check, user removal).
   - `owner_handlers.go`: four-eyes, including the self-approval check and approvals executing in the same transaction.
   - `auth_handlers.go`: action-bound passkey checks. A challenge is tied to the hash of the action and its parameters, and is single-use.
4. **Served-code risk.** A compromised server can serve JavaScript that captures master passwords. Check the CSP (`middleware.go`), Subresource Integrity in `web/scripts/build.mjs`, and that nothing loads from another origin. This is the main structural limit of the design.
5. **Cloudflare Access trust (`cfaccess/`, `middleware.go`).** The JWT is checked on every public request. `Cf-Connecting-IP` and the device-certificate header are trusted only because the listener is loopback-only and the JWT is valid. Check that the deployment really keeps the port private.
6. **Backups and restore (`internal/backup/`, `cmd/steelpass/backup.go`).** No decryption key on the server; the restore token is single-use and expires; the data directory lock prevents swapping the database under a running server.

## Known limitations

### Built in (by design or by the platform)

- **Served JavaScript.** See point 4 above. There is no fix without a native client or extension, both out of scope.
- **Strings can't be wiped.** Keys and byte buffers are zeroed on lock. Decrypted titles, passwords and the generator value are JavaScript strings, left to the garbage collector.
- **Unlock attempt limits run on the device only.** Someone holding the wrapped bundle can guess offline; Argon2id (256 MiB) and the 80-bit rule are the defense.
- **Revocation can't take back what was seen.** A removed person may have copied passwords before removal.
- **The server can roll back data.** It can serve an older valid ciphertext of an entry, or hide a directory change, without detection.
- **Viewer is enforced by the server, not by cryptography.** Viewers hold the folder key.
- **Rewriting the audit log** is only detectable against an export held elsewhere. Take exports.
- **Alerts are in-app only** (no email by design). People who aren't signed in learn about a lockdown when they next sign in.
- **Lockout can be abused.** Five bad sign-ins against someone's passkey ID lock that account for a while. Rate limits slow this down, but nothing prevents it.
- **Master-password strength** uses the design's character-class estimate plus a small blocklist, not a guessability model.
- **The management listener has no Cloudflare check** (decision P1). It relies on WireGuard, the allowlist, TLS, passkeys and sessions.
- **The CSP allows `'wasm-unsafe-eval'`** (decision D20). libsodium needs WebAssembly; JavaScript `eval` stays blocked.

### Recovery, transfer and decommission (phase 6b)

- **Recovery page is unauthenticated.** `/recover` exists only on the management listener, behind WireGuard and the allowlist, with a 15-minute notice anyone signed in can cancel and a rate limit. Someone on the management network holding two shares can add an Owner after the notice. Check `recovery_handlers.go`: the notice check, the single invite per request, and that root n+1 adds exactly one owner and clears the recovery key.
- **Custodians are trusted with paper.** Shares are typed on the custodian's device and never sent to the server, but a photographed share is a lost share. A drill proves two shares still work; it doesn't prove nobody copied them.
- **Recovery restores control, not data.** The new Owner can manage people and roles. Nobody gets back passwords in folders whose members are all gone.
- **No directory signing-key rotation in v1** (D42).
- **Decommission deletes backups on this server only.** Copies taken off the server are yours to destroy.

### Not verified here

- The systemd units haven't been run with `systemd-analyze security` on a real Linux host. The sandbox options are standard, but test them on your distribution (`MemoryDenyWriteExecute` with Go and SQLite, and the `SystemCallFilter` set).
- The Cloudflare device-certificate header name depends on your Managed Transform settings; it is a config value.
- Browsers other than Chromium: the browser tests use Chromium's virtual authenticator. Try Safari and Firefox with real passkeys before rollout.
- No load test. One SQLite connection is fine for about 50 people, but that hasn't been measured under concurrency.

## Dependency scan

`govulncheck` finds nothing our code calls. It reports GO-2026-5932 in `golang.org/x/crypto/openpgp`, which SteelPass doesn't import; the fix is only in an unreleased x/crypto build, so upgrade with the next release.

## Measured (2026-12-08, Apple Silicon, Go 1.27.4)

| Target | Result |
|---|---|
| Binary under 20 MB | 14.8 MB, frontend embedded (after 6b) |
| Idle memory under 30 MB | 13.5 MB RSS after start-up |
| Under 10 direct Go dependencies | 5 (sqlite, go-webauthn, golang-jwt, x/crypto, age) |
| No outbound calls | None in code except cloudflared's loopback metrics; systemd `IPAddressDeny=any` |
| Files mode 0600 | Database, WAL, lock, audit key, backups |
