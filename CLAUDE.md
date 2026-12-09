# SteelPass

Self-hosted, zero-knowledge password vault for one small organization (up to ~50 people).
Priorities, in order: **security, minimal footprint, simplicity**. When they conflict, security wins, then simplicity beats features.

The UI design is `design/prototype.html` (a clickable prototype; its `#spec` route is the handoff spec: tokens, components, routes, data shapes, dialogs, copy deck, responsive rules). The UI must match it: same routes, layout, tokens, copy and states. Agreed deviations are listed in `docs/decisions.md`. If the design and a security rule here conflict, **stop and ask the user**.

## Process

Work in phases and stop for the user's review after each one. Current phase and open questions: `docs/plan.md`.

1. Plan and this file
2. Threat model (`docs/threat-model.md`, one page) and data model plus crypto protocol spec (`docs/protocol.md`). No code.
3. Backend skeleton: WebAuthn, sessions, invites, role middleware, approvals, audit log, Cloudflare Access JWT, lockdown
4. Client crypto module and password generator as isolated, tested packages
5. Frontend, route by route: sign-in/setup/unlock → vault and entries → generator → folders and sharing → security and activity → management → owner area. Compare to the prototype as you go; list every deviation.
6. Hardening and ops: headers, rate limits, backup/restore, systemd unit, cloudflared example, README

## Rules for every session

- **Ask the user before adding any dependency, feature or network call.** This includes dev dependencies and CI tools. The approved list is in `docs/decisions.md`.
- Never invent cryptographic primitives or protocols. Only libsodium (browser) / `golang.org/x/crypto` and Go stdlib crypto (server), WebAuthn via `github.com/go-webauthn/webauthn`, backups via `filippo.io/age`, Shamir via the library chosen in `docs/decisions.md`.
- Never weaken a security property to make the UI easier. Ask instead.
- Flag every security assumption and anything you are unsure about (in the reply and in `docs/decisions.md`).
- Boring, well-reviewed code over clever code. Short files, clear names, comments only where the reason is not obvious.
- No telemetry, analytics, CDNs, third-party scripts, or web fonts from the internet. The app makes **no outbound network calls**.
- At the end of the project: list known limitations and what an external reviewer should check first.

## Security invariants (never break these)

- **Zero knowledge.** The server stores only ciphertext and public metadata. No server code path, admin, or owner can read an entry's contents. Admins and owners have no special decryption ability.
- Master password never leaves the device. It only unlocks the user's private keys locally (Argon2id via `crypto_pwhash`, parameters stored per user so they can be raised).
- Sign-in is WebAuthn only (user verification required). At least two passkeys per user, enforced server-side.
- Folder key: random 256-bit. Entries: XChaCha20-Poly1305 IETF with a fresh random nonce per encryption and entry ID + folder ID + key version bound as associated data.
- Sharing: folder key wrapped per member with `crypto_box_seal`; one wrapped key per (folder, user, key version).
- Revocation / user removal: new folder key, re-encrypt every entry, re-wrap for remaining members. Only a client that holds the folder key can do this; the server enforces access immediately and blocks writes until rotation is done. A removed user may already have seen old data; say so in docs and UI.
- Public keys come from the owner-signed user directory and are verified client-side; fingerprints are shown at share time.
- Secrets never appear in logs, error messages, URLs, query strings, localStorage, sessionStorage or IndexedDB. Decrypted data lives in memory only and is wiped (`sodium.memzero`) on lock. Auto-lock on inactivity. Clipboard cleared after the policy time (default 30 s).
- Roles (member, admin, owner) are enforced on the server for every endpoint. Hiding UI is never the control.
- Four-eyes: sensitive actions create a request that a **different** owner approves with a fresh passkey check. Requests expire (24 h). Nobody approves their own request.
- Recovery restores organization control only. It can never decrypt a vault.
- Lockdown is enforced server-side: all sessions revoked, all sign-ins blocked except owners, until an owner lifts it.
- Sessions: 256-bit random tokens, stored hashed; cookies `HttpOnly; Secure; SameSite=Strict`; absolute and idle limits from owner policy; server-side revocation. Sensitive actions need a recent passkey check.
- Every request must carry a valid `Cf-Access-Jwt-Assertion` (signature, `aud`, `iss`, `exp`); reject otherwise. App binds to localhost only (public listener). Management API on its own listener restricted by an IP allowlist (WireGuard).
- Audit log is append-only and hash-chained; every action in the design's audit and activity screens is logged.
- SQLite: prepared statements only, `foreign_keys=ON`, WAL, file mode 0600, run as a dedicated unprivileged user.
- Generator: client-side only, `crypto.getRandomValues` / libsodium with rejection sampling (no modulo bias, never `Math.random`). Nothing generated is sent anywhere until saved, and then only as ciphertext.
- Strict headers: CSP without inline scripts or styles, HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'`.

## Stack

- **Server:** Go, single static binary (`CGO_ENABLED=0`), stdlib `net/http` routing, frontend embedded with `go:embed`. SQLite via `modernc.org/sqlite` in WAL mode. Targets: < 30 MB RAM idle, binary < 20 MB, < 10 direct dependencies.
- **Client:** vanilla TypeScript bundled to one JS file, plain CSS using the design tokens as custom properties. No framework.
- **Config:** one JSON file (stdlib parser), path given by flag.

## Folder layout (planned)

```
cmd/steelpass/        main: serve, bootstrap, device-add, backup, restore-test, restore, audit-verify|export, destroy
internal/
  config/             config loading and validation
  db/                 SQLite open, pragmas, migrations, prepared statements
  cfaccess/           Cloudflare Access JWT validation (keys from a local file)
  auth/               WebAuthn ceremonies, sessions, step-up (recent passkey check)
  authz/              role and folder-permission middleware
  invites/  approvals/  lockdown/  audit/  directory/  vault/  devices/  recovery/  health/  backup/
  httpserver/         listeners, headers, rate limits, routing
web/
  src/crypto/         libsodium wrapper and all client crypto (isolated, tested)
  src/generator/      password generator (isolated, tested)
  src/ui/  src/routes/  copy.ts  tokens.css
  test/
e2e/                  browser tests
deploy/               systemd unit, cloudflared example, example config
docs/                 plan, threat model, protocol, decisions
design/               prototype.html (source of truth for UI)
```

## Commands

```
make web-deps     # npm ci in web/ (exact versions, install scripts off)
make build        # static binary at bin/steelpass (web bundle added in phase 5)
make test         # go test ./... + web typecheck + web unit tests
SP_LOAD=1 go test -count=1 -run '^TestLoad$' -v ./internal/app   # load test, 50 people (SP_LOAD_DURATION=30s)
make linux-smoke   # install + checks + load test in a throwaway Lima VM (deploy/smoke); never on a real server
make demo          # local demo: you as Owner and Member with your own passkeys (README, Development)
make e2e          # Node crypto e2e + Playwright browser tests (real WebAuthn via a virtual authenticator)
make lint         # gofmt, go vet, staticcheck, gosec, govulncheck (pinned versions)
bin/steelpass bootstrap    -config FILE -owner a@org -owner b@org
bin/steelpass serve        -config FILE
bin/steelpass audit-verify -config FILE
bin/steelpass audit-export -config FILE > audit.jsonl
bin/steelpass device-add   -config FILE -email owner@org -name NAME -cert client.pem   # founding owners only, before the org is ready
bin/steelpass backup       -config FILE
bin/steelpass restore-test -config FILE -identity KEYFILE [-backup NAME]
bin/steelpass restore      -config FILE -backup NAME -identity KEYFILE -token TOKEN   # service stopped
bin/steelpass destroy      -config FILE -confirm "ORG NAME"   # after an approved decommission and its 7-day hold; service stopped
```

Go is installed with Homebrew (`/opt/homebrew/bin/go`).

Local dev server (fake Access, real WebAuthn on localhost): `SP_E2E=browser SP_E2E_PORTS=8781,8782,8783 go test -count=1 -timeout 0 -run '^TestE2EServer$' -v ./internal/app`, then set a `dev_access=<email>` cookie on localhost and `POST http://localhost:8783/bootstrap {"Owners":[a,b]}` for invite tokens (open `/i#<token>`). Run `npm run build` in web/ first.

Frontend: inline `style=""` is blocked by CSP; use classes from `web/src/ui/app.css` (gaps are `gapN`; `g2/g3/g4/g6` are the design's grids). Dynamic sizes via `el.style` after render.

Conventions: handlers return errors (mapped in `internal/app/respond.go`); every state change and its audit event share one transaction; never use `a.DB` inside a `db.Tx` callback (one connection, it would deadlock).

All dependencies pinned and locked (`go.sum`, npm lockfile with exact versions, CI tool versions pinned).
