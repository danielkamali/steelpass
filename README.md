# SteelPass

A self-hosted, zero-knowledge password vault for one small organization (up to about 50 people). One static Go binary with the web app embedded, SQLite on disk, no external services.

- Passwords are encrypted in the browser (libsodium) before they leave the device. The server, admins and owners can't read them.
- Sign-in is passkeys only (two per person). A master password, which never leaves the device, unlocks the vault locally.
- Sharing is per folder, with key fingerprints checked person to person. Removing someone rotates the folder key.
- Owners act in pairs: sensitive changes need a second owner's approval with a fresh passkey check.
- Every action lands in a hash-chained audit log.

Design and reasoning: [docs/threat-model.md](docs/threat-model.md), [docs/protocol.md](docs/protocol.md), [docs/decisions.md](docs/decisions.md). Limits and review notes: [docs/security-review.md](docs/security-review.md).

## How it is deployed

```
browser ──HTTPS──▶ Cloudflare Access (login, optional device certificate)
                      │  Cloudflare Tunnel
                      ▼
             cloudflared ──▶ 127.0.0.1:8080  SteelPass (member area)
WireGuard peer ──TLS──▶ 10.8.0.1:8443        SteelPass (management area)
```

- The member area is reachable only through Cloudflare Tunnel. SteelPass also checks the Cloudflare Access token on every request.
- The management area listens on the WireGuard address, accepts only addresses in `mgmt_allow`, and has its own sign-in.
- The app makes no outbound network calls; the systemd unit enforces that with `IPAddressDeny=any`.

## Requirements

- Linux with systemd, a dedicated `steelpass` user, and WireGuard for the management network.
- A Cloudflare account with Zero Trust (Access and Tunnel) and a domain on Cloudflare.
- A DNS name for the management area that resolves, inside WireGuard, to the server's WireGuard address. You also need a TLS certificate for it, from your internal CA or ACME DNS-01 run outside SteelPass.
- An [age](https://age-encryption.org) key pair for backups. Make it on an offline machine; only the public key goes on the server.

## Build

```
make web-deps   # npm ci (exact versions, install scripts off) + Playwright's Chromium for tests
make test       # Go tests, web type-check, web unit tests
make e2e        # crypto end-to-end + browser tests with real passkeys (virtual authenticator)
make lint       # gofmt, go vet, staticcheck, gosec, govulncheck, npm audit
make build      # web bundle, then the static binary at bin/steelpass
```

`web/dist/BUNDLE-SHA384.txt` holds the hashes of the shipped JavaScript and CSS, which are also in `index.html` as integrity attributes. Publish them so people can compare.

## Install

1. **User and folders**

   ```
   useradd --system --home /var/lib/steelpass --shell /usr/sbin/nologin steelpass
   install -d -o steelpass -g steelpass -m 0700 /var/lib/steelpass /var/backups/steelpass
   install -d -m 0755 /etc/steelpass
   install -m 0755 bin/steelpass /usr/local/bin/steelpass
   install -D -m 0755 deploy/steelpass-access-keys.sh /usr/local/libexec/steelpass-access-keys.sh
   ```

2. **Configuration.** Copy `deploy/config.example.json` to `/etc/steelpass/config.json` (mode 0640, group `steelpass`) and fill it in:
   - `public_host`, `mgmt_host`, `rp_id`: `rp_id` is the parent domain of both hosts, so the same passkeys work on both.
   - `public_listen` must be loopback; `mgmt_listen` is the WireGuard address; `mgmt_allow` lists the WireGuard peers.
   - `mgmt_tls_cert` and `mgmt_tls_key`: the management certificate, readable by `steelpass`.
   - `access.audience` and `access.issuer`: from your Access application.
   - `backup_recipient`: the post-quantum age public key (`age1pq1…`, from `age-keygen` 1.4 or later).
   - `networks`: labels for the audit log, by CIDR.

3. **Cloudflare.** Create a tunnel and an Access application; `deploy/cloudflared.yml` walks through it. For device enforcement, add an mTLS rule with your device CA and set `device_cert_header`.

4. **systemd.** Copy the units from `deploy/` to `/etc/systemd/system/`. Set your team URL in `steelpass-access-keys.service` and your WireGuard range in `steelpass.service`. Then:

   ```
   systemctl daemon-reload
   systemctl enable --now steelpass-access-keys.timer
   systemctl start steelpass-access-keys.service          # first key download
   systemctl enable --now steelpass.service steelpass-backup.timer
   ```

5. **Bootstrap the two founding owners**

   ```
   sudo -u steelpass steelpass bootstrap -config /etc/steelpass/config.json -owner a@example.org -owner b@example.org
   ```

   Hand each link over in person. For each founding owner:
   1. They open their link, set a master password and register their first passkey.
   2. If "Require enrolled device" is on, which is the default, you enroll their device on the server:

      ```
      sudo -u steelpass steelpass device-add -config /etc/steelpass/config.json -email a@example.org -name "Owner laptop" -platform macOS -cert owner-laptop.crt
      ```

   3. They register a backup passkey.
   4. The two owners compare key fingerprints on the "Finish setting up" screen and both sign the organization record.

   After that, everyone else joins by invite from Management → Users.

## Device certificates (optional)

A small offline CA is enough. Keep `ca.key` off the server.

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/CN=SteelPass devices"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout dev.key -out dev.csr -subj "/CN=Owner laptop"
openssl x509 -req -in dev.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out dev.crt -days 825
openssl pkcs12 -export -inkey dev.key -in dev.crt -out dev.p12   # import this on the device
openssl x509 -in dev.crt -noout -fingerprint -sha256              # register this fingerprint
```

Upload `ca.crt` to Cloudflare (Access → Service auth → mTLS). Admins register each device's fingerprint in Management → Devices.

## Operating it

| When | What |
|---|---|
| Daily (timer) | `steelpass-backup.timer` makes an age-encrypted snapshot in `/var/backups/steelpass`. Backups older than 30 days are pruned. Copy them off the server. |
| Monthly | Run a restore test with the offline key: `sudo -u steelpass steelpass restore-test -config /etc/steelpass/config.json -identity /media/usb/backup.key`. The result shows on Backups and health. |
| Monthly | Export the audit log (Management → Audit log → Export, or `steelpass audit-export`) and keep it off the server. Comparing exports is what makes rewriting the whole log detectable. |
| Weekly | Check Management → Dashboard → Needs attention. |
| Restore | An owner requests it on Backups and health; another owner approves and gets a one-time token. Then `systemctl stop steelpass`, run `steelpass restore -backup … -identity … -token …`, and `systemctl start steelpass`. The previous database is kept as `steelpass.db.pre-restore-…`. |
| Recovery setup | An Owner sets up 2-of-3 recovery on Management → Recovery and picks three custodians; another Owner approves. Each custodian opens Security in the member area, writes their 22 words on paper and confirms. Run a drill (Management → Recovery) twice a year. |
| Lost all Owners | On the WireGuard network, open `https://<management address>/recover`. Start recovery; after the 15-minute notice, two custodians type their shares, create the new Owner's invite and finish once that person has set up. Then set up recovery again. |
| Ownership transfer | Management → Transfer ownership. Another Owner approves; the Admin accepts within 48 hours. |
| Decommission | Management → Danger zone. Another Owner approves; any Owner can cancel during the 7-day hold. Then `systemctl stop steelpass` and `steelpass destroy -config /etc/steelpass/config.json -confirm "<org name>"`. Destroy the backups you copied elsewhere. |
| Emergency | Management → Emergency lockdown ends every other session and blocks non-owner sign-ins until an owner lifts it. |
| Upgrade | Replace the binary, `systemctl restart steelpass`. Take a backup first. |

## Development

A local server with real WebAuthn on `localhost` and a stand-in for Cloudflare Access lives in a test file, so it can't reach the production binary. See [CLAUDE.md](CLAUDE.md) for the command.

### Try it yourself: `make demo`

You sign in as an Owner and as a Member, with your own passkeys (Touch ID).

```bash
make demo
```

It prints three steps with links:

1. **You as a founding Owner**, in your usual Chrome profile. Open the link, set a master password, and register two passkeys: Touch ID (iCloud Keychain) plus a second one. The second can be the other store Chrome offers, a security key or your phone. The other founding Owner, Diane, runs in the background with a simulated passkey.
2. **Sign the organization record.** Diane has already signed. In real life the two Owners compare fingerprints in person first.
3. **You as a Member**, in a second Chrome profile (profile icon → Add), so the two logins stay apart. Diane invites you, and the link opens your invite.

Afterwards, both sign in at `http://localhost:8781/signin` with Touch ID and their master password. Only the Owner gets "Open admin console" (`http://localhost:8782/admin`).

Some limits:

- **Data lasts until Ctrl+C.** Each run starts with a new, empty organization. The passkeys you made stay in your Keychain; delete the `localhost` ones in System Settings → Passwords when you're done.
- **A phone may refuse `localhost`** as a passkey site. In production the vault has a real domain, and phones work.
- **The `/as?email=…` links** set a cookie that stands in for the Cloudflare Access login. They exist only in this test server.

## Licenses

SteelPass uses:
- libsodium.js (ISC), go-webauthn (BSD-3), golang-jwt (MIT), modernc.org/sqlite (BSD-3), age (BSD-3);
- the EFF Large Wordlist (CC BY 3.0, Electronic Frontier Foundation);
- the Inter and JetBrains Mono fonts (SIL OFL 1.1).
