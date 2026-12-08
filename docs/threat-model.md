# SteelPass threat model

## Assets

1. **Entry contents:** title, username, URL, password, notes. *Crown jewels.*
2. **User private keys** (X25519 box key and Ed25519 signing key) and the master password and recovery code that unlock them.
3. **Folder keys** (every version).
4. **Organization control:** owner and admin roles, the directory root, recovery key shares, lockdown and policy.
5. **Integrity of metadata:** who can see which folder, the user directory, the audit log.
6. **Availability:** the database and its backups.

## Attackers

| Attacker | Can do | Goal |
|---|---|---|
| Internet outsider | Reach the public hostname | Anything |
| Phisher or credential thief | Trick users, steal laptops | Sign in as someone |
| Malicious member | Valid account, folder memberships | Read others' folders, keep access after removal |
| Malicious or compromised admin | Management rights | Read secrets, take over org |
| Single malicious owner | Owner rights | Act without the other owner |
| Compromised server or DB thief | Read or modify DB, backups, logs; change API responses | Read secrets, swap keys, hide actions |
| Malicious server code (serves altered JS) | Everything above plus run code in users' browsers | Steal master passwords |
| Cloudflare (or a breach there) | See TLS-terminated traffic, forge headers | Read or alter traffic |
| Malware on an unlocked user device | Anything the user can do | Everything that user can see |

## Trust boundaries

1. Browser ⇄ Cloudflare edge (TLS, Access login, optional mTLS device cert).
2. Cloudflare ⇄ `cloudflared` ⇄ app on `127.0.0.1` (JWT checked on every request).
3. WireGuard peer ⇄ management listener (IP allowlist, TLS).
4. App ⇄ SQLite file and backup files (the OS user `steelpass`, mode 0600).
5. **Device memory ⇄ everything else.** Plaintext exists only inside the unlocked client.

## What each layer stops and what it doesn't

| Layer | Stops | Does not stop |
|---|---|---|
| Cloudflare Access + Tunnel | Anonymous internet traffic and scanning; unenrolled devices (mTLS); the app port is never exposed | A valid user doing bad things; Cloudflare itself; a stolen enrolled device |
| JWT check in the app | Requests that bypass Cloudflare (a local process, a misrouted tunnel) | Anything Cloudflare signs |
| WireGuard + allowlist | Management API from anywhere except VPN peers | A compromised VPN peer; an admin misusing their rights |
| Passkeys (UV required, 2 minimum) | Password phishing, credential stuffing, replay; a lost single key locking someone out | Malware on an unlocked device; a stolen device together with its PIN or biometric |
| App authorization (server-side roles, folder roles, four-eyes, lockdown) | Members reading folders they aren't in; admins doing owner things; one owner acting alone on sensitive actions | A compromised server; nothing here protects *secrets*, only metadata and control |
| Client-side crypto | Server, DB, backup, admin and owner reading secrets; DB thieves; swapping entries between folders (AD binding); the server substituting keys, via the signed directory and signed key wraps | **Malicious JS served by the server**; malware on the device; a removed user who already copied data; rollback of an entry to an older version |
| Argon2id + 80-bit master password rule | Offline guessing of the wrapped private key after a DB leak | Weak passwords that slip past the estimate |
| Hash-chained audit log | Silent edits or deletions in the middle of the log, *once a head hash is held outside the server* | Truncating the newest events, or rewriting the whole chain, by someone with root before any export |
| age-encrypted backups | Reading backups without the offline age identity | Losing the age identity (no backup restore at all) |

## Accepted residual risks (v1)

- **Served-code risk:** a compromised server can deliver JS that captures master passwords as they're typed. Mitigations: tight CSP, one bundle with a published hash, and reproducible builds. A full fix needs a native client, which is out of scope.
- Client-reported events (unlock, failed unlock) can be suppressed by a modified client. Secret fetches (reveal and copy) are logged server-side.
- In-app alerts only: during a lockdown or recovery, people who are signed out aren't notified.
- Fingerprint verification only protects people who actually compare fingerprints.
- Revocation can't take back what a removed user already saw or copied.
- The server can roll back an entry, or hide a directory removal, without detection.
