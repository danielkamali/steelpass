# Linux smoke test

Installs SteelPass on a throwaway Ubuntu VM the way the main README says, with the shipped systemd units unchanged, and checks that it works and that the protections hold.

```bash
brew install lima      # once
make linux-smoke
```

The first run creates a Lima VM named `steelpass-smoke`, which downloads about 1 GB. Later runs reuse it. The VM is stopped at the end. To remove it, run `limactl delete steelpass-smoke`.

CI runs the same checks on every push (the `linux-smoke` job). There the GitHub runner is the throwaway machine, and it is x86-64, so CI covers the amd64 build and the Mac covers arm64.

**Never run `smoke.sh` on a real server.** It creates a `steelpass` user, a dummy `wg0`, a stand-in `wg-quick@` unit and a self-signed certificate, and it overwrites `/etc/steelpass/config.json`. It refuses to run unless `/etc/steelpass-smoke-vm` exists, a file that `run.sh` creates only in the VM it makes.

## What it checks

| Area | Check |
|---|---|
| systemd | The service starts under the shipped sandbox, including `MemoryDenyWriteExecute` and the system-call filter. Prints the `systemd-analyze security` score. |
| Cloudflare Access | Requests with no token and with a wrong-audience token are refused. A valid RS256 token is accepted. The token is signed with a throwaway key by `spjwt`. |
| Exposure | The public port answers only on loopback. The page carries the CSP. |
| Management | TLS 1.3 works from an allowlisted address; TLS 1.2 is refused. |
| Network | The unit's `IPAddressDeny`/`IPAddressAllow` rules block outbound connections. |
| Files | Data files are mode 0600. The journal contains no Access tokens. |
| Operations | Bootstrap, backup (age post-quantum key), restore test and audit-chain verification all work. |
| Load | 50 people: a morning rush from one office IP and from separate IPs, then 30 s of sustained use (`TestLoad`). |

## What it doesn't cover

- **WireGuard and Cloudflare are stand-ins.** The real tunnel, Access policy and device certificates need your own setup.
- **No real passkeys.** The browser tests use Chromium's virtual authenticator.

## Files

- `prepare.sh`: builds for Linux and makes the throwaway keys and config. Used by `run.sh` and by CI.
- `run.sh`: runs on the Mac and drives the Lima VM.
- `smoke.sh`: runs as root inside the VM.
- `spjwt/`: a standard-library-only Access token stand-in. It is its own Go module, so it isn't part of the SteelPass build.
