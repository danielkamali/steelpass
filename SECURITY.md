# Security policy

SteelPass is a password vault, so security reports get priority over everything else.

## Reporting a vulnerability

**Please don't open a public issue.** Report it privately through GitHub instead:

**[Report a vulnerability](https://github.com/danielkamali/steelpass/security/advisories/new)**, or go to the repository's **Security** tab and choose **Report a vulnerability**.

Only the maintainers see the report. Please include:

- What an attacker could do, and what they need first. For example, a signed-in member, an Admin, someone on the WireGuard network, or someone in control of the server.
- Steps to reproduce, or a proof of concept.
- The commit or version you tested.

We'll acknowledge the report, work on a fix with you in a private advisory, and credit you when it's published, unless you'd rather not be named. Please give us a reasonable time to fix it before you disclose it publicly.

## Supported versions

SteelPass hasn't had a release yet. Only the latest `main` gets security fixes.

## Scope

**In scope:** anything that breaks a promise in [docs/threat-model.md](docs/threat-model.md). The most important are:

- **Reading or changing passwords without access.** This includes the server or anyone who controls it. Zero knowledge is the core promise.
- **Getting around a role or a passkey check.** For example: reaching the admin console as a member, approving your own four-eyes request, revealing a password without a recent passkey check, or getting past lockdown.
- **Weaknesses in the client crypto or the protocol.** These live in `web/src/crypto/` and [docs/protocol.md](docs/protocol.md).
- **Rewriting the audit log** in a way the hash chain doesn't catch.
- **Secrets showing up somewhere they shouldn't:** in logs, URLs, browser storage, or the server's database as plaintext.
- **Weaknesses in backups, restore or recovery.**

**Out of scope:** the limits listed under "Known limitations" in [docs/security-review.md](docs/security-review.md). For example, a compromised server can serve JavaScript that captures master passwords. These are known and documented. Also out of scope are problems in Cloudflare, WireGuard or your own deployment, unless SteelPass's code or documentation causes them.

## Before you look

[docs/security-review.md](docs/security-review.md) says where a reviewer should start and lists what is known to be weak. [docs/threat-model.md](docs/threat-model.md) says what SteelPass protects against and what it doesn't.
