# Security Policy

Douse inspects untrusted package tarballs and decides whether npm may install them, so a flaw in Douse can let a malicious package through or break installs. Please report vulnerabilities in Douse itself privately.

## Supported Versions

| Version | Supported |
|---|---|
| `v1.2.x` (`main`) | Yes |
| `v1.1.x` (published as `capgate`) | Security fixes only until `v1.2.0` is released |
| `< v1.1.0` | No |

## Reporting a Vulnerability

**Please do not open a public issue or pull request for a security vulnerability.**

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**, or use the [private reporting form](https://github.com/akhilkinnera01/douse/security/advisories/new) directly. Only you and the maintainer can see the report.

### What to Include

To help us reproduce and patch the issue quickly, please include:

1. **Affected version & environment:** The release you used (for example `v1.2.0`) or the commit you built from, the output of `douse version`, OS/architecture, Node.js and npm versions, and relevant CLI flags or policy file.
2. **Impact class:** For example, archive/path traversal, zip-bomb/memory DoS, SSRF bypass, packument rewriting bypass, audit-chain forgery, or a concrete static-analysis evasion against an explicit documented control.
3. **Minimal reproduction:** A harmless synthetic `.tgz`, lockfile, or Go test demonstrating the behavior (please **do not** attach active live malware payloads).

### Response Expectations

Douse has a single maintainer, so these are targets rather than guarantees:

- **Acknowledgement:** Within 3 business days.
- **Triage & fix plan:** Within 7 business days for confirmed vulnerabilities.
- **Coordinated disclosure:** We prefer to publish a patched release and advisory together once a regression test and fix are verified.

## Security Boundaries and Scope

Before submitting a report, please review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), which defines Douse's exact security guarantees and non-goals:

- **In scope:** Proxy bypasses (tarball URL rewrite escapes, SSRF/DNS rebinding, SRI verification skips, warm-cache auth leaks), archive parser crashes or resource exhaustion (zip bombs, token/memory DoS), audit hash-chain verification bypasses, approval/blocklist/OSV `MAL-*` enforcement bugs, and evasions of explicitly claimed static loader or capability rules.
- **Out of scope / known static-analysis ceiling:** Douse is a static admission gate, not a runtime sandbox or symbolic JavaScript VM. Arbitrary runtime-only or virtualized payloads that stay below static thresholds without touching documented loader/capability primitives are known limitations documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). We still welcome well-scoped evasion probes as hardening proposals.
- **False positives on benign npm packages:** Please use the public **False Positive Quarantine** issue template rather than a private security advisory.
