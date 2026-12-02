# Security Policy

Douse is a security gate designed to inspect untrusted package tarballs and enforce supply-chain admission policies before installation. We take vulnerabilities in Douse itself seriously and appreciate responsible disclosure.

## Supported Versions

| Version | Supported |
|---|---|
| `v1.2.x` (`main`) | Yes |
| `v1.1.x` | Security fixes only until `v1.2.0` is released |
| `< v1.1.0` | No |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Use GitHub's Private Vulnerability Reporting flow to report issues confidentially:

- **GitHub Security Advisories:** [Report a vulnerability](https://github.com/akhilkinnera01/douse/security/advisories/new)

### What to Include

To help us reproduce and patch the issue quickly, please include:

1. **Affected version & environment:** Output of `douse version`, OS/architecture, and relevant CLI flags or policy file.
2. **Impact class:** For example, archive/path traversal, zip-bomb/memory DoS, SSRF bypass, packument rewriting bypass, audit-chain forgery, or a concrete static-analysis evasion against an explicit documented control.
3. **Minimal reproduction:** A harmless synthetic `.tgz`, lockfile, or Go test demonstrating the behavior (please **do not** attach active live malware payloads).

### Response Expectations

- **Acknowledgement:** Within 3 business days.
- **Triage & fix plan:** Within 7 business days for confirmed vulnerabilities.
- **Coordinated disclosure:** We prefer to publish a patched release and advisory together once a regression test and fix are verified.

## Security Boundaries and Scope

Before submitting a report, please review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), which defines Douse's exact security guarantees and non-goals:

- **In scope:** Proxy bypasses (tarball URL rewrite escapes, SSRF/DNS rebinding, SRI verification skips, warm-cache auth leaks), archive parser crashes or resource exhaustion (zip bombs, token/memory DoS), audit hash-chain verification bypasses, approval/blocklist/OSV `MAL-*` enforcement bugs, and evasions of explicitly claimed static loader or capability rules.
- **Out of scope / known static-analysis ceiling:** Douse is a static admission gate, not a runtime sandbox or symbolic JavaScript VM. Arbitrary runtime-only or virtualized payloads that stay below static thresholds without touching documented loader/capability primitives are known limitations documented in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). We still welcome well-scoped evasion probes as hardening proposals.
- **False positives on benign npm packages:** Please use the public **False Positive Quarantine** issue template rather than a private security advisory.
