# Douse

**Differential supply-chain security gate for npm packages and MCP servers.**

Douse inspects npm package updates before installation by comparing the requested release against a trusted predecessor (`ΔCap`). Updates that add no new capabilities pass without waiting out multi-day cooldowns; updates that suddenly introduce credential reads, outbound network egress, install scripts, native binaries, obfuscated execution, or MCP tool-description rug-pulls are quarantined locally with inspectable evidence and SHA-512 approval workflows.

## Install

```bash
npm install --global @akhilkinnera/douse
douse version
```

Prefer a standalone binary without Node.js? Verified `install.sh` (Linux/macOS), `install.ps1` (Windows), SHA-256 checksums, keyless Sigstore signatures, and CycloneDX SBOMs are published on [GitHub Releases](https://github.com/akhilkinnera01/douse/releases).

## Quick start

```bash
# Protect an npm install with an ephemeral local proxy (sets ignore-scripts=true by default)
douse run -- npm install zod

# Protect an ephemeral MCP server launch through npx
douse run -- npx -y @org/tool-mcp@latest

# Review every transitive dependency change in a branch or PR (package-lock.json or pnpm-lock.yaml)
douse lockdiff --base origin/main --compare-profile strict

# Scan an existing lockfile against OSV advisories and local malware records
douse scan

# Inspect a quarantine verdict or verify the SHA-256 audit hash chain
douse explain --last
douse audit --verify
```

## Key capabilities

- **Capability-delta admission (`ΔCap`):** Diffs each new release against an eligible trusted predecessor across install hooks, secret/environment access, network egress, dynamic code execution, native binaries, and MCP/agent instructions.
- **Zero-dependency native Go engine:** Single compiled binary with bounded streaming tarball/packument inspection, OSV malware advisory checks, and hash-chained local audit logging.
- **Team & CI workflows:** Share expiring SHA-512 exceptions in git (`douse-approvals.json` via `--approvals-ref`), pin organization policy files by git revision and SHA-256 (`--policy-ref`, `--policy-sha256`), and emit SARIF 2.1.0 or PR Markdown reports.

## How this npm package is secured

- **No install scripts:** Installation runs zero `preinstall`, `install`, or `postinstall` hooks and performs no network downloads.
- **Exact release binaries:** Bundles the verified GoReleaser binaries from the matching GitHub Release tag (published with npm OIDC provenance via `release.yml`).
- **Pre-execution integrity check:** On every launch, `cli/douse.js` verifies the bundled platform binary's SHA-256 digest against `vendor/manifest.json` before executing it, forwards stop signals (`SIGINT`/`SIGTERM`), and cleans up its temporary executable directory on exit.

### Supported platforms

| OS | Architecture | Bundled binary |
| --- | --- | --- |
| Linux | `x64`, `arm64` | `linux-amd64`, `linux-arm64` |
| macOS | `x64`, `arm64` | `darwin-amd64`, `darwin-arm64` |
| Windows | `x64` (`arm64` via Windows emulation) | `windows-amd64` |

## Scope & documentation

CI verifies `douse run` with npm 11 on Node 24 across Linux, macOS, and Windows (including clean `npm ci` reinstalls, `npx`, mixed registries, and OSV outages). See the repository for full documentation:

- [CLI Reference](https://github.com/akhilkinnera01/douse/blob/main/docs/CLI.md)
- [Configuration & Policy Schema](https://github.com/akhilkinnera01/douse/blob/main/docs/CONFIGURATION.md)
- [Package Manager Support Matrix](https://github.com/akhilkinnera01/douse/blob/main/docs/PACKAGE_MANAGERS.md)
- [Threat Model & Static-Gate Boundaries](https://github.com/akhilkinnera01/douse/blob/main/docs/THREAT_MODEL.md)
- [Benchmarks & Evaluation Evidence](https://github.com/akhilkinnera01/douse/blob/main/docs/BENCHMARKS.md)
- [Security Policy (Private Vulnerability Reporting)](https://github.com/akhilkinnera01/douse/blob/main/SECURITY.md)

## License

Apache-2.0: see [LICENSE](https://github.com/akhilkinnera01/douse/blob/main/LICENSE) and [NOTICE](https://github.com/akhilkinnera01/douse/blob/main/NOTICE).
