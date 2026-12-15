<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.svg" />
    <img alt="Douse" src="assets/logo.svg" height="52" />
  </picture>
</p>

<h3 align="center">Verify what changes. Before it installs.</h3>

<p align="center">An open-source differential supply-chain security gate for npm packages.</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/Apache_2.0-27272A?style=flat" /></a>
  <a href="go.mod"><img alt="Go" src="https://img.shields.io/badge/Go-27272A?style=flat" /></a>
</p>

<p align="center"><strong>Public preview.</strong> CI tests npm 11 on Node 24 through <code>douse run</code>. The <a href="docs/BENCHMARKS.md">benchmarks</a> and the <a href="docs/THREAT_MODEL.md">threat model</a> describe what the current evidence does and does not show.</p>

```bash
douse run -- npm install
```

Douse (rhymes with *house*) is an open-source security gate that examines security-relevant changes between npm package releases, including updates to npm-distributed MCP servers. Before installation, it decides whether to allow the update, issue a warning, or quarantine it.

Updates that add no new capabilities do not wait out a multi-day cooldown. No opaque verdicts. Just inspectable local evidence, digest-bound approvals, and configurable trust decisions in a single zero-dependency Go binary.

<p align="center">
  <img alt="Douse terminal demo showing benign install, incident replay quarantine, and SHA-256 audit verification" src="assets/demo.gif" width="840" />
</p>

> Recorded from real runs of an earlier pre-release `douse v1.2.0` build (`douse run -- npm install zod@3.24.2`, `douse replay --flow-diff enforce` using synthetic incident reconstructions, and `douse audit --verify`). Flow diff `enforce` is opt-in: in `v1.2.0`'s default `shadow` mode, `douse replay` quarantines 15 of the 18 attack and evasion reconstructions (and serves the `@solana/web3.js`, `xrpl` and `postmark-mcp` flow-only mirrors on the fast lane until `--flow-diff enforce` is enabled). Reproducible VHS tape and 60–90s video script live in [`assets/demo/`](assets/demo/VIDEO_STORYBOARD.md).

## The problem

A package you trusted yesterday can become dangerous today.

Maintainer account compromises, hijacked CI publishing workflows, poisoned patch releases, and malicious dependency updates can introduce new behavior into otherwise legitimate software, even when the release carries valid provenance or waits out a cooldown window.

Existing security layers help, but each leaves a distinct gap:

- **Advisory databases** protect against *known* disclosures after a compromise is discovered and published.
- **Time-based cooldowns** delay legitimate bug fixes and emergency CVE patches while remaining blind to patient attackers.
- **Single-version static scanners** evaluate packages in isolation and struggle to distinguish legitimate capabilities from newly injected threats.

**Trust should depend on what changed, not just how long ago a package was published.**

## Why Douse?

Instead of flagging every package that legitimately uses `child_process` or `fetch`, Douse compares the requested release (`v_next`) against an eligible trusted predecessor (`v_prev`) before `npm` installs it:

- **Zero-delta updates** (bug fixes and clean CVE patches introducing no new security-relevant primitives) take the **fast lane** without a forced 72-hour cooldown once tarball integrity, OSV advisory checks, predecessor trust rules, and configured policy checks pass. Age still matters in three cases: a package with no local baseline and no older release public for at least 72 hours is judged as brand-new rather than by its changes; a newly added dependency with no release older than 72 hours is quarantined; and in `balanced`, a platform binary package recompiled in a release younger than 72 hours is quarantined unless `--allow-young-platform-binary` is set.
- Douse **quarantines** updates with **suspicious capability jumps** and reports exact `file:line` forensic evidence with a digest-bound approval command. Examples include newly introduced `postinstall` hooks, `binding.gyp` native builds, credential/env access coupled with network egress or execution, recognized download-and-execute patterns, obfuscation + execution, changed native/WASM binaries, or mutated bundled MCP tool instructions.

## Installation

Douse ships as a single static Go binary (`CGO_ENABLED=0`, zero third-party Go module dependencies).

### Prebuilt binaries (macOS, Linux, Windows)

From v1.2.0 on, each [GitHub release](https://github.com/akhilkinnera01/douse/releases) carries `install.sh` (Linux and macOS) and `install.ps1` (Windows) next to the archives, and `checksums.txt` lists the scripts too. The script downloads the archive for your system, checks it against `checksums.txt`, and puts `douse` in a directory you own (`~/.local/bin`, or `%LOCALAPPDATA%\Programs\douse\bin` on Windows), so it needs no root or administrator rights. Until the v1.2.0 release is published, use the source build below.

The commands for each system below download the script and `checksums.txt`, and run the script only if it matches. If the install directory is not on your `PATH` yet, `install.sh` prints the line to add to your shell's startup file; on Windows, `-AddToPath` adds it to your user `PATH`. Then open a new terminal and run `douse version`. To upgrade, run the same commands with the new version; to remove Douse, run the script again with `--uninstall` (`-Uninstall` on Windows). [docs/INSTALL.md](docs/INSTALL.md) covers each shell, signature checks, mirrors, troubleshooting and installing from the archive by hand. Homebrew and WinGet packages are planned and will be listed here once they install a published release.

**Linux (`amd64` / `arm64`):**

```bash
VERSION=1.2.0
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/install.sh"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
grep ' install.sh$' checksums.txt | sha256sum -c - && sh install.sh --version "v${VERSION}"
```

**macOS (Apple Silicon `arm64` / Intel `amd64`):**

```bash
VERSION=1.2.0
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/install.sh"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
grep ' install.sh$' checksums.txt | shasum -a 256 -c - && sh install.sh --version "v${VERSION}"
```

**Windows (`amd64`, PowerShell):**

```powershell
$Version = "1.2.0"
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/install.ps1" -OutFile install.ps1 -UseBasicParsing
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/checksums.txt" -OutFile checksums.txt -UseBasicParsing
$Hash = (Get-FileHash -Algorithm SHA256 install.ps1).Hash.ToLower()
if (Select-String -Path checksums.txt -Pattern "^$Hash  install\.ps1$" -Quiet) {
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version "v$Version" -AddToPath
} else { Write-Error "install.ps1 does not match checksums.txt, so it was not run" }
```

**Release signature (optional, needs [cosign](https://github.com/sigstore/cosign) v3):** the release workflow signs `checksums.txt` with keyless cosign. In the same shell as the Linux or macOS steps above, this checks that `checksums.txt` came from this repository's release workflow for that tag:

```bash
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt.sigstore.json"
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

### Install via npm (Node 18+)

Starting with `v1.2.1`, `@akhilkinnera/douse` bundles the verified GoReleaser binaries directly from the release workflow with no install scripts (`npm publish --provenance`). Until `1.2.1` is published on npm, install `v1.2.0` from the GitHub release scripts above.

```bash
npm install --global @akhilkinnera/douse@latest
douse version
```

### Build from source (Go 1.26)

```bash
git clone https://github.com/akhilkinnera01/douse.git
cd douse
make build
./bin/douse version
```

Or install directly with Go:

```bash
go install github.com/akhilkinnera01/douse/cmd/douse@v1.2.0
```

### Docker (non-root distroless container)

No prebuilt image is published; `make docker` builds `douse:local` from the Dockerfile.

```bash
make docker && docker compose up -d
```

> Upgrading from `capgate` (`capgate-data` Docker volume, `~/.capgate`, or renamed metrics/webhook headers)? See [Upgrading from capgate](CHANGELOG.md#upgrading-from-capgate).

## Quick start

Run `npm` or `npx` through an ephemeral local Douse proxy without touching `~/.npmrc`:

```bash
# Protect an npm install (starts an ephemeral loopback proxy and sets ignore-scripts=true by default)
douse run -- npm install zod

# Review every transitive dependency change in a branch or Dependabot/Renovate PR
douse lockdiff --base origin/main --compare-profile strict

# Run the built-in offline synthetic incident & benign replay suite
douse replay
```

> **Package-manager coverage & bypass caveats:** Live CI tests exercise `npm` 11.x (Node 24) through `douse run`, and release validation also covers `npx`. `douse run` also routes `pnpm` (`NPM_CONFIG_*` and `PNPM_CONFIG_*`), while Yarn 2 and later and Bun need `douse start` (`registry=http://127.0.0.1:4873/`); [docs/PACKAGE_MANAGERS.md](docs/PACKAGE_MANAGERS.md) lists what is tested for each package manager. `douse lockdiff`, `douse scan` and `douse explain` parse npm `package-lock.json` (v1/v2/v3) and `pnpm-lock.yaml` (`lockfileVersion: '9.0'`). Scoped `.npmrc` registry overrides (reported by `douse doctor`), direct `git+`/`https://` tarball URLs (flagged by `douse lockdiff`), and packages satisfied from a pre-populated package-manager cache or existing `node_modules` bypass a registry proxy; the `douse run` coverage line counts the last as `unobserved` (see [docs/CONFIGURATION.md](docs/CONFIGURATION.md#6-private-registries-package-manager-routing-reverse-proxies-and-webhooks)).

### Common developer workflows

| Developer goal | Command |
|---|---|
| Protect a normal npm installation | `douse run -- npm install` |
| Install a specific dependency | `douse run -- npm install zod` |
| Protect an ephemeral MCP server launch | `douse run -- npx -y @org/tool-mcp@latest` |
| Review a dependency update PR | `douse lockdiff --base origin/main` |
| Scan existing lockfile for disclosed malware/CVEs | `douse scan` |
| Understand why a package was blocked or warned | `douse explain --last` |
| Compare two local package tarballs offline | `douse diff old.tgz new.tgz` |
| Verify local configuration and proxy routing | `douse doctor` |
| Run built-in security demonstrations | `douse replay` |
| Verify the cryptographic audit hash chain | `douse audit --verify` |
| Start a persistent local or CI registry proxy | `douse start` |

See [docs/CLI.md](docs/CLI.md) for the complete command reference and [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for JSON policies, guardrail profiles, and memory limits.

## How it works

1. A developer or CI job requests a package through Douse's local registry proxy (`douse run` or `douse start`).
2. Douse streams and verifies the requested archive's SHA-512 integrity (spilling archives `> 1 MiB` to private disk temp files so concurrent downloads stay memory-bounded).
3. Douse locates an eligible trusted predecessor release (`v_prev`) using explicit cold-cache trust rules and aged continuity anchors.
4. Both releases are statically analyzed for security-relevant capabilities, lifecycle hooks, native/WASM binary digests, non-registry dependencies, and bundled MCP instructions.
5. Douse evaluates the capability delta (`ΔCap`), intra-file `DOWNLOAD_EXEC` flows, optional destination `flow_diff`, and OSV malware/CVE advisories.
6. The policy engine emits a deterministic admission decision.
7. Douse records the decision and supporting `file:line` evidence in its local content-addressed store and SHA-256 hash-chained `audit.jsonl`.

```mermaid
flowchart LR
    Dev["npm / pnpm / npx"] --> Proxy["Douse Proxy"]
    Proxy --> Fetch["Streaming Fetch & SRI Verify"]
    Fetch --> Diff["Capability, Binary, Flow & MCP Diff (v_prev → v_next)"]
    OSV["OSV Advisories"] --> Policy["Policy Engine"]
    Diff --> Policy
    Policy --> Allow["ALLOW / WARN / APPROVED → 200 OK"]
    Policy --> Block["QUARANTINE → 403 + Forensic Evidence"]
    Allow & Block --> Audit["SHA-256 Hash-Chained Audit Log"]
```

### Possible decisions

| Decision | HTTP / CLI outcome | Meaning |
|---|---|---|
| **Allow** (`ALLOW_FAST_LANE`) | `200 OK` | The release satisfies the configured admission policy with zero unexpected capability jump. |
| **Warn** (`ALLOW_WARN`) | `200 OK` | Installation is permitted, but notable non-coupled changes are logged and surfaced for review. |
| **Quarantine** (`QUARANTINE`) | `403 Forbidden` / exit `1` | The release is blocked pending inspection or digest-bound approval (`douse explain --last`). |
| **Approved** (`ALLOW_APPROVED`) | `200 OK` | An authorized operator explicitly approved the exact tarball SHA-512 (`douse approve`, or a reviewed project approval in `douse-approvals.json`). Does not override `blocked_packages` or active OSV `MAL-*` advisories. |

> **Important:** An `ALLOW` decision means the release satisfied the configured static policy relative to its predecessor. It is **not** proof that a package is completely free of malicious behavior. Pair Douse with `ignore-scripts`, lockfile pinning, and runtime isolation.

## Features

- **Differential release analysis (`ΔCap`):** Tracks 11 static capability classes (`ENV_ACCESS`, `SECRET_PATHS`, `NET_EGRESS`, `CODE_EXEC`, `INSTALL_HOOK`, `PHANTOM_GYP`, `OBFUSCATION`, `MCP_RUG_PULL`, `NATIVE_BINARY`, `DYNAMIC_REFLECTION`, `DOWNLOAD_EXEC`), coupled-file set diffs, and per-path native/WASM binary SHA-256 digests.
- **Local-first streaming inspection:** A single Go binary with **zero third-party Go module dependencies**.
  - Streaming packument parser with a pooled 32 KiB buffer that skips READMEs, descriptions, and dependency graphs while retaining version metadata.
  - 1 MiB hybrid spill-to-disk tarball staging.
  - Pooled gzip readers that detach input buffers and zero headers on release (regression-tested with Go `runtime.AddCleanup`).
  - Configurable Go soft heap limits (`--max-memory-mb` / `GOMEMLIMIT`).
- **Configurable admission policies:** Built-in `balanced`, `strict`, and `audit-only` profiles plus strict JSON policies (`--policy`), egress host allowlists, slopsquatting protection, optional OSV advisory checks (`--osv-fail-mode open` by default, or `closed` for CI), and experimental intra-file destination `flow_diff` (`off` | `shadow` | `warn` | `enforce`).
- **Explainable quarantines:** Exact `file:line` snippets, capability deltas, dependency-path attribution via `douse explain --last`, and deterministic Review IDs (`ds-<12hex>`).
- **Explicit predecessor trust & digest-bound approvals:** Cold-cache trust rules block rapid double-publish baseline laundering, and `douse approve` pins approvals to exact SHA-512 digests with optional TTLs and revocation. `douse approvals` records such approvals in a reviewed, checked-in file that workstations and CI jobs read from a trusted git revision, so that a pull request cannot approve its own dependencies.
- **Tamper-evident audit history:** Append-only SHA-256 hash-chained `audit.jsonl` verified with `douse audit --verify` (detects local edits/truncation; ship events via HMAC-signed `--audit-webhook` to protect against full-file rewrites by a compromised host).
- **PR lockfile review & scheduled monitoring:**
  - `douse lockdiff` reviews Git refs and emits GitHub PR Markdown comments, SARIF 2.1.0, and `--compare-profile` dry runs.
  - `douse scan` checks the lockfile in batch against OSV and local durable malware marks.
  - Strict CI exit codes: `0` clean, `1` finding, `2` operational error. `douse run` propagates a failing child exit code, exits `1` on quarantine, and exits `2` on unresolved inspection refusals.
- **Bundled MCP inspection:** Statically diffs `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `mcp.json`, and literal MCP tool schemas/annotations before `npx` runs.

## Comparison

Douse complements advisory scanners, hosted package firewalls, and package-manager cooldowns rather than replacing them:

| Tool | Primary approach | Local version-to-version diff | Cloud PR diff | Install-time enforcement | License |
|---|---|---|---|---|---|
| **Douse** | Local capability-delta analysis and install-time policy gate | **Yes** (core design) | No cloud backend (CI comments via `lockdiff`) | Yes (local proxy / wrapper) | Apache-2.0 |
| **Socket** (`socket` & `sfw`) | Cloud-backed behavioral analysis, threat intel, and package firewall | No (cloud backend) | **Yes** (PR diff alerts) | Yes (`sfw` / `socket npm`) | Source-available (`sfw-free`) / SaaS |
| **Aikido Safe Chain** | Install-time Aikido Intel malware blocking and package-age rules | Not documented | Not documented | Yes (package-manager wrapper) | AGPL-3.0-or-later / Commercial |
| **Datadog GuardDog** | Open-source static malicious-package scanner (Semgrep + YARA) | No (single-version scan) | No | No (CLI scanner) | Apache-2.0 |
| **OSV-Scanner** | Advisory-based vulnerability & `MAL-*` scanner | No (advisory lookup) | No | No (CLI/CI scanner) | Apache-2.0 |
| **Endor Labs** | Commercial enterprise supply-chain security & Package Firewall | No (SaaS backend) | Cloud PR risk/reachability diff | Yes (Enterprise Firewall) | Proprietary SaaS |
| **npm & pnpm native controls** | `--ignore-scripts` and release-age cooldowns (`min-release-age` / `minimumReleaseAge`) | No (publish timestamp only) | No | Yes (built into CLI) | Artistic-2.0 / MIT |

See the full 11-dimension, dated, and sourced comparison in [docs/COMPARISON.md](docs/COMPARISON.md).

## Benchmarks

The Analyzer 21 report covers standalone malware detection, decisions on 20 hand-picked benign upgrades and on 211 independently selected and labeled release pairs, install latency with cold and warm caches, peak memory, throughput and registry compatibility. It includes the full compatibility matrix, sample sizes, uncertainty and reproduction commands. Recall on genuine compromised upgrades is not measured yet.

[Benchmark report](docs/BENCHMARKS.md) · [Raw results](bench/results/)

![Standalone malware detections and benign upgrade quarantines](assets/charts/detection_effectiveness.svg)

## Limitations

Douse is a fast static admission gate. Runtime JavaScript sandboxing, antivirus protection, and symbolic execution fall outside its scope.

- **Static-analysis ceiling:** Heavily virtualized custom JS bytecode VMs, cross-file runtime-assembled destinations, or low-entropy decoders that never touch tracked capability or loader primitives can evade static inspection.
- **Capability reuse:** Changes inside a file that already holds the same capability bits can stay on the fast lane unless caught by `flow_diff` (`enforce` mode is opt-in) or egress host rules (`quarantine_new_egress_hosts`).
- **Runtime-synthesized MCP tools:** Douse statically diffs bundled markdown/JSON manifests and literal `server.tool(...)` / `registerTool(...)` definitions, not tool descriptions fetched dynamically at runtime.
- **OSV fail-open default:** `douse run` and `douse start` default to `--osv-fail-mode open` (recording `osv_status: unavailable` during an OSV outage while keeping previously recorded durable `MAL-*` marks blocked); pass `--osv-fail-mode closed` in CI if an OSV outage must fail the build.
- **Tamper-evident, not tamper-proof local logs:** `douse audit --verify` detects partial edits or truncation of `audit.jsonl`, not full-file replacement by a local attacker with write access to `--data-dir`; ship head hashes or events to an external sink (`--audit-webhook`) for tamper resistance.
- **Single-node local locking:** Local store locking (`flock` / `LockFileEx`) is safe across processes on one host, not across multi-replica pods sharing NFS/EFS.
- **Defense in depth:** Always pair Douse with `--ignore-scripts`, lockfile pinning (`npm ci`), egress controls, and human review of quarantines.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete threat model, trust boundaries, and residual risks.

## Documentation

| Document | Purpose |
|---|---|
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | Fresh `AnalyzerVersion = 21` evaluation, five generated charts, methodology, and raw measurements |
| [docs/CLI.md](docs/CLI.md) | Complete CLI subcommand, flag, default, and exit-code reference |
| [docs/PACKAGE_MANAGERS.md](docs/PACKAGE_MANAGERS.md) | Support matrix for npm, npx, pnpm, Yarn and Bun: tested installs, routing, and native lockfile review |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Guardrail profiles, JSON policy schema, memory limits, storage, and webhooks |
| [docs/COMPARISON.md](docs/COMPARISON.md) | Dated, sourced comparison against Socket, Aikido, GuardDog, OSV-Scanner, Endor Labs, and npm/pnpm |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Streaming archive pipeline, trust bootstrap, decision state machine, and scaling path |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Explicit attacker models, covered loader shapes, and non-goals |
| [docs/CI_RECIPES.md](docs/CI_RECIPES.md) | Copy-pasteable GitHub Actions workflows for `lockdiff`, `scan`, and `doctor` |
| [docs/pilot/README.md](docs/pilot/README.md) | Kit for piloting Douse on existing projects: protocol, CI checklist, templates, and a measurement script that writes redacted records |
| [docs/ORGANIZATION_ROLLOUT.md](docs/ORGANIZATION_ROLLOUT.md) | Proposed organization-wide policy ownership, staged rollout, pinning, and rollback, rehearsed in a sandbox and not yet piloted |
| [docs/FLOWDIFF.md](docs/FLOWDIFF.md) | Experimental destination flow-diff modes, tiers, and calibration gates |
| [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md) | Engineering failure → fix → proof narratives (`v0.2.0`–`v1.2.0`) |
| [docs/WHITEPAPER.md](docs/WHITEPAPER.md) | Historical `v0.8.0` technical report and formal `ΔCap⁺` model |
| [docs/research/VERIFICATION_HISTORY.md](docs/research/VERIFICATION_HISTORY.md) | Archived Phase 1 verification tables and `v0.4.0`–`v0.8.0` milestones |
| [docs/research/LABELED_RELEASE_PAIRS.md](docs/research/LABELED_RELEASE_PAIRS.md) | Pre-registered evaluation on labeled npm release pairs: false quarantine rates, reviewed quarantines and compromised upgrade evidence |
| [ROADMAP.md](ROADMAP.md) | Active engineering and public launch roadmap |
| [CHANGELOG.md](CHANGELOG.md) | Chronological release history (`v0.4.0`–`v1.2.0`) |
| **Architecture Decision Records** | [ADR-001](docs/adr/ADR-001-capability-delta-over-cooldowns.md) · [ADR-002](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md) · [ADR-003](docs/adr/ADR-003-static-lexer-over-sandbox.md) · [ADR-004](docs/adr/ADR-004-mcp-rugpull-defense.md) · [ADR-005](docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md) · [ADR-006](docs/adr/ADR-006-project-approvals.md) · [ADR-007](docs/adr/ADR-007-organization-policy.md) |

## Contributing

Contributions, false-positive reports, and evasion probes are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for local development, race/fuzz testing, and PR guidelines.

To report a security vulnerability in Douse itself, please follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

Everyone taking part in the project is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
