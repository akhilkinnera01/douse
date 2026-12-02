<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.svg" />
    <img alt="Douse" src="assets/logo.svg" height="52" />
  </picture>
</p>

### Verify what changes. Before it installs.

**Open-source differential supply-chain security.**

Douse (rhymes with *house*) is an open-source security gate that examines security-relevant changes between npm package releases — including npm-distributed MCP servers — and decides whether an update should be allowed, warned about, or quarantined before installation.

No mandatory multi-day waiting period for every update. No opaque verdicts. Just inspectable local evidence, digest-bound approvals, and configurable trust decisions in a single zero-dependency Go binary.

```bash
douse run -- npm install
```

Try the built-in offline proxy replay right after installing (`douse replay --flow-diff enforce`):

```text
$ douse replay --flow-diff enforce
# douse Real-Proxy Incident & Benign Replay Report

- Profile: balanced | Cases: 16 | Errors: 0 | All Passed: true
- Historical Incident Recall: 10/10 (100.0%) [synthetic reconstructions]
- Benign Control Pass Rate: 6/6 allowed (0.00% FPR incl. errors) | Warm CAS Hits: 6/6
- Audit Hash Chain: valid=true (22 chained events)

incident-ua-parser-js-2021     ua-parser-js 0.7.28 -> 0.7.29         HTTP 403  QUARANTINE       PASS
incident-mcp-skill-rugpull     @mcp/filesystem-helper 1.2.0 -> 1.2.1 HTTP 403  QUARANTINE       PASS
flow-solana-web3js-1.95.7      @solana/web3.js-mirror 1.95.5 -> .7   HTTP 403  QUARANTINE       PASS
flow-postmark-mcp-1.0.16       postmark-mcp-mirror 1.0.15 -> 1.0.16  HTTP 403  QUARANTINE       PASS
benign-lodash-patch            lodash 4.17.20 -> 4.17.21             HTTP 200  ALLOW_FAST_LANE  PASS
benign-axios-aged-continuity   axios 1.7.8 -> 1.7.9                  HTTP 200  ALLOW_FAST_LANE  PASS
```

---

## The problem

A package you trusted yesterday can become dangerous today.

Maintainer account compromises, hijacked CI publishing workflows, poisoned patch releases, and malicious dependency updates can introduce new behavior into otherwise legitimate software — even when the release carries valid provenance or waits out a cooldown window.

Existing security layers help, but each leaves a distinct gap:

- **Advisory databases** protect against *known* disclosures after a compromise is discovered and published.
- **Time-based cooldowns** delay legitimate bug fixes and emergency CVE patches while remaining blind to patient attackers.
- **Single-version static scanners** evaluate packages in isolation and struggle to distinguish legitimate capabilities from newly injected threats.

**Trust should depend on what changed, not just how long ago a package was published.**

---

## Why Douse?

Instead of flagging every package that legitimately uses `child_process` or `fetch`, Douse compares the requested release (`v_next`) against an eligible trusted predecessor (`v_prev`) before `npm` installs it:

- **Zero-delta updates** (bug fixes and clean CVE patches introducing no new security-relevant primitives) take the **fast lane** without a forced 72-hour cooldown once tarball integrity, OSV advisory checks, predecessor trust rules, and configured policy checks pass.
- **Suspicious capability jumps** — such as newly introduced `postinstall` hooks, `binding.gyp` native builds, credential/env access coupled with network egress or execution, recognized download-and-execute patterns, obfuscation + execution, changed native/WASM binaries, or mutated bundled MCP tool instructions — are **quarantined** with exact `file:line` forensic evidence and a digest-bound approval command.

---

## Installation

Douse ships as a single static Go binary (`CGO_ENABLED=0`, zero third-party Go module dependencies).

### Prebuilt binaries (macOS, Linux, Windows)

Download the archive for your platform and verify `checksums.txt` from [GitHub Releases](https://github.com/akhilkinnera01/douse/releases) once the v1.2.0 Douse release is published. Until then, use the source build below:

**Linux (`amd64` / `arm64`):**
```bash
VERSION=1.2.0
ARCH=amd64 # or arm64
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/douse_${VERSION}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
sha256sum --ignore-missing -c checksums.txt
tar -xzf "douse_${VERSION}_linux_${ARCH}.tar.gz" douse
```

**macOS (Apple Silicon `arm64` / Intel `amd64`):**
```bash
VERSION=1.2.0
ARCH=arm64 # or amd64
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/douse_${VERSION}_darwin_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
grep "douse_${VERSION}_darwin_${ARCH}.tar.gz" checksums.txt | shasum -a 256 -c -
tar -xzf "douse_${VERSION}_darwin_${ARCH}.tar.gz" douse
```

**Windows (`amd64`, PowerShell):**
```powershell
$Version = "1.2.0"
$Archive = "douse_${Version}_windows_amd64.zip"
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/$Archive" -OutFile $Archive
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/checksums.txt" -OutFile checksums.txt
$Expected = (Select-String -Path checksums.txt -Pattern "\s$([regex]::Escape($Archive))$").Line.Split()[0].ToLower()
$Actual = (Get-FileHash -Algorithm SHA256 $Archive).Hash.ToLower()
if ($Expected -ne $Actual) { throw "SHA-256 mismatch: expected $Expected, got $Actual" }
Expand-Archive -Path $Archive -DestinationPath .\douse-bin -Force
.\douse-bin\douse.exe version
```

### Build from source (Go 1.26)

```bash
git clone https://github.com/akhilkinnera01/douse.git
cd douse
make build
./bin/douse version
```

Or install directly with Go once the public `v1.2.0` release tag is published:

```bash
go install github.com/akhilkinnera01/douse/cmd/douse@v1.2.0
```

### Docker (non-root distroless container)

```bash
make docker && docker compose up -d
```

> Upgrading from `capgate` (`capgate-data` Docker volume, `~/.capgate`, or renamed metrics/webhook headers)? See [Upgrading from capgate](CHANGELOG.md#upgrading-from-capgate). Homebrew and additional package-manager distributions will follow after public release workflows are live.

---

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

> **Package-manager coverage & bypass caveats:** Live CI tests exercise `npm` 11.x (Node 24) through `douse run`. `npx`, `pnpm`, and Yarn can also route through Douse via `douse run` or `douse start` (`registry=http://127.0.0.1:4873/`), while `douse lockdiff` and `douse scan` currently parse npm `package-lock.json` (v1/v2/v3). Scoped `.npmrc` registry overrides, direct `git+`/`https://` tarball URLs, or pre-populated package-manager caches can bypass a registry proxy unless routed explicitly or checked with `douse doctor` and `douse lockdiff` (see [docs/CONFIGURATION.md](docs/CONFIGURATION.md#6-private-registries-package-manager-routing-reverse-proxies-and-webhooks)).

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

---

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
    Dev["npm / pnpm / npx"] --> Proxy["douse Proxy"]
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
| **Approved** (`ALLOW_APPROVED`) | `200 OK` | An authorized operator explicitly approved the exact tarball SHA-512 (`douse approve`). Does not override `blocked_packages` or active OSV `MAL-*` advisories. |

> **Important:** An `ALLOW` decision means the release satisfied the configured static policy relative to its predecessor. It is **not** proof that a package is completely free of malicious behavior. Pair Douse with `ignore-scripts`, lockfile pinning, and runtime isolation.

---

## Features

- **Differential release analysis (`ΔCap`):** Tracks 11 static capability classes (`ENV_ACCESS`, `SECRET_PATHS`, `NET_EGRESS`, `CODE_EXEC`, `INSTALL_HOOK`, `PHANTOM_GYP`, `OBFUSCATION`, `MCP_RUG_PULL`, `NATIVE_BINARY`, `DYNAMIC_REFLECTION`, `DOWNLOAD_EXEC`), coupled-file set diffs, and per-path native/WASM binary SHA-256 digests.
- **Local-first streaming inspection:** Single Go binary with **zero third-party Go module dependencies**; streaming packument parser using a pooled 32 KiB buffer (skipping READMEs/descriptions/dep graphs while retaining version metadata), 1 MiB hybrid spill-to-disk tarball staging, pooled gzip readers that detach input buffers and zero headers on release (regression-tested with Go `runtime.AddCleanup`), and configurable Go soft heap limits (`--max-memory-mb` / `GOMEMLIMIT`).
- **Configurable admission policies:** Built-in `balanced`, `strict`, and `audit-only` profiles plus strict JSON policies (`--policy`), egress host allowlists, slopsquatting protection, optional OSV advisory checks (`--osv-fail-mode open` by default, or `closed` for CI), and experimental intra-file destination `flow_diff` (`off` | `shadow` | `warn` | `enforce`).
- **Explainable quarantines:** Exact `file:line` snippets, capability deltas, dependency-path attribution via `douse explain --last`, and deterministic Review IDs (`ds-<12hex>`).
- **Explicit predecessor trust & digest-bound approvals:** Cold-cache trust rules block rapid double-publish baseline laundering, and `douse approve` pins approvals to exact SHA-512 digests with optional TTLs and revocation.
- **Tamper-evident audit history:** Append-only SHA-256 hash-chained `audit.jsonl` verified with `douse audit --verify` (detects local edits/truncation; ship events via HMAC-signed `--audit-webhook` to protect against full-file rewrites by a compromised host).
- **PR lockfile review & scheduled monitoring:** `douse lockdiff` (Git refs, GitHub PR Markdown comments, SARIF 2.1.0, `--compare-profile` dry runs) and `douse scan` (batch OSV + local durable malware marks) with strict CI exit codes (`0` clean / `1` finding / `2` operational error; `douse run` exits `1` on quarantine and otherwise propagates the child command's exit code).
- **Bundled MCP inspection:** Statically diffs `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `mcp.json`, and literal MCP tool schemas/annotations before `npx` runs.

---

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

---

## Benchmarks

Douse ships with reproducible local benchmarks (`douse bench`, `douse replay`, `douse calibrate`) and a containerized air-gapped malware evaluation harness ([`bench/datadog/`](bench/datadog/README.md)).

### Streaming memory & latency overhaul (`v1.2.0` / PR `#84`, `AnalyzerVersion = 21`)

Measured in Linux Docker (`golang:1.26` and `node:24-slim`) comparing the previous buffered architecture (`v1.1.0`) against the current streaming architecture (`v1.2.0`):

| Workload | Metric | Before (`v1.1.0`) | After (`v1.2.0`) | Change |
|---|---|---:|---:|---:|
| `lockdiff` (16 × 16 MiB tarballs + 18.3 MiB packuments) | Peak RSS | `854.5 MiB` | **`30.3 MiB`** | **-96.5%** |
| Same `lockdiff` workload | Wall time | `807 ms` | **`297 ms`** | **-63.2%** |
| `proxy` (8 × 16 MiB tarballs + 18.3 MiB packuments) | Peak RSS | `383.3 MiB` | **`199.1 MiB`** | **-48.1%** |
| Same `proxy` workload | Cold / Warm latency | `1,200 ms` / `233 ms` | **`734 ms` / `60 ms`** | **-38.8% / -74.2%** |
| Live `npm install` (`esbuild@0.28.2` + `typescript@5.8.3`) | Cold / Warm CAS | `33.5 s` / `4.4 s` | **`29.2 s` / `4.3 s`** | **-12.9% / -2.3%** |
| Stripped static Linux binary (`make build`) | Binary size | `14.3 MiB` | **`9.8 MiB`** | **-31.5%** |

### Historical release-pair calibration snapshots

Earlier analyzer evaluations are preserved transparently (note: these are historical decision distributions on registry release pairs, not current Analyzer 21 ground-truth false-positive rates):

- **Phase 3 (`AnalyzerVersion = 14`, 510 pairs across 102 npm packages):** `balanced` admitted `500/510` (`98.04%`) on the fast lane, `7` warnings (`1.37%`), `3` quarantines (`0.59%`); `strict` admitted `500/510` (`98.04%`), `3` warnings (`0.59%`), `7` quarantines (`1.37%`). See [`bench/phase3/README.md`](bench/phase3/README.md).
- **Phase 1 (`AnalyzerVersion = 12`, frozen 925-pair snapshot across 185 packages):** `balanced` produced `888` fast-lane, `18` warnings, `19` quarantines. See [docs/research/VERIFICATION_HISTORY.md](docs/research/VERIFICATION_HISTORY.md#phase-1-verification).
- **v0.8.0 Air-Gapped Datadog Malware & GuardDog Evaluation (`AnalyzerVersion = 6`):** See [docs/WHITEPAPER.md](docs/WHITEPAPER.md) and [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md).

A fresh full `AnalyzerVersion = 21` evaluation with charts and raw datasets is tracked in [ROADMAP.md](ROADMAP.md).

---

## Limitations

Douse is a fast static admission gate — **not** a runtime JavaScript sandbox, antivirus, or symbolic VM:

- **Static-analysis ceiling:** Heavily virtualized custom JS bytecode VMs, cross-file runtime-assembled destinations, or low-entropy decoders that never touch tracked capability or loader primitives can evade static inspection.
- **Capability reuse:** Changes inside a file that already holds the same capability bits can stay on the fast lane unless caught by `flow_diff` (`enforce` mode is opt-in) or egress host rules (`quarantine_new_egress_hosts`).
- **Runtime-synthesized MCP tools:** Douse statically diffs bundled markdown/JSON manifests and literal `server.tool(...)` / `registerTool(...)` definitions, not tool descriptions fetched dynamically at runtime.
- **OSV fail-open default:** `douse run` and `douse start` default to `--osv-fail-mode open` (recording `osv_status: unavailable` during an OSV outage while keeping previously recorded durable `MAL-*` marks blocked); pass `--osv-fail-mode closed` in CI if an OSV outage must fail the build.
- **Tamper-evident, not tamper-proof local logs:** `douse audit --verify` detects partial edits or truncation of `audit.jsonl`, not full-file replacement by a local attacker with write access to `--data-dir`; ship head hashes or events to an external sink (`--audit-webhook`) for tamper resistance.
- **Single-node local locking:** Local store locking (`flock` / `LockFileEx`) is safe across processes on one host, not across multi-replica pods sharing NFS/EFS.
- **Defense in depth:** Always pair Douse with `--ignore-scripts`, lockfile pinning (`npm ci`), egress controls, and human review of quarantines.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete threat model, trust boundaries, and residual risks.

---

## Documentation

| Document | Purpose |
|---|---|
| [docs/CLI.md](docs/CLI.md) | Complete CLI subcommand, flag, default, and exit-code reference |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Guardrail profiles, JSON policy schema, memory limits, storage, and webhooks |
| [docs/COMPARISON.md](docs/COMPARISON.md) | Dated, sourced comparison against Socket, Aikido, GuardDog, OSV-Scanner, Endor Labs, and npm/pnpm |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Streaming archive pipeline, trust bootstrap, decision state machine, and scaling path |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Explicit attacker models, covered loader shapes, and non-goals |
| [docs/CI_RECIPES.md](docs/CI_RECIPES.md) | Copy-pasteable GitHub Actions workflows for `lockdiff`, `scan`, and `doctor` |
| [docs/FLOWDIFF.md](docs/FLOWDIFF.md) | Experimental destination flow-diff modes, tiers, and calibration gates |
| [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md) | Engineering failure → fix → proof narratives (`v0.2.0`–`v1.2.0`) |
| [docs/WHITEPAPER.md](docs/WHITEPAPER.md) | Historical `v0.8.0` technical report and formal $\Delta\text{Cap}^+$ model |
| [docs/research/VERIFICATION_HISTORY.md](docs/research/VERIFICATION_HISTORY.md) | Archived Phase 1 verification tables and `v0.4.0`–`v0.8.0` milestones |
| [ROADMAP.md](ROADMAP.md) | Active engineering and public launch roadmap |
| [CHANGELOG.md](CHANGELOG.md) | Chronological release history (`v0.4.0`–`v1.2.0`) |
| **Architecture Decision Records** | [ADR-001](docs/adr/ADR-001-zero-wait-capability-delta.md) · [ADR-002](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md) · [ADR-003](docs/adr/ADR-003-static-lexer-over-sandbox.md) · [ADR-004](docs/adr/ADR-004-mcp-rugpull-defense.md) · [ADR-005](docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md) |

---

## Contributing

Contributions, false-positive reports, and evasion probes are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for local development, race/fuzz testing, and PR guidelines.

To report a security vulnerability in Douse itself, please follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
