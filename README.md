<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.svg" />
    <img alt="Douse" src="assets/logo.svg" height="52" />
  </picture>
</p>

<h3 align="center">Verify what changes. Before it installs.</h3>

<p align="center">Local differential supply-chain security gate for npm packages and npm-distributed MCP servers, shipped as a single zero-dependency Go binary.</p>

<p align="center">
  <a href="https://github.com/akhilkinnera01/douse/releases/tag/v1.2.1"><img alt="Release v1.2.1" src="https://img.shields.io/badge/release-v1.2.1-5EEAD4?style=flat&labelColor=27272A" /></a>
  <a href="https://www.npmjs.com/package/@akhilkinnera/douse"><img alt="npm @akhilkinnera/douse" src="https://img.shields.io/badge/npm-%40akhilkinnera%2Fdouse-27272A?style=flat" /></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/Apache_2.0-27272A?style=flat" /></a>
  <a href="go.mod"><img alt="Go 1.26" src="https://img.shields.io/badge/Go-1.26-27272A?style=flat" /></a>
</p>

```bash
npm install -g @akhilkinnera/douse
douse run -- npm install
```

<p align="center">
  <img alt="Douse v1.2.1 terminal demo showing benign install, incident replay, and audit chain verification" src="assets/demo.gif" width="840" />
</p>

> Recorded directly from `douse v1.2.1` via [`assets/demo/douse-demo.tape`](assets/demo/douse-demo.tape) (`douse run`, opt-in `douse replay --flow-diff enforce`, and `douse audit --verify`).

## Why differential (`ΔCap`) instead of cooldowns?

Maintainer takeovers and hijacked CI tokens turn trusted packages malicious overnight, even with valid provenance or after waiting out a cooldown:

- **Advisories** only protect after a compromise is discovered and published.
- **Release cooldowns** stall legitimate bug fixes and CVE patches while missing patient attackers.
- **Single-version scanners** flag normal usage of `fetch` or `child_process` because they ignore what the package already did.

Douse (rhymes with *house*) diffs each requested release (`v_next`) against a trusted predecessor (`v_prev`) before `npm` installs it:

- **Zero-delta fast lane:** Releases that add no new capabilities pass without a forced 72-hour wait once integrity, OSV advisories, and predecessor trust checks clear (age rules still guard brand-new packages, newly added dependencies, and young platform binaries in `balanced`; see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)).
- **Explainable quarantines:** Suspicious jumps (new `postinstall` hooks, `binding.gyp`, credential/env access coupled with network egress or execution, download-and-execute chains, obfuscated execution, changed native/WASM binaries, or mutated bundled MCP tool descriptions) fail closed with `file:line` evidence and a SHA-512 approval command.

## Install

Install from npm (Node 18+; bundles the verified release binaries with zero install scripts, npm SLSA provenance, and pre-launch SHA-256 verification):

```bash
npm install -g @akhilkinnera/douse
douse version
```

<details>
<summary>Prebuilt installers (Linux, macOS, Windows), Cosign verification, Go, and Docker</summary>

**Linux / macOS (`install.sh`, verified against `checksums.txt`):**

```bash
VERSION=1.2.1
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/install.sh"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
grep ' install.sh$' checksums.txt | (sha256sum -c - || shasum -a 256 -c -) && sh install.sh --version "v${VERSION}"
```

**Windows (PowerShell):**

```powershell
$Version = "1.2.1"
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/install.ps1" -OutFile install.ps1 -UseBasicParsing
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/checksums.txt" -OutFile checksums.txt -UseBasicParsing
$Hash = (Get-FileHash -Algorithm SHA256 install.ps1).Hash.ToLower()
if (Select-String -Path checksums.txt -Pattern "^$Hash  install\.ps1$" -Quiet) {
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version "v$Version" -AddToPath
} else { Write-Error "checksum mismatch" }
```

**Optional keyless Cosign verification (Cosign v3):**

```bash
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt.sigstore.json"
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
```

**Go 1.26 / Docker:** `go install github.com/akhilkinnera01/douse/cmd/douse@v1.2.1`, or `make docker && docker compose up -d`. Full instructions and upgrades from `capgate`: [docs/INSTALL.md](docs/INSTALL.md) · [CHANGELOG.md](CHANGELOG.md#upgrading-from-capgate).

</details>

## Quick start

```bash
douse run -- npm install                       # protect an install via ephemeral loopback proxy (ignore-scripts=true)
douse run -- npx -y @org/tool-mcp@latest       # gate an ephemeral MCP server before it executes
douse lockdiff --base origin/main              # review transitive dependency deltas in a branch or PR
douse replay                                   # run the built-in offline incident & benign replay suite
```

| Goal | Command |
|---|---|
| Understand a quarantine or warning | `douse explain --last` |
| Scan lockfile against OSV & local marks | `douse scan` |
| Approve an exact tarball digest (local or repo) | `douse approve <pkg>@<ver>` / `douse approvals add` |
| Diff two local tarballs offline | `douse diff old.tgz new.tgz` |
| Verify audit hash chain & proxy routing | `douse audit --verify` / `douse doctor` |
| Run a persistent local or CI registry proxy | `douse start` |

CI verifies `npm` 11 on Node 24 (`douse run` also routes `npx` and `pnpm`, and sets `NPM_CONFIG_REGISTRY` for Yarn 1 and Bun; Yarn 2+ requires `douse start`, and Yarn 1 / Bun lockfiles record the proxy URL under `douse run`). See [docs/PACKAGE_MANAGERS.md](docs/PACKAGE_MANAGERS.md) and [docs/CLI.md](docs/CLI.md).

## How it works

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

| Decision | Outcome | Meaning |
|---|---|---|
| `ALLOW_FAST_LANE` | `200 OK` | Zero unexpected capability jump under the active policy. |
| `ALLOW_WARN` | `200 OK` | Permitted with logged reviewable changes. |
| `QUARANTINE` | `403` / exit `1` | Blocked with `file:line` evidence until inspected or digest-approved. |
| `ALLOW_APPROVED` | `200 OK` | Explicit SHA-512 approval (`douse approve` or git-pinned `douse-approvals.json`); never overrides `blocked_packages` or OSV `MAL-*`. |

An `ALLOW` decision means the release satisfied the static policy relative to its predecessor, not proof of benign behavior. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the streaming inspection pipeline, 11 capability classes, and memory bounds.

## Comparison & benchmarks

| Tool | Approach | Local version diff | Install-time gate | License |
|---|---|---|---|---|
| **Douse** | Local capability-delta proxy & lockfile diff | **Yes** | Yes (`run` / `start`) | Apache-2.0 |
| **Socket** (`socket` / `sfw`) | Cloud behavioral analysis & firewall | Cloud PR diff | Yes | Source-available / SaaS |
| **Aikido Safe Chain** | Cloud intel malware & age wrapper | No | Yes | AGPL-3.0+ / Commercial |
| **Datadog GuardDog** | Single-version Semgrep + YARA scanner | No | No | Apache-2.0 |
| **OSV-Scanner** | Advisory & `MAL-*` lookup | No | No | Apache-2.0 |
| **npm / pnpm cooldowns** | `--ignore-scripts` + publish-age delay | No | Yes | Artistic-2.0 / MIT |

Full 11-dimension comparison: [docs/COMPARISON.md](docs/COMPARISON.md).

![Standalone malware detections and benign upgrade quarantines](assets/charts/detection_effectiveness.svg)

Measured on **`douse v1.2.1`** (`AnalyzerVersion = 22`, `ubuntu-24.04`, [full report](docs/BENCHMARKS.md) · [raw JSON](bench/results/)):

- **Detection vs. GuardDog 3.2.0 (air-gapped):** **83/100** (`balanced`) and **92/100** (`strict`) standalone Datadog malware recall (13.4 ms median) vs. GuardDog **78/100** all rules / **66/100** threat-only (1244.6 ms median); **0/20** (`balanced`) and **1/20** (`strict`) on 20 benign upgrades.
- **Pre-registered labeled release pairs (211 pairs, `douse lockdiff`):** **1/124 (0.8%)** false quarantine rate on held-out `random` upgrades in `balanced` (**8/124, 6.5%** in `strict`). Recall on genuine compromised release pairs remains unmeasured.
- **Replay, memory & live-OSV speed:** **15/15** synthetic incident reconstructions blocked (**18/18** with `--flow-diff enforce`, **0** benign FPs); `lockdiff` peak RSS **21.0 MiB** (down from 397.2 MiB in `v1.1.0`); `douse run npm ci` with live `api.osv.dev` and warm CAS completes in **0.73-0.75 s** with 100% inspection coverage.

## Limitations

- **Static gate, not a sandbox:** Heavily virtualized JS VMs, runtime-assembled destinations, or runtime-fetched MCP tool descriptions fall outside static inspection. Always pair Douse with `--ignore-scripts`, lockfile pinning (`npm ci`), and runtime isolation.
- **Capability reuse & opt-in flow diff:** Changes inside a file that already holds the same capability bits stay on the fast lane unless caught by `--flow-diff enforce` or `quarantine_new_egress_hosts`.
- **Operational defaults:** OSV lookups default to `--osv-fail-mode open` (pass `closed` in CI to fail on OSV outages), local file locks target single-host storage, and local `audit.jsonl` is tamper-evident rather than tamper-proof unless shipped via `--audit-webhook`.

Full threat model and trust boundaries: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Documentation

| Document | Topic |
|---|---|
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | `v1.2.1` (`AnalyzerVersion = 22`) results, 6 generated charts, and reproduction commands |
| [docs/CLI.md](docs/CLI.md) | Subcommands, flags, defaults, and CI exit codes |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Profiles, JSON policy schema, memory limits, private registries, and webhooks |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Streaming archive pipeline, trust bootstrap, and decision state machine |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Attacker models, covered evasion shapes, and residual risks |
| [docs/CI_RECIPES.md](docs/CI_RECIPES.md) | Copy-paste GitHub Actions workflows for `lockdiff`, `scan`, and `doctor` |

<details>
<summary>Additional docs: pilot kit, org rollout, flow diff, research, ADRs, roadmap & changelog</summary>

[docs/INSTALL.md](docs/INSTALL.md) · [docs/PACKAGE_MANAGERS.md](docs/PACKAGE_MANAGERS.md) · [docs/COMPARISON.md](docs/COMPARISON.md) · [docs/FLOWDIFF.md](docs/FLOWDIFF.md) · [docs/pilot/README.md](docs/pilot/README.md) · [docs/ORGANIZATION_ROLLOUT.md](docs/ORGANIZATION_ROLLOUT.md) · [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md) · [docs/WHITEPAPER.md](docs/WHITEPAPER.md) · [docs/research/LABELED_RELEASE_PAIRS.md](docs/research/LABELED_RELEASE_PAIRS.md) · [docs/research/VERIFICATION_HISTORY.md](docs/research/VERIFICATION_HISTORY.md) · [ADRs](docs/adr/) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md)

</details>

## Contributing & license

Contributions, false-positive reports, and evasion probes are welcome ([CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)). Report security vulnerabilities privately per [SECURITY.md](SECURITY.md). Licensed under [Apache-2.0](LICENSE).
