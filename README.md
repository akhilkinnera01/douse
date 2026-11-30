# capgate

**Zero-wait Structural Capability-Delta ($\Delta\text{Cap}^+$) security proxy & CLI for `npm` and MCP (`npx`) ecosystems.**

> **Apache-2.0** · **Zero third-party Go dependencies (Go 1.26 stdlib only)** · **Non-root distroless Docker image (`GOMEMLIMIT=384MiB`)** · **OASIS SARIF 2.1.0 & Prometheus native** · **77.6% test coverage · `staticcheck` & `govulncheck` clean**

`capgate` sits in front of `registry.npmjs.org` as a fail-closed HTTP reverse proxy and CLI. Instead of blocking every release behind a blind 72-hour cooldown (which delays emergency CVE patches while missing sleeper attacks and compromised CI pipelines carrying valid Sigstore provenance), `capgate` fingerprints consecutive tarballs statically and computes **$\Delta\text{Cap}^+$**:

- **Zero-delta updates & CVE fixes** stream immediately with **0-minute wait** (`ALLOW_FAST_LANE`).
- **Capability escalations** — new install hooks, `binding.gyp` triggers, `.node`/`.wasm` binary drops, **Capability Shadowing** on already-privileged SDKs (`@solana/web3.js`, `axios`), non-registry URL/git dependency smuggling, dynamic reflection/obfuscation, and MCP `SKILL.md` / tool-schema rug-pulls — are **quarantined (`HTTP 403`)** before reaching `node_modules`, with `dist-tags.latest` automatically rewritten to the newest safe version until a human approves the exact tarball SHA-512.

---

## 30-Second Quick Start

```bash
# 1. Build from source (Go 1.26, zero external Go modules)
make build

# 2. Wrap any npm / npx command behind an ephemeral loopback proxy
#    (sets NPM_CONFIG_REGISTRY and NPM_CONFIG_IGNORE_SCRIPTS=true automatically)
./bin/capgate run --profile balanced -- npm install react express zod axios

# 3. Run the built-in real-proxy historical incident & benign replay suite (offline, ~0.5s)
./bin/capgate replay

# 4. Seed trusted baselines directly from an existing lockfile (optional cold-cache TOFU)
./bin/capgate seed --lockfile package-lock.json

# 5. Inspect & verify the tamper-evident SHA-256 audit log
./bin/capgate audit --limit 20
./bin/capgate audit --verify
```

Want a persistent proxy daemon or hardened Docker container?

```bash
# Local daemon (defaults: 127.0.0.1:4873, fail-closed, OSV enabled)
./bin/capgate start --profile balanced --addr 127.0.0.1:4873

# Non-root read-only distroless container (cap_drop: ALL, 512 MiB memory cap)
make docker && docker compose up -d
```

---

## Verified `v1.0.0` Evaluation & Performance

Every number below comes from reproducible commands checked into this repository. Errors and timeouts are counted explicitly in failure denominators rather than dropped.

### 1. Real-Proxy Historical Incident & Benign Replay (`capgate replay`, `v1.0.0`)

Runs end-to-end through the real `proxy.Server` HTTP handler (streaming packument rewrite, SHA-512 SRI verification, cold-cache trust bootstrap, warm CAS cache hits, `dist-tags.latest` downgrade on quarantine, and `VerifyAuditChain()`):

| Metric | `balanced` Profile | `strict` Profile |
| :--- | :---: | :---: |
| **Historical Incident Recall** (`ua-parser-js`, `@solana/web3.js`, `eslint-config-prettier`, `nx` s1ngularity, `chalk`, `@ctrl/tinycolor` Shai-Hulud, `@mcp/filesystem-helper` rug-pull) | **7 / 7 (100.0%)** | **7 / 7 (100.0%)** |
| **Quarantined `dist-tags.latest` Auto-Downgraded** | **7 / 7** | **7 / 7** |
| **Benign Controls** (`lodash`, `react`, `axios` aged continuity, `express`, `@img/sharp-wasm32` semver filename) | **5 / 5 (0.0% FPR)** | **5 / 5 (0.0% FPR)** |
| **Warm CAS Cache Parity** | **5 / 5 (100%)** | **5 / 5 (100%)** |
| **HTTP Latency (Real Proxy)** | Cold p50 **19.9 ms** · Warm p50 **4.8 ms** | Cold p50 **~20 ms** · Warm p50 **~5 ms** |
| **Errors / Audit Chain Integrity** | **0 errors** · **17 / 17 chained events valid** | **0 errors** · **17 / 17 chained events valid** |

### 2. Live Cold-Cache & Heavy-Package Docker Acid Tests (`v0.9.0`–`v0.10.0`)

| Live Registry Workload (Empty Cache, `balanced`, `--memory=512m`) | Packages Installed | Verdicts | Warm CAS Hits | Peak / Final RSS | Audit Chain |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `npm install --ignore-scripts react react-dom express zod axios @aws-sdk/client-s3 sharp` | **114 / 114** | 114 `ALLOW_FAST_LANE`, **0 quarantines**, **0 warns** | — | — | **114 / 114 valid** |
| `npm install --ignore-scripts vite typescript date-fns next` (+ 39 MB `vite` & 31.6 MB `next` full packuments) | **34 / 34** | 32 `ALLOW_FAST_LANE`, 2 `ALLOW_WARN`, **0 quarantines**, **0 errors** | **34 / 34 (100%)** | **192.9 MiB / 512 MiB** *(1.11 GB traffic)* | **68 / 68 valid** |

### 3. Air-Gapped Malware & Live Calibration Benchmarks (`v0.8.0` Baseline)

> **Methodology Disclosure:** In production, `capgate` evaluates upgrades as version deltas (`v_prev -> v_next`), whereas GuardDog 3.2.0 is a stateless single-version scanner. The table reports both delta mode and a symmetric single-version baseline (no `v_prev`) on the same `N = 20` benign tarballs, with exact 95% Clopper–Pearson intervals. Note that `capgate calibrate` in `v1.0.0` explicitly reports `CompletionRate` and `EffectiveFailureRate` (counting any fetch/limit errors as failures).

| Benchmark Suite | Metric | `capgate` (`balanced`) | `capgate` (`strict`) | GuardDog 3.2.0 (`threat-*`) | GuardDog 3.2.0 (`all rules`) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Datadog Real Malware (`N=100`, pinned `72c723be5470`)** | Recall *(95% CP CI)* | **87.0%** `[78.8%, 92.9%]` | **92.0%** `[84.8%, 96.5%]` | 66.0% `[55.9%, 75.2%]` | 78.0% `[68.6%, 85.7%]` |
| **Datadog Benign (`N=20`, delta mode)** | Benign FPR *(95% CP CI)* | **0.0%** `[0.0%, 16.8%]` | **10.0%** `[1.2%, 31.7%]` | 25.0% `[8.7%, 49.1%]` | 85.0% `[62.1%, 96.8%]` |
| **Symmetric Single-Version (`N=20`, no `v_prev`)** | Benign FPR *(apples-to-apples)* | 70.0% `[45.7%, 88.1%]` | 100.0% `[83.2%, 100.0%]` | 25.0% `[8.7%, 49.1%]` | 85.0% `[62.1%, 96.8%]` |
| **Air-Gapped Static Scan Latency (`N=120`)** | `p50` / `p95` / `p99` | **4.7 / 191.1 / 759.8 ms** | **4.7 / 191.1 / 759.8 ms** | 513.3 / 1,468.0 / 3,294.1 ms | 513.3 / 1,468.0 / 3,294.1 ms |

Reproduce the air-gapped Docker benchmark with `make bench-datadog` (see [`bench/datadog/README.md`](bench/datadog/README.md)).

---

## How $\Delta\text{Cap}^+$ & the Trust State Machine Work

```text
ΔCap           = Capabilities(v_new) \ Capabilities(v_prev)              // 11-bit capability escalation + behavioral source×sink coupling
ΔFileCoupling  = CoupledFiles(v_new) \ CoupledFiles(v_prev)              // Normalized coupled-file set diff (Rollup/Vite hash & semver aware)
ΔEgress        = SuspiciousEgress(v_new) \ SuspiciousEgress(v_prev)      // Raw public IPs, webhooks, OAST/C2 + optional allowed_egress_hosts
ΔDeps          = NonRegistryDeps(v_new) \ NonRegistryDeps(v_prev)        // First-class URL/git/tarball dependency deltas
ΔScripts       = Mutated(preinstall | install | postinstall)             // Registry-executable lifecycle script body mutations
ΔMCP           = Diff(SKILL.md, AGENTS.md, CLAUDE.md, .cursor/rules, mcp.json, tool schemas & annotations)
```

```mermaid
flowchart LR
    Client["npm / pnpm / npx"] -->|"GET packument or .tgz"| Proxy["capgate Proxy (:4873)"]
    Proxy -->|"Streaming JSON rewrite + ETag/304 cache"| PackCache["packRespCache + packCache"]
    Proxy -->|"5-tuple SHA-256 singleflight + memBudget"| SF["singleflight.Group"]
    SF -->|"SSRF IP-pinned fetch + same-origin auth + forced Accept: application/json"| Upstream["registry.npmjs.org"]
    Upstream -->|"Bounded gzip/tar (SRI, duplicate-path & manifest-ID verified)"| Analyzer["lexer + DeltaCap+ (v7) + mcpdiff"]
    Proxy -->|"1.5s MAL-* + CVE lookup per requested version and baseline (osv-fail-mode open or closed)"| OSV["api.osv.dev"]
    Store["CAS Store (~/.capgate, OS kernel locks)"] -->|"Strictly older ADMITTED/APPROVED v_prev"| Analyzer
    Analyzer --> Policy["policy.Engine.Evaluate"]
    OSV --> Policy
    Policy -->|"ALLOW_FAST_LANE / APPROVED / WARN"| Allow["200 OK stream .tgz"]
    Policy -->|"QUARANTINE"| Block["403 Forbidden + ForensicLines + dist-tags.latest rewrite"]
    Store -->|"MAL-* advisory on record while OSV gives no answer"| Block
    Allow & Block --> Audit["Fail-closed O(1)-tail SHA-256 audit.jsonl + decisions.json"]
```

### Explicit Cold-Cache Trust Bootstrap

Observing or fingerprinting an artifact (`OBSERVED`) never makes it a trusted baseline, and `ALLOW_WARN` decisions (`WARNED`) never promote to a baseline without explicit SHA-512 approval. On a cold cache, an unseen predecessor earns baseline trust only through one of four explicit roots:

1. **Explicit SHA-512 Approval (`APPROVED`):** Operator approved the exact digest via `capgate approve <pkg>@<ver> --sha512 <hex>`.
2. **Lockfile TOFU Seed (`lockfile_seed`):** Operator seeded existing lockfile SHA-512 hashes via `capgate seed --lockfile package-lock.json`.
3. **Standalone Clean Admission (`standalone_clean`):** Predecessor holds no sensitive/coupled capabilities, hooks, native binaries, or disqualifiers. If it was published less than 72h ago (or its publish time is unknown), it must also earn `ALLOW_FAST_LANE` against an anchor release that has been public for at least 72h, so a burst of copies of the same payload cannot vouch for itself. That check compares the predecessor with the anchor rather than with its own predecessor, so a capability the anchor already had does not count against it even if a release in between dropped it. With `--require-publish-timestamps=false`, an undated anchor must itself pass verification. The proxy follows up to four predecessor candidates. On an undated registry, seed a reviewed lockfile or approve a release to establish a baseline on a cold cache. If that anchor's tarball cannot be downloaded, the walk skips it and keeps looking for an older baseline instead of failing the install; if none qualifies, the requested version is evaluated with no baseline. A package left without a baseline is still not judged as brand-new if it has an older release published at least 72h ago (with `--require-publish-timestamps=false`, an older release with no publish time also counts): the slopsquatting and brand-new rules then do not apply, and all of its capabilities count as newly added. An aged release that has an OSV `MAL-*` advisory, or that is quarantined, blocked, revoked or warned without an approval, does not count, so a look-alike whose only aged release is flagged as malware is still checked as brand-new. If OSV cannot answer for an aged release, it counts under `--osv-fail-mode open` (the default), and the install is answered with 503 under `closed`. At most four aged releases are looked up, newest first; if all four are flagged, the package is checked as brand-new.
4. **Aged Continuity Anchor (`aged_anchor_verified`):** Predecessor holding established sensitive capabilities (e.g. `axios`, `@aws-sdk/*`, `sharp`) passes OSV `MAL-*` screening and exhibits zero capability escalation against an older anchor release aged `>= 72h` (verified using `capgate`'s own `Accept: application/json` full packument fetch so abbreviated `pnpm` clients cannot strip `time` metadata).

---

## CLI Reference

```text
Usage:
  capgate start [--addr 127.0.0.1:4873] [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate]
                [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true]
                [--osv-fail-mode open|closed] [--fail-mode closed|open] [--require-publish-timestamps=true]
                [--max-cache-mb 1024] [--max-audit-mb 10] [--max-concurrent-fetches 32] [--max-inflight-mb 320]
                [--max-memory-mb 512]
                [--max-packument-mb 64] [--max-tarball-mb 48] [--max-uncompressed-mb 256]
                [--max-files 12000] [--max-file-mb 16]
                [--max-file-tokens 4000000] [--max-archive-tokens 32000000]
                [--allow-private-upstream=false] [--allowed-tarball-hosts ""]
                [--trust-proxy-headers=false] [--log-format text|json]
  capgate run [proxy flags...] [--max-memory-mb 384] [--ignore-scripts=true] -- <cmd> [args...]
  capgate inspect <tarball.tgz> [--max-file-tokens 4000000] [--max-archive-tokens 32000000] [--json|--sarif]
  capgate diff <prev.tgz> <new.tgz> [--profile balanced|strict|audit-only] [--policy policy.json] [--json|--sarif]
  capgate seed --lockfile package-lock.json [--data-dir ~/.capgate] [--json]
  capgate approve <pkg>@<ver> --sha512 <hex> [--ttl 24h] [--by user] [--reason "..."] [--data-dir ~/.capgate]
  capgate revoke <pkg>@<ver> [--data-dir ~/.capgate]
  capgate clear-malware-mark <pkg>@<ver> --reason "..." [--by user] [--data-dir ~/.capgate]
  capgate allowlist [--json] [--data-dir ~/.capgate]
  capgate audit [--limit 20] [--verify] [--json] [--data-dir ~/.capgate]
  capgate bench [--concurrency 50] [--json]
  capgate replay [--profile balanced|strict] [--json]
  capgate calibrate [--packages "..."] [--packages-file list.txt] [--pairs 3] [--concurrency 8] [--profile balanced|strict] [--json]
  capgate version
```

`--max-memory-mb` sets the Go soft heap limit (`0` turns it off, and so does a value too large to count in bytes, with a warning). When the flag is not given and `GOMEMLIMIT` is set to a non-empty value, the environment value is used instead.

---

The default in-flight budget is 320 MiB. Package metadata has a dedicated share (64 MiB by default), leaving 256 MiB for archives. A scan or inspection whose estimated working set exceeds the archive share receives HTTP 502. Queued archives use temporary files in the data directory, limited to one per concurrent target or predecessor slot. Token limits apply independently. The reservation estimates analysis memory. The Go heap soft limit and the container memory limit apply to the process as a whole.

## Limitations & Operational Security Boundaries

`capgate` is a fast static capability admission gate, **not** a runtime JavaScript sandbox or distributed consensus system. Operators should understand these explicit boundaries:

- **Brand-New Packages (`prev == nil`):** A brand-new package with no prior release history cannot be diffed against a baseline. Protection on first publish relies on standalone hard disqualifiers (install hooks, `binding.gyp`, native binaries, non-registry deps, source×sink coupling, slopsquatting), OSV `MAL-*` advisories, and `--profile strict` (or a release cooldown).
- **Added registry dependencies.** On upgrades with a verified predecessor, the proxy checks the release history of newly declared dependencies, including optional dependencies and retargeted npm aliases. Both profiles quarantine when a new dependency has no releases or only releases younger than 72 hours. An established addition with no literal import, or a registry that omits dates, triggers a warning. The proxy checks at most 32 added edges per upgrade. A registry outage returns HTTP 503 in fail-closed mode. Offline diffs and calibration can identify declarations and literal imports. Package age requires registry metadata.
- **Runtime-Registered MCP Tools:** `capgate` statically diffs bundled `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `mcp.json`, and literal `server.tool(...)` / `registerTool(...)` schemas. MCP servers that fetch or synthesize tool descriptions dynamically at runtime can evade static diffs.
- **Static JS Analysis Scope:** Custom JS bytecode VMs or low-entropy runtime decoders that never reference `globalThis[...]`/`process[...]`/`eval`/`Function` cannot be resolved statically. Newly introduced ordinary C2 domains inside an already-coupled file are logged in `NewEgressHosts` and SARIF; auto-blocking them requires `quarantine_new_egress_hosts: true` + `allowed_egress_hosts` in `policy.json`.
- **Single-Node Storage Locking:** `decisions.json`, `approvals.json`, and `audit.jsonl` use OS kernel advisory locks (`flock` on Unix, `LockFileEx` on Windows). They are safe across multiple local processes on one host, **not** across multi-replica containers sharing NFS/EFS. Each process caches rewritten package metadata for 30 seconds by default. When one process records a malware mark, another can still advertise that version as latest until its cached response expires. The tarball request checks the durable mark. Next time the metadata is rebuilt, it also checks the mark. Multi-replica deployments should run a single stateful proxy or front a shared read-through cache with centralized persistence.
- **External Audit Head Anchoring:** `audit.jsonl` is SHA-256 hash-chained and verified fail-closed at startup and via `capgate audit --verify`. To detect full-file rewrite by a compromised host/root user, ship audit records or periodic head hashes to an external append-only sink (SIEM, S3 Object Lock, or WORM storage).
- **Proxy Auth & Upstream Token Forwarding:** `capgate` binds to `127.0.0.1:4873` by default; `/healthz` and `/metrics` are unauthenticated local endpoints, and `approve`/`revoke`/`seed` are gated by OS filesystem permissions (`0700`/`0600`) on `--data-dir`. Client `Authorization` / `Npm-Auth-Type` headers are forwarded **same-origin only** to the configured upstream registry and stripped on cross-origin tarball CDN redirects.

---

## Documentation & Roadmap

- **[Changelog (`CHANGELOG.md`)](CHANGELOG.md)** — chronological release history (`v0.4.0`–`v1.0.0`).
- **[Technical Whitepaper (`docs/WHITEPAPER.md`)](docs/WHITEPAPER.md)** — formal $\Delta\text{Cap}^+$ model, Guardrail Catalog, and evaluation methodology.
- **[Threat Model (`docs/THREAT_MODEL.md`)](docs/THREAT_MODEL.md)** — trust boundaries, attacker scenarios, and residual risks.
- **[Architecture & Scaling Guide (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)** — internals and scaling path.
- **[Engineering Case Studies (`docs/CASE_STUDIES.md`)](docs/CASE_STUDIES.md)** — concrete failure → fix → proof narratives.
- **[Reproducible Air-Gapped Benchmark (`bench/datadog/README.md`)](bench/datadog/README.md)** — Docker-isolated malware evaluation.
- **Architecture Decision Records:** [ADR-001](docs/adr/ADR-001-zero-wait-capability-delta.md) · [ADR-002](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md) · [ADR-003](docs/adr/ADR-003-static-lexer-over-sandbox.md) · [ADR-004](docs/adr/ADR-004-mcp-rugpull-defense.md) · [ADR-005 (PyPI & ML Ecosystem Roadmap)](docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
