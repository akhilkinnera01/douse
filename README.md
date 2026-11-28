# capgate

**Zero-wait Structural Capability-Delta ($\Delta\text{Cap}^+$) security proxy & CLI for `npm` and MCP (`npx`) ecosystems.**

> **Zero third-party Go dependencies (Go 1.26 stdlib only)** · **`17.9 MB` digest-pinned non-root distroless image** · **OASIS SARIF 2.1.0 & Prometheus native** · **Reproducible air-gapped Docker benchmark (`bench/datadog/`)**

`capgate` sits in front of `registry.npmjs.org` as a fail-closed HTTP reverse proxy and CLI. Instead of forcing every release through a blind 72-hour publish cooldown (which blocks emergency CVE patches yet misses sleeper attacks and compromised CI pipelines carrying valid Sigstore provenance), `capgate` fingerprints consecutive tarballs in milliseconds and computes **$\Delta\text{Cap}^+$**—fast-laning zero-delta patches and CVE fixes with **0-minute wait** while quarantining capability escalations, **Capability Shadowing** on privileged SDKs (`axios`), sparse dynamic reflection (`globalThis[expr]` + `fromCharCode` decoders), Phantom Gyp `binding.gyp` triggers, prebuilt `.node`/`.wasm` drops, non-registry URL/git dependency smuggling, and MCP `SKILL.md` / tool-schema rug-pulls.

📄 **Read the Full Technical Paper, Methodology & Guardrail Reference:** **[`docs/WHITEPAPER.md`](docs/WHITEPAPER.md)**  
🧪 **Reproduce the Air-Gapped Malware Benchmark:** **[`bench/datadog/README.md`](bench/datadog/README.md)** (`make bench-datadog`)

---

## Executive Scorecard (Docker-Verified `v0.8.0`, `AnalyzerVersion = 6`)

> **Methodology Disclosure:** In production, `capgate` evaluates benign package upgrades as version deltas (`v_prev -> v_next`), whereas GuardDog 3.2.0 is a stateless single-version scanner evaluating `v_next` alone. To keep comparisons transparent, the table below reports **both** the deployment comparison and a **symmetric single-version baseline** (no predecessor history for either tool) on the exact same `N = 20` benign tarballs. All confidence intervals are exact two-sided **95% Clopper–Pearson** intervals.

| Benchmark Suite | Metric | **`capgate v0.8.0` (`balanced`)** | **`capgate v0.8.0` (`strict`)** | **GuardDog 3.2.0 (`threat-*`)** | **GuardDog 3.2.0 (`all rules`)** |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Live Production Calibration (`N=905` pairs, 160 pkgs)** | Fast-Lane / Quarantine *(95% CP CI)* | **97.0% fast-lane** · **1.77% quar.** `[1.01%, 2.86%]` *(10 real escalations + 6 noise)* | **97.0% fast-lane** · **2.98% quar.** `[1.98%, 4.31%]` | — | — |
| **Datadog Head-to-Head (`N=20` benign, delta mode)** | Benign FPR *(95% CP CI)* | **0.0%** `[0.00%, 16.84%]` *(0/20)* | **10.0%** `[1.23%, 31.70%]` *(2/20)* | 25.0% `[8.66%, 49.10%]` *(5/20)* | 85.0% `[62.11%, 96.79%]` *(17/20)* |
| **Symmetric Single-Version Baseline (`N=20` benign, no `v_prev`)** | Benign FPR *(apples-to-apples)* | 70.0% `[45.72%, 88.11%]` *(14/20)* | 100.0% `[83.16%, 100.0%]` *(20/20)* | 25.0% `[8.66%, 49.10%]` *(5/20)* | 85.0% `[62.11%, 96.79%]` *(17/20)* |
| **Datadog Real Malware (`N=100`, pinned `72c723be5470`)** | Raw Recall *(95% CP CI)* | **87.0%** `[78.80%, 92.89%]` *(87/100)* | **92.0%** `[84.84%, 96.48%]` *(92/100)* | 66.0% `[55.85%, 75.18%]` *(66/100)* | 78.0% `[68.61%, 85.67%]` *(78/100)* |
| **Combined Delta vs. Stateless (`N=120`)** | Precision / **F1 Score** | **100.0% / 93.05%** | **97.87% / 94.85%** | 92.96% / 77.19% | 82.11% / 80.00% |
| **Air-Gapped Static Scan Latency (`N=120`)** | `p50` / `p95` / `p99` | **4.7 / 191.1 / 759.8 ms** | **4.7 / 191.1 / 759.8 ms** | 513.3 / 1,468.0 / 3,294.1 ms | 513.3 / 1,468.0 / 3,294.1 ms |
| **Full-Stack Loopback Proxy Latency (`capgate bench`)** | Cold `p50`/`p95` · Warm `p50`/`p95` | **0.745 / 1.241 ms** · **0.292 / 0.403 ms** | — | — | — |
| **Author-Authored Evasion Regression Matrix (`N=22`)*** | Vectors Blocked | **20 / 22 (90.9%)** | **22 / 22 (100.0%)** | 9 / 22 (40.9%) | 9 / 22 (40.9%) |
| **200-Worker Thundering Herd & Native Fuzzing** | Coalescing · Crashes | **1 upstream / 200 clients** (`p99 = 179.3 ms`) · **0 crashes / 3.09M+ fuzz execs** | — | — | — |

*\*The 22 red-team vectors in [`bench/datadog/fetch_corpus.py`](bench/datadog/fetch_corpus.py) were written by the `capgate` authors as evasion regression tests (including dynamic `fromCharCode` + `globalThis[...]` and MCP schema privilege escalation)—not an independent external benchmark. On the 100 real Datadog samples, 7 of the 8 `strict` misses also produced zero findings in GuardDog `all rules` (zero-code transitive wrappers/placeholders), while 1 (`@wizloft/harness`) triggered GuardDog non-threat capability rules; see [`docs/WHITEPAPER.md`](docs/WHITEPAPER.md#52-air-gapped-datadog-real-malware-n--100-vs-benign-releases-n--20-head-to-head).*

---

## 1. What Makes `capgate` Different ($\Delta\text{Cap}^+$)

The symmetric single-version row above proves the core thesis empirically: **without historical baselines, `capgate` flags 70%–100% of capability-rich packages just like stateless scanners (`85%` GuardDog all-rules)**. Computing **$\Delta\text{Cap}^+$** across consecutive trusted versions collapses benign alert noise to **1.77% across 905 real production release transitions** (of which 10/16 are genuine capability escalations like `underscore` adding `postinstall` or `meow` adding `child_process`, leaving `0.66%` code-shape review noise) while maintaining **87%–92% recall** on real Datadog malware at **~109× lower median latency** (`4.7 ms` vs `513.3 ms`):

```text
ΔCap           = Capabilities(v_new) \ Capabilities(v_prev)              // 10-bit capability escalation + behavioral source×sink coupling
ΔFileCoupling  = CoupledFiles(v_new) \ CoupledFiles(v_prev)              // Full normalized coupled-file set diff (Rollup/Vite chunk-hash aware)
ΔEgress        = SuspiciousEgress(v_new) \ SuspiciousEgress(v_prev)      // Raw public IPs, webhooks, OAST/C2 + optional allowed_egress_hosts
ΔDeps          = NonRegistryDeps(v_new) \ NonRegistryDeps(v_prev)        // First-class URL/git/tarball dependency deltas
ΔScripts       = Mutated(preinstall | install | postinstall)             // Registry-executable lifecycle script body mutations
ΔMCP           = Diff(SKILL.md, AGENTS.md, CLAUDE.md, .cursor/rules, mcp.json, tool schemas & annotations) // Semantic MCP rug-pull & LCS diff
```

- **Zero-Wait Fast Lane (`ALLOW_FAST_LANE`):** When $\Delta\text{Cap}^+ = \emptyset$, updates and emergency CVE patches (`lodash@4.18.1`, two-sided OSV verified as `CVE_REMEDIATED` vs `CVE_PERSISTS` / `CVE_INTRODUCED`) stream immediately with **0-minute wait**.
- **Explicit Trust Lifecycle (`TrustState`):** Observing or fingerprinting a tarball (`OBSERVED`) never makes it a security baseline. Only `ADMITTED` or `APPROVED` predecessors (strictly older semver, backed by a 72h temporal continuity anchor on cold caches) can act as `v_prev`; `QUARANTINED` and `REVOKED` records live in durable `decisions.json` independent of `audit.jsonl` rotation.
- **Defeats Capability Shadowing & Static Evasion:** Catches newly coupled files even when `v_prev` already had coupled files (`CG-03`), non-registry dep smuggling even when `v_prev` already had hooks (`CG-04`), Unicode identifier escapes (`ev\u0061l`, `\u{72}equire`), `[...].join()` / `.reverse().join()`, local `const` propagation, static `base64`/`hex` decoding, computed `globalThis[...]`/`process[...]` dynamic reflection + array `fromCharCode` decoders, `Reflect.construct`, `constructor.constructor`, `process.binding`, `.node`/`.wasm` binaries, and semantic MCP tool-schema privilege escalations (`readOnlyHint`, `destructiveHint`, `openWorldHint`, sensitive params).

---

## 2. Architecture & Request Admission Flow

```mermaid
flowchart LR
    Client["npm / pnpm / npx -y client"] -->|"GET packument or .tgz"| Proxy["capgate HTTP Proxy (:4873)"]
    Proxy -->|"Auth-partitioned packCache (64 MiB LRU) & SHA-512 approval"| Store["CAS Store (~/.capgate, OS kernel locks)"]
    Proxy -->|"5-tuple SHA-256 singleflight + 256 MiB byteBudget"| SF["singleflight.Group"]
    SF -->|"SSRF IP-pinned fetch + same-origin auth + SRI sha512"| Upstream["registry.npmjs.org"]
    Upstream -->|"Bounded gzip/tar (duplicate-path & manifest-ID verified)"| Analyzer["lexer + DeltaCap+ (v6) + mcpdiff"]
    SF -->|"Two-sided 1.5s fail-open query (v_prev & v_next)"| OSV["api.osv.dev"]
    Store -->|"Lookup strictly older ADMITTED/APPROVED v_prev"| Analyzer
    Analyzer -->|"DeltaReport + CoupledSet + NonRegistryDeps + Egress"| Policy["policy.Engine.Evaluate"]
    OSV -->|"CVE_REMEDIATED / PERSISTS / INTRODUCED"| Policy
    Policy -->|"ALLOW_FAST_LANE / APPROVED / WARN"| Allow["200 OK stream .tgz"]
    Policy -->|"QUARANTINE"| Block["403 Forbidden + ForensicLines + approve hint"]
    Allow & Block --> Audit["Fail-closed O(1)-tail SHA-256 hash-chained audit.jsonl + decisions.json"]
```

### Deep-Dive Documentation
- **[Technical Whitepaper & Evaluation Report (`docs/WHITEPAPER.md`)](docs/WHITEPAPER.md)** — formal $\Delta\text{Cap}^+$ model, full `v0.8.0` Guardrail Catalog, Industry Comparison Matrix, `N=905` live calibration taxonomy, reproducible `N=100` Datadog + GuardDog comparison, and honest limitations.
- **[Reproducible Air-Gapped Benchmark (`bench/datadog/README.md`)](bench/datadog/README.md)** — 3-stage zero-escape Docker harness (`make bench-datadog`).
- **[Engineering Case Studies (`docs/CASE_STUDIES.md`)](docs/CASE_STUDIES.md)** — real failure → fix → verified proof narratives from `v0.2.0` through `v0.8.0`.
- **[Architecture & Scaling Guide (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)** — data-flow internals, trust state machine, and org-wide mirror scaling path.
- **[Threat Model (`docs/THREAT_MODEL.md`)](docs/THREAT_MODEL.md)** — trust boundaries, attacker models, and residual risks.
- **Architecture Decision Records:** [ADR-001](docs/adr/ADR-001-zero-wait-capability-delta.md) · [ADR-002](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md) · [ADR-003](docs/adr/ADR-003-static-lexer-over-sandbox.md) · [ADR-004](docs/adr/ADR-004-mcp-rugpull-defense.md)

---

## 3. Production Guardrails at a Glance

- **Network, Auth & Memory Hardening (`internal/proxy/`):** Pre-connect `net.Dialer.Control` IP pinning (blocks loopback, RFC1918, CGNAT against DNS rebinding), unconditional cloud metadata lock (`169.254.0.0/16`, `fe80::/10`), TLS >= 1.2, HTTPS downgrade block, per-hop redirect host allowlist, 5-tuple `SHA-256(origin|pkg|ver|digest|authScope)` singleflight coalescing, same-origin tarball auth forwarding (strict cross-origin credential stripping), `256 MiB` global cancellable `byteBudget` (`--max-inflight-mb`), and `64 MiB` byte-bounded `packCache`.
- **Fail-Closed Admission & Archive Integrity (`internal/tarball/`, `internal/proxy/`):** Authoritative warm + cold SRI verification, duplicate tar-path rejection (`ErrDuplicatePath`), fail-closed `package.json` `name`/`version` identity validation, `AnalyzerVersion = 6` cache invalidation, strictly older semver `TrustState` baseline enforcement, and 72h cold-cache continuity anchor defeating double/triple-publish baseline laundering.
- **OS-Locked Tamper-Evident CAS & Audit (`internal/store/`):** Owner-only (`0700`/`0600`) storage, zero-dependency OS kernel advisory locks (`syscall.Flock` on Unix, `LockFileEx` on Windows), read-side SHA-512 verification on `GetTarball`, bounded disk quotas (`1 GiB` tarballs, `256 MiB` fingerprints, `50,000` index entries), durable `decisions.json`, and fail-closed $O(1)$-tail SHA-256 hash-chained `audit.jsonl` verified at startup and via `capgate audit --verify`.
- **Policy Governance & Supply-Chain Hygiene (`internal/policy/`, `Dockerfile`, `.github/workflows/ci.yml`):** `--profile balanced|strict|audit-only`, declarative JSON policy ([`policy/capgate.strict.json`](policy/capgate.strict.json)) with `quarantine_new_egress_hosts` + `allowed_egress_hosts`, expiring `--ttl` SHA-512 approvals, `capgate revoke`, OASIS **SARIF 2.1.0** (`--sarif`), Prometheus `/metrics?format=prometheus`, and `@sha256` / 40-char commit SHA pinning across `Dockerfile` and GitHub Actions CI.

---

## 4. Quick Start & Daily / CI Usage

```bash
make build
./bin/capgate help
```

```text
Usage:
  capgate start [--addr 127.0.0.1:4873] [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true] [--fail-mode closed|open] [--max-cache-mb 1024] [--max-audit-mb 10] [--max-concurrent-fetches 32] [--max-inflight-mb 256] [--allow-private-upstream=false] [--allowed-tarball-hosts ""] [--trust-proxy-headers=false] [--log-format text|json]
  capgate run [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true] [--fail-mode closed|open] [--ignore-scripts=true] -- <cmd> [args...]
  capgate inspect <tarball.tgz> [--json|--sarif]
  capgate diff <prev.tgz> <new.tgz> [--profile balanced|strict|audit-only] [--policy policy.json] [--json|--sarif]
  capgate approve <pkg>@<ver> --sha512 <hex> [--ttl 24h] [--by user] [--reason "..."] [--data-dir ~/.capgate]
  capgate revoke <pkg>@<ver> [--data-dir ~/.capgate]
  capgate allowlist [--json] [--data-dir ~/.capgate]
  capgate audit [--limit 20] [--verify] [--json] [--data-dir ~/.capgate]
  capgate bench [--concurrency 50] [--json]   # offline fixture smoke & latency tier suite
  capgate calibrate [--packages "lodash,axios,..."] [--packages-file list.txt] [--pairs 3] [--concurrency 8] [--profile balanced|strict] [--registry https://registry.npmjs.org] [--json]
  capgate version
```

### Zero-Config Ephemeral Wrapper (`capgate run`, Recommended)

```bash
# Injects ephemeral loopback NPM_CONFIG_REGISTRY and NPM_CONFIG_IGNORE_SCRIPTS=true
./bin/capgate run --profile strict -- npm install lodash zod axios

# Protect one-off npx MCP server launches
./bin/capgate run --profile strict -- npx -y @modelcontextprotocol/server-filesystem@latest /path/to/dir
```

### Offline Diffing, SARIF 2.1.0 & Hardened Docker Deployment

```bash
# Compute ΔCap+ verdict between two tarballs offline (SARIF 2.1.0 for GitHub Code Scanning)
./bin/capgate diff ./pkg-1.0.0.tgz ./pkg-1.0.1.tgz --profile strict --sarif > delta.sarif

# Run non-root distroless container (17.9 MB, read_only, cap_drop: ALL, --max-inflight-mb 256)
make docker && docker compose up -d

# Reproduce the air-gapped Datadog + GuardDog benchmark or large-scale live calibration
make bench-datadog
make calibrate-large
```

---

## 5. Honest Boundaries & Defense in Depth

`capgate` is a sub-millisecond static capability admission gate, **not** a runtime JavaScript VM sandbox:

- **Remaining static boundaries:**
  - **Custom JS bytecode VMs / runtime-computed obfuscation** that never touch `globalThis[...]`/`process[...]` or high-entropy literals cannot be fully resolved without symbolic/dynamic execution.
  - **Ordinary new C2 domains on already-coupled SDKs:** Surfaced in `DeltaReport.NewEgressHosts` and SARIF output; auto-quarantined when `quarantine_new_egress_hosts: true` is enabled with an `allowed_egress_hosts` allowlist in policy JSON, but not auto-blocked by default in `balanced` mode.
  - **Zero-code transitive wrappers:** Packages with zero local payloads that merely depend on a separate malicious child package (e.g., 7 of 8 `strict` misses in the Datadog corpus, also missed by GuardDog) are caught when the child tarball itself is fetched through `capgate`.
  - **Archives exceeding `MaxFiles` (`5,000`) or `MaxCompressedBytes` (`20 MiB`):** Mega-packages like `date-fns` (>5,000 files) or `next` (>20 MiB compressed) hit fail-closed resource limits by default to prevent zip-bomb DoS.
- **Recommended Defense in Depth:** Run `--profile balanced` for general developer velocity (or `--profile strict` with a curated `policy.json` in high-security CI), set `npm config set ignore-scripts true`, enforce frozen lockfiles (`npm ci`), and isolate MCP server execution with OS/container egress policies.
