# capgate

**Zero-wait Structural Capability-Delta ($\Delta\text{Cap}^+$) security proxy & CLI for `npm` and MCP (`npx`) ecosystems.**

> **Zero third-party Go dependencies (Go 1.26 stdlib only)** · **`17.6 MB` non-root distroless image** · **OASIS SARIF 2.1.0 & Prometheus native** · **Air-gapped Docker verified against 100 real Datadog npm malware samples**

`capgate` sits in front of `registry.npmjs.org` as a fail-closed HTTP reverse proxy and CLI. Instead of forcing every update through a blind 72-hour publish cooldown (which blocks emergency CVE patches yet misses sleeper attacks and compromised CI pipelines carrying valid Sigstore provenance), `capgate` fingerprints consecutive tarballs in milliseconds and computes **$\Delta\text{Cap}^+$**—letting zero-delta patches and CVE fixes through with **0-minute wait** while quarantining capability escalations, **Capability Shadowing** on privileged SDKs (`axios`), Phantom Gyp `binding.gyp` triggers, prebuilt `.node`/`.wasm` drops, and MCP `SKILL.md` rug-pulls.

📄 **Read the Full Research Paper & Guardrail Reference:** **[`docs/WHITEPAPER.md`](docs/WHITEPAPER.md)**

---

## Executive Scorecard (Docker-Verified `v0.4.0`)

| Benchmark | Metric | **`capgate v0.4.0` (`strict`)** | **`capgate v0.4.0` (`balanced`)** | **GuardDog 3.2.0 (`threat-*`)** | **GuardDog 3.2.0 (`all rules`)** |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Live npm Calibration (`N=60` pairs)** | Benign FPR *(95% Wilson CI)* | **0.0%** `[0.0%, 6.0%]` | **0.0%** `[0.0%, 6.0%]` | — | — |
| **Datadog Head-to-Head (`N=20` benign)** | Benign FPR *(95% Wilson CI)* | **0.0%** `[0.0%, 16.1%]` | **0.0%** `[0.0%, 16.1%]` | 25.0% `[11.2%, 46.9%]` | 85.0% `[64.0%, 94.8%]` |
| **Datadog Real Malware (`N=100`)** | Recall *(95% Wilson CI)* | **93.0%** `[86.3%, 96.6%]` | **85.0%** `[76.7%, 90.7%]` | 72.0% `[62.5%, 79.9%]` | 82.0% `[73.3%, 88.3%]` |
| **Statically Observable Malware (`N=93`)** | Recall *(excl. 7 zero-code stubs)* | **100.0%** (93/93) | **91.4%** (85/93) | 77.4% (72/93) | 88.2% (82/93) |
| **Combined (`N=120`)** | Precision / **F1 Score** | **100.0% / 96.4%** | **100.0% / 91.9%** | 93.5% / 81.4% | 82.8% / 82.4% |
| **Red-Team Evasion Matrix (`N=20`)** | Evasions Blocked | **20 / 20 (100.0%)** | **18 / 20 (90.0%)** | 9 / 20 (45.0%) | 9 / 20 (45.0%) |
| **Air-Gapped Scan Latency** | `p50` / `p95` / `p99` | **3.7 / 272.6 / 710.0 ms** | **3.7 / 272.6 / 710.0 ms** | 378.6 / 2,281.7 / 6,391.2 ms | 378.6 / 2,281.7 / 6,391.2 ms |
| **200-Worker Thundering Herd** | Upstream Deduplication | **1 upstream / 200 clients** (`p99 = 179.3 ms`, 99.5% coalesced) | — | — | — |
| **Native Go Fuzzing (3 targets)** | Crashes / Panics | **0 crashes across 3,097,071 execs** | — | — | — |

---

## 1. What Makes `capgate` Innovative ($\Delta\text{Cap}^+$)

Most supply-chain tools fall into one of two traps:
1. **Age-Based Cooldowns (`minimumReleaseAge: 72h`)** break developer velocity and **block emergency CVE patches**, while missing sleeper attacks (`>72h`) and compromised CI pipelines with valid Sigstore OIDC attestations.
2. **Single-Version Static Scanners (GuardDog, Semgrep)** inspect tarballs without history—flagging `vite` (6 threat rules), `dayjs`, `dotenv`, `fastify`, and `@modelcontextprotocol/sdk` at **25%–85% FPR**.

`capgate v0.4.0` advances capability diffing with **$\Delta\text{Cap}^+$** across five dimensions:

```text
ΔCap           = Capabilities(v_new) \ Capabilities(v_prev)        // Package capability escalation + behavioral source×sink coupling
ΔFileCoupling  = (|CoupledFiles(v_prev)| == 0) ∧ (|CoupledFiles(v_new)| >= 1)  // Defeats cross-file Capability Shadowing
ΔEgress        = SuspiciousEgress(v_new) \ SuspiciousEgress(v_prev) // Raw public IPs, webhooks, OAST/C2 on already-privileged SDKs (axios)
ΔScripts       = Mutated(preinstall | install | postinstall)       // Lifecycle script body mutations & shell downloaders
ΔMCP           = Diff(SKILL.md, AGENTS.md, CLAUDE.md, .cursor/rules, mcp.json, tool schemas)  // Agentic rug-pull & bidi Unicode defense
```

- **Zero-Wait Fast Lane (`ALLOW_FAST_LANE`):** When $\Delta\text{Cap}^+ = \emptyset$, updates and emergency CVE fixes (`lodash@4.18.1` / `CVE-2026-2950`) stream immediately with **0-minute wait**.
- **Defeats Capability Shadowing:** Even when an already-privileged package like `axios` *already* has `NET_EGRESS` and `ENV_ACCESS` (`ΔCap == NONE`), a trojanized update adding a raw public IP (`http://185.199.108.153/c2`), Discord/Telegram webhook, OAST sink, or newly co-locating source+sink inside a file is immediately **quarantined (`403 Forbidden`)** with `file:line` forensics.
- **Closes Real JS Evasion Vectors:** Zero-dependency JS/TS lexer decodes ECMAScript Unicode identifier escapes (`ev\u0061l`, `\u{72}equire`), folds static `[...].join()` / `.reverse().join()` arrays and local `const` string concatenations, statically decodes `Buffer.from(..., "base64"|"hex")` & `atob(...)` payloads, tracks ESM `createRequire` aliases, and catches `Reflect.construct(Function)`, `constructor.constructor`, `process.binding`, `.node` addons, `.wasm` binaries, and `binding.gyp` Phantom Gyp triggers.

---

## 2. Architecture & Request Admission Flow

```mermaid
flowchart LR
    Client["npm / pnpm / npx -y client"] -->|"GET packument or .tgz"| Proxy["capgate HTTP Proxy (:4873)"]
    Proxy -->|"Auth-partitioned cache & SHA-512 approval"| Store["CAS Store (~/.capgate)"]
    Proxy -->|"Coalesce by pkg@ver"| SF["singleflight.Group"]
    SF -->|"SSRF IP-pinned fetch + SRI sha512"| Upstream["registry.npmjs.org"]
    Upstream -->|"Bounded gzip/tar stream"| Analyzer["lexer + DeltaCap+ + mcpdiff"]
    SF -->|"1.5s fail-open query"| OSV["api.osv.dev"]
    Store -->|"Lookup trusted v_prev Fingerprint"| Analyzer
    Analyzer -->|"DeltaReport + FileCoupling + Egress"| Policy["policy.Engine.Evaluate"]
    OSV -->|"CVEList context"| Policy
    Policy -->|"ALLOW_FAST_LANE / APPROVED / WARN"| Allow["200 OK stream .tgz"]
    Policy -->|"QUARANTINE"| Block["403 Forbidden + ForensicLines + approve hint"]
    Allow & Block --> Audit["SHA-256 hash-chained audit.jsonl"]
```

### Deep-Dive Documentation
- **[Technical Whitepaper & Evaluation Report (`docs/WHITEPAPER.md`)](docs/WHITEPAPER.md)** — formal $\Delta\text{Cap}^+$ model, full Guardrail Catalog, Industry Comparison Matrix, 100-malware + 20-redteam + 60-calibration benchmarks with Wilson 95% CIs, and honest limitations.
- **[Engineering Case Studies (`docs/CASE_STUDIES.md`)](docs/CASE_STUDIES.md)** — real failure → fix → verified proof narratives.
- **[Architecture & Scaling Guide (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)** — data-flow internals, state machine, and org-wide mirror scaling path.
- **[Threat Model (`docs/THREAT_MODEL.md`)](docs/THREAT_MODEL.md)** — trust boundaries, attacker models, and residual risks.
- **Architecture Decision Records:** [ADR-001](docs/adr/ADR-001-zero-wait-capability-delta.md) · [ADR-002](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md) · [ADR-003](docs/adr/ADR-003-static-lexer-over-sandbox.md) · [ADR-004](docs/adr/ADR-004-mcp-rugpull-defense.md)

---

## 3. Production Guardrails at a Glance

- **SSRF & Network Hardening (`internal/proxy/ssrf.go`):** Pre-connect `net.Dialer.Control` IP pinning (blocks loopback, RFC1918, CGNAT against DNS rebinding), unconditional cloud metadata lock (`169.254.0.0/16`, `fe80::/10`), TLS >= 1.2, HTTPS downgrade block, per-hop redirect host allowlist, origin-scoped credential stripping, and SHA-256 auth-partitioned packument caching.
- **Fail-Closed Admission & Concurrency (`internal/proxy/proxy.go`):** Warm-cache and cold-cache authoritative SRI verification, `AnalyzerVersion = 3` cache invalidation, `pkg@version` identity binding, quarantined/blocked `v_prev` exclusion, detached `singleflight` (200 concurrent clients → 1 upstream fetch), and deadlock-free `--max-concurrent-fetches` semaphore.
- **Tamper-Evident CAS & Hash-Chained Audit (`internal/store/`):** Owner-only (`0700`/`0600`) storage, read-side SHA-512 verification on `GetTarball`, LRU disk eviction, token-verified cross-process locks, and fail-closed SHA-256 `prev_hash -> entry_hash` audit ledger verifiable via `capgate audit --verify`.
- **Policy Governance & CI Integration (`internal/policy/`, `internal/sarif/`):** `--profile balanced|strict|audit-only`, strict JSON policy files ([`policy/capgate.strict.json`](policy/capgate.strict.json)), time-bounded SHA-512 approvals (`--ttl 24h`), instant `capgate revoke`, OASIS **SARIF 2.1.0** output (`--sarif`), and Prometheus `/metrics?format=prometheus`.

---

## 4. Quick Start & Daily / CI Usage

### Build & CLI Reference

```bash
make build
./bin/capgate help
```

```text
Usage:
  capgate start [--addr 127.0.0.1:4873] [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true] [--fail-mode closed|open] [--max-cache-mb 1024] [--max-audit-mb 10] [--max-concurrent-fetches 32] [--allow-private-upstream=false] [--allowed-tarball-hosts ""] [--trust-proxy-headers=false] [--log-format text|json]
  capgate run [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true] [--fail-mode closed|open] [--ignore-scripts=true] -- <cmd> [args...]
  capgate inspect <tarball.tgz> [--json|--sarif]
  capgate diff <prev.tgz> <new.tgz> [--profile balanced|strict|audit-only] [--policy policy.json] [--json|--sarif]
  capgate approve <pkg>@<ver> --sha512 <hex> [--ttl 24h] [--by user] [--reason "..."] [--data-dir ~/.capgate]
  capgate revoke <pkg>@<ver> [--data-dir ~/.capgate]
  capgate allowlist [--json] [--data-dir ~/.capgate]
  capgate audit [--limit 20] [--verify] [--json] [--data-dir ~/.capgate]
  capgate bench [--concurrency 50] [--json]
  capgate calibrate [--packages "lodash,axios,..."] [--pairs 3] [--profile balanced|strict] [--registry https://registry.npmjs.org] [--json]
  capgate version
```

### Zero-Config Ephemeral Wrapper (`capgate run`, Recommended)

```bash
# Injects ephemeral loopback NPM_CONFIG_REGISTRY and NPM_CONFIG_IGNORE_SCRIPTS=true
./bin/capgate run --profile strict -- npm install lodash zod axios

# Protect one-off npx MCP server launches
./bin/capgate run --profile strict -- npx -y @modelcontextprotocol/server-filesystem@latest /path/to/dir
```

### Offline Inspection, Cross-Version Diffing & SARIF 2.1.0 for GitHub Code Scanning

```bash
# Inspect static capabilities, scripts, binding.gyp, egress sinks, and MCP artifacts
./bin/capgate inspect ./pkg-1.0.1.tgz --sarif > capgate.sarif

# Compute ΔCap+ verdict between two tarballs offline (strict mode + SARIF 2.1.0)
./bin/capgate diff ./pkg-1.0.0.tgz ./pkg-1.0.1.tgz --profile strict --sarif > delta.sarif
```

### Hardened Docker Deployment

```bash
make docker
docker compose up -d
# Runs non-root distroless (17.6 MB) with read_only, cap_drop: ALL, no-new-privileges, mem_limit: 512m
```

### Reviewing, Approving & Verifying Audit Integrity

```bash
# Pin time-bounded approval to an exact tarball SHA-512
./bin/capgate approve acme-mcp@1.4.2 --sha512 <sha512-hex> --ttl 24h --by secops --reason "Audited telemetry diff"

# Revoke approval or verify SHA-256 hash-chained audit ledger
./bin/capgate revoke acme-mcp@1.4.2
./bin/capgate audit --verify
```

---

## 5. Honest Boundaries & Defense in Depth

`capgate` is a sub-millisecond static capability admission gate, **not** a runtime JavaScript VM sandbox:

- **What `capgate v0.4.0` now catches (previously open gaps, now closed):** Unicode-escaped JS identifiers (`ev\u0061l`), `[...].join()` / `.reverse().join()` and `const a + b` module assembly, static `base64`/`hex` payload decoding, ESM `createRequire` aliases, `Reflect.construct`/`constructor.constructor`, precompiled `.node`/`.wasm` binaries, non-registry URL/git deps, and **Capability Shadowing** (intra-file source+sink co-location and raw-IP/webhook/OAST sinks on already-privileged SDKs).
- **Remaining theoretical static boundaries:**
  - **Runtime-computed obfuscation:** Custom JS bytecode VMs or dynamic runtime XOR loops that never materialize literal module names or URLs (mitigated via entropy/minified-blob heuristics and `strict` quarantine on `OBFUSCATION`).
  - **Non-blocklisted custom C2 domains on already-coupled SDKs:** Surfaced in `DeltaReport.NewEgressHosts` and SARIF output, but not auto-blocked in `balanced` mode to keep FPR at `0.0%`.
  - **Zero-code transitive wrappers:** Packages with zero local payloads that merely depend on a separate malicious child package (quarantined when the child tarball is fetched through `capgate`).
- **Recommended Defense in Depth:** Run `--profile strict`, set `npm config set ignore-scripts true`, enforce frozen lockfiles (`npm ci`), and isolate MCP server execution with OS/container egress policies.
