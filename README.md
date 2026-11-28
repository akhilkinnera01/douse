# capgate

**Zero-wait, capability-delta (`ΔCap`) security proxy for `npm` and MCP (`npx`) packages.**

`capgate` sits in front of `registry.npmjs.org` as a zero-dependency Go HTTP proxy and CLI. Instead of forcing every package update through a blind 24–72 hour publish cooldown, `capgate` inspects each tarball in milliseconds and computes the **Capability Delta** (`ΔCap`) between the previous known version and the incoming version—letting zero-delta patches and emergency CVE fixes through immediately while quarantining capability escalations, `binding.gyp` install triggers, slopsquats, and MCP tool/`SKILL.md` rug-pulls.

---

## 1. What & Why (Late 2026 Motivation)

Time-based npm publish cooldowns (e.g., `minimumReleaseAge: 72h`) were built for a slower ecosystem. In late 2026, they fail on both sides of the security/velocity trade-off:

- **Daily AI SDK & MCP Churn:** Agent frameworks, provider adapters, and `npx -y <mcp>@latest` tool servers routinely ship multiple legitimate patch releases per day. A 72-hour gate stalls active development until teams disable it.
- **The CVE Emergency Patch Paradox:** When a critical CVE fix ships at `T+0`, a 72-hour cooldown blocks the remediation for three days—forcing operators to choose between staying vulnerable or punching bypasses through policy.
- **Sleeper Updates:** Patient attackers publish benign versions or wait >72 hours after compromising a maintainer token before shipping the payload, sailing straight past age checks.
- **OIDC Provenance Camouflage:** Compromised GitHub Actions workflows (`pull_request_target`, poisoned build caches, stolen repo secrets) produce malicious tarballs carrying **100% valid Sigstore provenance attestations**.
- **Phantom Gyp (`binding.gyp`):** A package with **zero `"scripts"` in `package.json`** can still run arbitrary commands during `npm install` simply by dropping a `binding.gyp` file into the archive, which triggers `node-gyp rebuild`.

`capgate` solves capability-intent ambiguity with **Zero-Wait Capability Delta (`ΔCap`)**:

```text
ΔCap = Capabilities(v_new) &^ Capabilities(v_prev)
```

A patch that introduces no new dangerous primitives (`ΔCap == NONE` and no MCP diff) enters **`ALLOW_FAST_LANE`** with **0-minute wait**, regardless of publish age. An update that newly couples credential/env access (`ENV_ACCESS` / `SECRET_PATHS`) with `NET_EGRESS` or `CODE_EXEC`, adds `INSTALL_HOOK` or `PHANTOM_GYP`, pairs `OBFUSCATION` with `CODE_EXEC`, or mutates agent instructions (`MCP_RUG_PULL`) is immediately **`QUARANTINE`**d with `file:line` forensics—even if it is 30 days old and signed with Sigstore.

---

## 2. How It Works & Architecture

```mermaid
flowchart LR
    Client["npm / pnpm / npx -y client"] -->|"GET packument or .tgz"| Proxy["capgate HTTP Proxy (:4873)"]
    Proxy -->|"Check SHA-512 approval"| Store["CAS Store (~/.capgate)"]
    Proxy -->|"Coalesce by pkg@ver"| SF["singleflight.Group"]
    SF -->|"1 upstream fetch"| Upstream["registry.npmjs.org"]
    Upstream -->|"Bounded gzip/tar stream + SRI sha512"| Analyzer["lexer + capability + mcpdiff"]
    SF -->|"1.5s fail-open query"| OSV["api.osv.dev"]
    Store -->|"Lookup v_prev Fingerprint"| Analyzer
    Analyzer -->|"Compute DeltaReport"| Policy["policy.Engine.Evaluate"]
    OSV -->|"CVEList context"| Policy
    Policy -->|"ALLOW_FAST_LANE / ALLOW_APPROVED / ALLOW_WARN"| Allow["200 OK stream .tgz"]
    Policy -->|"QUARANTINE"| Block["403 Forbidden + ForensicLines + approve hint"]
```

Deep-dive documentation:

- [Engineering Case Studies](docs/CASE_STUDIES.md) — verified live calibration, closed evasion vectors, 1.53M-exec fuzzing, and hardened container proof.
- [Architecture & Scaling Guide](docs/ARCHITECTURE.md) — full data-flow diagram, `policy.Engine` state machine, deployment patterns, and enterprise scaling path.
- [Threat Model](docs/THREAT_MODEL.md) — trust boundaries, attacker capabilities, mitigations, and explicit residual risks.
- Architecture Decision Records:
  - [ADR-001: Zero-Wait Capability Delta Over Time-Based Cooldowns](docs/adr/ADR-001-zero-wait-capability-delta.md)
  - [ADR-002: Zero-Dependency Go Binary with Filesystem CAS and JSONL Audit Log](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md)
  - [ADR-003: Static Structural Lexer Over Regex Matching or Dynamic Sandboxing](docs/adr/ADR-003-static-lexer-over-sandbox.md)
  - [ADR-004: Cross-Version Diffing for MCP Tool Descriptions and Bundled Agent Files](docs/adr/ADR-004-mcp-rugpull-defense.md)

---

## 3. Key Architectural Decisions & Strict Production Guardrails

- **Zero-Dependency Go 1.26 (`go.mod` stdlib only):** Compiles cleanly to a single static binary (`CGO_ENABLED=0`) with zero third-party supply-chain exposure inside `capgate` itself.
- **SSRF-Safe Egress & Fail-Closed Integrity (`internal/proxy/ssrf.go`):** Enforces `net.Dialer.Control` IP filtering right before socket `connect()` (blocking loopback, RFC1918, CGNAT, and `169.254.169.254` cloud metadata against DNS rebinding), TLS >= 1.2, HTTPS downgrade rejection, redirect cap (5), upstream/CDN tarball host allowlists, mandatory SRI/shasum verification in `--fail-mode closed`, detached `singleflight` contexts, and a concurrency semaphore (`--max-concurrent-fetches`).
- **Hardened Tarball Inspector & Static Lexer (`internal/tarball`, `internal/lexer`, `internal/capability`):** Streams tarballs in memory via `compress/gzip` + `archive/tar` with zip-bomb `io.LimitReader` bounds and path/symlink/hardlink validation; retains `.js/.ts/.mjs/.cjs/.jsx/.tsx/.mts/.cts` plus bounded extensionless `#!` CLI scripts; detects prebuilt `.node` native addons (`CapNativeBinary`), `.wasm` modules, non-registry URL/git dependency smuggling, bare `Function()`, prototype-chain `constructor.constructor()`, `process.binding`/`dlopen`, `worker_threads`, `String.fromCharCode` floods, and high-entropy/base64+exec obfuscation. Fuzz-tested to **1.53M+ executions with 0 crashes**.
- **Tamper-Evident CAS & Hash-Chained Audit Ledger (`internal/store`):** Owner-only (`0700`/`0600`) storage, per-subsystem `RWMutex`es + cross-process lockfiles, read-side SHA-512 verification on `GetTarball`, LRU disk-quota eviction (`--max-cache-mb`), and a **SHA-256 `prev_hash -> entry_hash` chain** across rotated `audit.jsonl` files verifiable via `capgate audit --verify`.
- **Declarative Policy Profiles & Expiring Approvals (`internal/policy`, `policy/capgate.strict.json`):** Supports `--profile balanced|strict|audit-only`, strict JSON policy files (`blocked_packages`, `deny_capabilities`), time-bounded SHA-512 approvals (`--ttl 24h`), and instant revocation (`capgate revoke`).
- **MCP Tool & Agent Rules Rug-Pull Diffing (`internal/mcpdiff`):** Extracts and cross-version diffs `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `copilot-instructions.md`, `llms.txt`, `mcp.json`, `.mcp.json`, and `server.tool(...)` / `registerTool(...)` descriptions for newly added URLs, prompt-injection/exfiltration phrases, sensitive paths, and hidden Unicode bidi/zero-width characters (`CapMCPRugPull`).

---

## 4. Verified Docker Benchmarks (Live Registry + Sealed Offline Container)

### A. Real-World Zero-Execution Calibration (`capgate calibrate`)

Measured directly against live `registry.npmjs.org` across **39 consecutive stable release pairs** of 13 high-churn, capability-rich packages (`lodash`, `zod`, `axios`, `express`, `chalk`, `commander`, `dotenv`, `ws`, `esbuild`, `vite`, `react-dom`, `@anthropic-ai/sdk`, `@modelcontextprotocol/sdk`) inside Docker with zero JS execution:

| Policy Profile | Release Pairs | Fast-Lane | Quarantined (FP) | FPR | Static Inspect p50 | Static Inspect p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `balanced` | 39 | 39 | 0 | **0.0%** | 46.47 ms | 246.73 ms |
| `strict` (zero unreviewed cap creep) | 39 | 39 | 0 | **0.0%** | 44.21 ms | 260.37 ms |

*Live `npm install` Docker smoke (`node:24-alpine`, `capgate run -- npm install --ignore-scripts lodash zod axios @modelcontextprotocol/sdk`):* **109/109 packages** installed via `ALLOW_FAST_LANE` (`0` FP, live OSV CVE annotations confirmed for `lodash@4.18.1` / `CVE-2026-2950`).

### B. Sealed Offline Container Adversarial Benchmark (`capgate bench`)

Measured via `/capgate bench` inside a sealed `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=128 --memory=256m` distroless container (21 deterministic cases: 10 benign updates + 11 real-world 2025–2026 attack archetypes):

- **Benign Corpus:** 10 updates | False Positives: 0 (`0.0%` FPR)
- **Malicious Corpus:** 11 attacks | Detected: 11 (`100.0%` Recall)
- **Latency (Cold):** `p50 = 0.040 ms`, `p95 = 0.110 ms` | **Cached CAS:** `p50 = 0.024 ms`
- **Singleflight Coalescing (50 concurrent workers):** `UpstreamCalls = 1`, `Shared = 49`
- **Native Fuzzing (`go test -fuzz`):** `FuzzExtractTokens` (`631,519` execs) + `FuzzInspectBytes` (`903,885` execs) = **0 crashes, 0 limit escapes**

| Strategy | Benign FP | Benign FPR | Attacks Detected | Recall |
| --- | ---: | ---: | ---: | ---: |
| Plain 72h Cooldown | 8/10 | 80.0% | 7/11 | 63.6% |
| Single-Version Static Scanner | 4/10 | 40.0% | 3/11 | 27.3% |
| `capgate` (Zero-Wait ΔCap) | 0/10 | 0.0% | 11/11 | 100.0% |

*11 attack archetypes evaluated:* `shai-hulud-worm`, `phantom-gyp-miasma`, `sleeper-provenance` (>72h), `obfuscated-eval`, `slopsquat-expresss`, `mcp-rug-pull`, `native-addon-drop` (>72h `.node`), `bin-shebang-exfil` (extensionless `bin/fmt`), `constructor-chain-eval` (>72h `({}).constructor.constructor` + `fromCharCode`), `remote-url-dep-smuggle`, and `cursor-rules-rugpull` (>72h `.cursor/rules/*.mdc`).

### C. Sealed Air-Gapped Datadog Malware + GuardDog Head-to-Head (`--network=none --read-only`)

Evaluated statically inside a sealed `--network=none --read-only --cap-drop=ALL --tmpfs /tmp:rw,noexec,nosuid` container (zero Node/npm runtime, zero host malware files) across **10 real benign npm release pairs + 20 real malicious npm samples** from `DataDog/malicious-software-packages-dataset`:

| Strategy | Benign FP | Benign FPR | Real Malware Detected | Recall | Precision | F1 | p95 Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Datadog GuardDog 3.2.0 (`threat-*` only) | 2/10 | 20.0% | 16/20 | 80.0% | 88.9% | 84.2% | 2,151.6 ms |
| `capgate v0.3.0` (`balanced`) | **0/10** | **0.0%** | **19/20** | **95.0%** | **100.0%** | **97.4%** | **235.0 ms** |
| `capgate v0.3.0` (`strict`) | **0/10** | **0.0%** | **20/20** | **100.0%** | **100.0%** | **100.0%** | **235.0 ms** |

*(Full per-sample analysis, including where GuardDog beats `capgate balanced` on brand-new single-version obfuscated packages, is in [docs/CASE_STUDIES.md](docs/CASE_STUDIES.md).)*

---

## 5. Realistic Daily & CI Usage

### Build & CLI Reference

```bash
make build
./bin/capgate help
```

```text
capgate — zero-wait capability-delta security proxy for npm

Usage:
  capgate start [--addr 127.0.0.1:4873] [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true] [--fail-mode closed|open] [--max-cache-mb 1024] [--max-audit-mb 10] [--max-concurrent-fetches 32] [--allow-private-upstream=false] [--allowed-tarball-hosts ""] [--trust-proxy-headers=false] [--log-format text|json]
  capgate run [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true] [--fail-mode closed|open] [--ignore-scripts=true] -- <cmd> [args...]
  capgate inspect <tarball.tgz> [--json]
  capgate diff <prev.tgz> <new.tgz> [--profile balanced|strict|audit-only] [--policy policy.json] [--json]
  capgate approve <pkg>@<ver> --sha512 <hex> [--ttl 24h] [--by user] [--reason "..."] [--data-dir ~/.capgate]
  capgate revoke <pkg>@<ver> [--data-dir ~/.capgate]
  capgate allowlist [--json] [--data-dir ~/.capgate]
  capgate audit [--limit 20] [--verify] [--json] [--data-dir ~/.capgate]
  capgate bench [--concurrency 50] [--json]
  capgate calibrate [--packages "lodash,axios,..."] [--pairs 3] [--profile balanced|strict] [--registry https://registry.npmjs.org] [--json]
  capgate version
```

### Zero-Config Ephemeral Wrapper (`capgate run`, Recommended)

Run `npm`, `pnpm`, or `npx` through an isolated, per-command loopback proxy (`127.0.0.1:0`) without modifying `~/.npmrc`:

```bash
# Automatically injects NPM_CONFIG_REGISTRY and NPM_CONFIG_IGNORE_SCRIPTS=true
./bin/capgate run -- npm install lodash zod

# Protect one-off npx MCP launches
./bin/capgate run -- npx -y @modelcontextprotocol/server-filesystem@latest /path/to/dir
```

### Persistent Local Developer Proxy (`~/.npmrc` or per-command)

Start the proxy on loopback (loopback `127.0.0.1:4873` is the default; supports `/-/ping`, `/-/v1/search`, `npm audit` passthrough, and Prometheus metrics via `/metrics?format=prometheus`):

```bash
./bin/capgate start --addr 127.0.0.1:4873 --fail-mode closed --max-cache-mb 1024
```

Route npm/pnpm globally via `~/.npmrc`:

```ini
registry=http://127.0.0.1:4873
```

Or per invocation without touching global config:

```bash
npm install --registry=http://127.0.0.1:4873
```

### Docker & Remote Smoke Testing (GitHub Actions / Google Colab)

Build and run the hardened non-root distroless container (`USER nonroot:nonroot`):

```bash
make docker
docker run --rm -p 127.0.0.1:4873:4873 -v capgate-data:/var/lib/capgate capgate:local
```

- **GitHub Actions (`.github/workflows/ci.yml`):** Runs `go vet`, `go test -race`, `capgate bench`, a live `capgate run -- npm install --ignore-scripts lodash zod` smoke test on an ephemeral Ubuntu runner, and `docker build`.
- **Google Colab (`scripts/colab_benign_smoke.ipynb`):** Standalone notebook for remote benign npm compatibility testing off your workstation (do not mount Drive or run malware datasets on Colab).

### Local Tarball Inspection & Cross-Version Diffing

```bash
# Inspect static capabilities, scripts, binding.gyp, and MCP artifacts of one tarball
./bin/capgate inspect ./pkg-1.0.1.tgz

# Compute ΔCap and policy verdict between two tarballs offline
./bin/capgate diff ./pkg-1.0.0.tgz ./pkg-1.0.1.tgz
```

### Reviewing & Approving a Quarantined Package

When `capgate` returns `403 Forbidden` (`QUARANTINE`), it emits pinned `file:line — reason [snippet]` `ForensicLines` and the exact SHA-512 approval command. After verifying the diff:

```bash
# Pin approval to the exact tarball SHA-512 (not just pkg@version)
./bin/capgate approve acme-mcp@1.4.2 --sha512 <sha512-hex> --by akhil --reason "Verified new telemetry endpoint"

# View approved SHA-512 pins and recent decision ledger
./bin/capgate allowlist
./bin/capgate audit --limit 20
```

---

## 6. How to Scale This

`capgate` runs zero-infra on a laptop (`CAS + JSONL`), and every component upgrades cleanly to an organization-wide CI/CD registry mirror:

| Layer | Local Laptop Daemon (`~/.capgate`) | Org-Wide CI Registry Mirror |
| --- | --- | --- |
| **Proxy Tier** | Single `capgate start` process on loopback | Stateless Go `capgate` replicas behind Envoy / ALB (OIDC/mTLS auth) |
| **Coalescing** | In-process `singleflight.Group` | Consistent-hash routing by `pkg@ver` + Redis `SET NX` distributed lock |
| **Tarball & Fingerprint CAS** | Local filesystem `tarballs/` & `fingerprints/` | S3 / GCS content-addressed bucket (`sha512/<2hex>/<hex>`) + pod NVMe LRU |
| **Policy Ledger & Audit** | `latest_index.json` + `approvals.json` + `audit.jsonl` | PostgreSQL (`(package, version, sha512)` primary keys) + Kafka / OTel audit stream |
| **Quarantine Approvals** | CLI `capgate approve ... --sha512 ...` | Slack / GitHub PR webhook posting `ForensicLines` for security sign-off |

---

## 7. Honest Cons, Blind Spots & How to Be Careful

`capgate` is a fast static capability gate, **not** an omniscient runtime sandbox. Know its boundaries before deploying it:

- **What `capgate` does NOT catch:**
  - **Dynamic runtime reflection:** Multi-step array joins (`["ch","ild","_pr","ocess"].join("")`), `String.fromCharCode` decoders, `Proxy` traps, or `global[computedKey]` expressions evaluated only at runtime.
  - **Precompiled native `.node` binaries:** Native C++ addons shipped as prebuilt binaries (without a `binding.gyp` or install hook) are not disassembled.
  - **Zero-delta semantic logic bombs:** If `v_prev` already held `ENV_ACCESS` and `NET_EGRESS` (e.g., an HTTP SDK), changing a destination endpoint in `v_new` yields `ΔCap == NONE` (`ALLOW_FAST_LANE`).
- **Operational Friction & False Positives:**
  - **Minified / bundled packages:** Single-line bundles (`> 10 KB` on `<= 3` lines) or base64 assets paired with `CODE_EXEC` can trigger `OBFUSCATION` and require one-time `--sha512` approval.
  - **Cold-cache `v_prev` fetch latency:** On a cold store, evaluating an update requires fetching and fingerprinting `v_prev` alongside `v_new` (cache `~/.capgate` in CI to amortize this).
  - **Lockfile exact-pin conflicts:** When `package-lock.json` / `pnpm-lock.yaml` pins a quarantined version, `npm ci` fails fast with `403` rather than silently downgrading (even if `dist-tags.latest` is rewritten); review `ForensicLines` and update the lockfile or approve the exact SHA-512.
- **How to Run Safely (Defense in Depth):**
  - Disable lifecycle scripts globally where possible: `npm config set ignore-scripts true`.
  - Enforce strict lockfiles in CI (`npm ci` / `pnpm install --frozen-lockfile`).
  - Pair `capgate` with OS/container network egress allowlists and filesystem sandboxing for MCP server processes.
