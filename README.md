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

- [Architecture & Scaling Guide](docs/ARCHITECTURE.md) — full data-flow diagram, `policy.Engine` state machine, deployment patterns, and enterprise scaling path.
- [Threat Model](docs/THREAT_MODEL.md) — trust boundaries, attacker capabilities, mitigations, and explicit residual risks.
- Architecture Decision Records:
  - [ADR-001: Zero-Wait Capability Delta Over Time-Based Cooldowns](docs/adr/ADR-001-zero-wait-capability-delta.md)
  - [ADR-002: Zero-Dependency Go Binary with Filesystem CAS and JSONL Audit Log](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md)
  - [ADR-003: Static Structural Lexer Over Regex Matching or Dynamic Sandboxing](docs/adr/ADR-003-static-lexer-over-sandbox.md)
  - [ADR-004: Cross-Version Diffing for MCP Tool Descriptions and Bundled Agent Files](docs/adr/ADR-004-mcp-rugpull-defense.md)

---

## 3. Key Architectural Decisions

- **Zero-Dependency Go 1.26 (`go.mod` stdlib only):** Compiles cleanly to a single static binary (`CGO_ENABLED=0`) with zero third-party supply-chain exposure inside `capgate` itself.
- **Custom JS/TS/MJS/CJS Lexer + Constant Folding (`internal/lexer`, `internal/capability`):** Strips `//` and `/* ... */` comments with exact 1-based line numbers, handles regex/template literals, folds adjacent string concatenation (`"child_" + "process"`), catches computed bracket access (`process["env"]`, `globalThis["fetch"]`), and flags high-entropy/base64+exec/minified-blob obfuscation (`OBFUSCATION`).
- **CAS + Atomic JSON + JSONL Ledger (`internal/store`, `internal/tarball`):** Streams tarballs in memory via `compress/gzip` + `archive/tar` (never shelling out to `tar`), enforces zip-bomb `io.LimitReader` bounds and path-traversal/symlink checks, verifies npm SRI `sha512`, stores tarballs/fingerprints content-addressed under `~/.capgate`, writes `approvals.json` atomically (`Sync()` + `os.Rename`), and appends every verdict to `audit.jsonl`—avoiding CGO SQLite or external database daemons.
- **`singleflight` Request Coalescing (`internal/singleflight`):** Collapses concurrent `npm install` requests for the same `pkg@ver` into one upstream fetch and analysis pass, with panic/Goexit safety so waiting workers never deadlock.
- **Static Lexer Over Dynamic Sandboxing:** Sub-millisecond inline analysis with zero execution risk for untrusted code and no sleeper-evasion blind spots from `if (CI)` sandbox checks.
- **MCP Tool & `SKILL.md` Rug-Pull Diffing (`internal/mcpdiff`):** Extracts and cross-version diffs `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `mcp.json`, `.mcp.json`, and `server.tool(...)` / `registerTool(...)` descriptions for newly added URLs, prompt-injection/exfiltration phrases, sensitive paths, and hidden Unicode bidi/zero-width characters (`CapMCPRugPull`).

---

## 4. Verified MacBook Air Benchmarks (Offline Synthetic Corpus)

Measured via `./bin/capgate bench` on an Apple M-series MacBook Air (`darwin/arm64`, Go `1.26.4`).

> **Scope Note:** These numbers come from an **offline 16-case synthetic evaluation corpus (10 benign package updates + 6 real-world attack archetypes)** inside [`internal/eval`](internal/eval/eval.go)—not a live registry crawl. They measure `capgate`'s policy separation, CAS/cold analysis latency, and `singleflight` coalescing under deterministic synthetic tarballs.

### Summary Metrics

- **Benign Corpus:** 10 updates | False Positives: 0 (`0.0%` FPR)
- **Malicious Corpus:** 6 attacks | Detected: 6 (`100.0%` Recall)
- **Latency (Cold):** `p50 = 0.128 ms`, `p95 = 0.507 ms`
- **Latency (Cached CAS):** `p50 = 0.199 ms`
- **Singleflight Coalescing (50 concurrent workers):** `UpstreamCalls = 1`, `Shared = 49`

### Baseline Comparison

| Strategy | Benign FP | Benign FPR | Attacks Detected | Recall |
| --- | ---: | ---: | ---: | ---: |
| Plain 72h Cooldown | 8/10 | 80.0% | 5/6 | 83.3% |
| Single-Version Static Scanner | 4/10 | 40.0% | 2/6 | 33.3% |
| `capgate` (Zero-Wait ΔCap) | 0/10 | 0.0% | 6/6 | 100.0% |

*Attack archetypes evaluated:* `shai-hulud-worm` (`ENV_ACCESS,NET_EGRESS`), `phantom-gyp-miasma` (`PHANTOM_GYP`), `sleeper-provenance` (>72h sleeper + `SECRET_PATHS,NET_EGRESS`), `obfuscated-eval` (`CODE_EXEC,OBFUSCATION`), `slopsquat-expresss` (`NET_EGRESS,INSTALL_HOOK` + Levenshtein slopsquat), and `mcp-rug-pull` (`MCP_RUG_PULL` / `OBFUSCATION`).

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
  capgate start [--addr 127.0.0.1:4873] [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--osv=true] [--fail-mode closed|open] [--max-cache-mb 1024] [--max-audit-mb 10] [--trust-proxy-headers=false] [--log-format text|json]
  capgate run [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate] [--osv=true] [--fail-mode closed|open] [--ignore-scripts=true] -- <cmd> [args...]
  capgate inspect <tarball.tgz> [--json]
  capgate diff <prev.tgz> <new.tgz> [--json]
  capgate approve <pkg>@<ver> --sha512 <hex> [--by user] [--reason "..."] [--data-dir ~/.capgate]
  capgate allowlist [--json] [--data-dir ~/.capgate]
  capgate audit [--limit 20] [--json] [--data-dir ~/.capgate]
  capgate bench [--concurrency 50] [--json]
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
