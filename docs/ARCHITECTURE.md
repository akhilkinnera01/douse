# `capgate` Architecture

**`capgate`** is a local-first, zero-dependency Go security proxy for npm and Model Context Protocol (`npx` / MCP) registries. Instead of blindly imposing multi-day publish cooldowns, `capgate` performs **Zero-Wait Capability Delta (`ΔCap`) Analysis** on every requested package tarball in real time, gating installs on *what new security-relevant primitives were introduced* rather than *how many hours ago the tarball was published*.

---

## 1. What & Why: Beyond Publish-Time Cooldowns

### Why 2025-Style 72-Hour Cooldowns Fail in Late 2026

Time-based publish cooldowns (e.g., `minimumReleaseAge: 4320` minutes in `pnpm` / Yarn / Renovate) were designed around a simpler assumption: if a maintainer account is hijacked, the registry will yank the malicious version within 72 hours. In practice, that heuristic breaks down across five modern failure modes:

1. **Daily AI SDK & MCP Velocity:** AI agent SDKs, provider adapters, and MCP server packages (`@modelcontextprotocol/sdk`, tool servers, agent wrappers) ship multiple releases per day. Blocking every patch for 72 hours forces teams either to bypass the cooldown entirely or to fall behind on protocol and model compatibility fixes.
2. **The CVE Emergency Patch Paradox:** When a critical vulnerability drops in a transitive dependency and a patched release is published at `T+0`, a 72-hour cooldown forces security engineers into an absurd choice: stay vulnerable to a known exploit for three days, or disable the cooldown globally and open the door to unvetted releases.
3. **Sleeper Updates & Patient Attackers:** Compromised maintainer sessions or automated CI tokens that wait 72+ hours (or publish a benign `v1.4.1` to reset suspicion before shipping `v1.4.2` after the window) bypass age-based gates completely without triggering any time-based alarm.
4. **Valid-Sigstore OIDC Hijacks:** Trusted Publishing (npm provenance via GitHub Actions OIDC + Sigstore) verifies *who* ran the workflow and *which repository* built the tarball—not *what the code does*. If an attacker compromises a GitHub Actions workflow (`pull_request_target`, cache poisoning, or stolen repo secret), the resulting malicious tarball carries a **100% valid Sigstore provenance attestation**.
5. **Phantom Gyp (`binding.gyp`):** A package with **zero `"scripts"` in `package.json`** can still achieve arbitrary native code execution at `npm install` time. When `npm` sees a `binding.gyp` file anywhere in the unpacked tarball (or `"gypfile": true`), it automatically synthesizes and runs `node-gyp rebuild` during install—even if `package.json` declares no `preinstall`/`install`/`postinstall` hooks.

### How Zero-Wait `ΔCap` Solves Capability-Intent Ambiguity

When `pkg@v_new` is published, `capgate` compares its static capability `Fingerprint` against the last known-good version `pkg@v_prev` (or evaluates it from scratch if `v_prev` is absent):

```
ΔCap = Capabilities(v_new) &^ Capabilities(v_prev)
```

Using the `Capability` bitmask defined in [`internal/model/model.go`](../internal/model/model.go):

| Bitmask Constant | String Name | What It Captures |
| --- | --- | --- |
| `CapEnvAccess` | `ENV_ACCESS` | `process.env`, `process["env"]`, `os.homedir()`, `os.userInfo()`, `Deno.env` |
| `CapSecretPaths` | `SECRET_PATHS` | References/strings matching `.ssh`, `.aws`, `.npmrc`, `.claude`, `.cursor`, `mcp.json`, `id_rsa`, `GITHUB_TOKEN`, `NPM_TOKEN`, `AWS_SECRET` |
| `CapNetEgress` | `NET_EGRESS` | `fetch`, `globalThis["fetch"]`, `XMLHttpRequest`, `WebSocket`, `http`/`https`/`node:http`/`node:https`/`net`/`dns`/`dgram`/`undici` |
| `CapCodeExec` | `CODE_EXEC` | `child_process`/`node:child_process`, `vm`/`node:vm`, `eval(`, `new Function(`, `WebAssembly.instantiate` |
| `CapInstallHook` | `INSTALL_HOOK` | Lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) in `package.json` |
| `CapPhantomGyp` | `PHANTOM_GYP` | Presence of `binding.gyp` (or gyp native build trigger) |
| `CapObfuscation` | `OBFUSCATION` | High Shannon-entropy literals (`>= 4.5` bits/char, `len >= 40`), `Buffer.from(..., "base64")`/`atob(` paired with exec/eval/require, `String.fromCharCode` floods, or single-line minified blobs (`> 10KB` on `<= 3` lines) |
| `CapMCPRugPull` | `MCP_RUG_PULL` | Newly injected URLs, exfiltration/prompt-injection phrases, sensitive paths, or hidden Unicode bidi/zero-width characters in MCP tool schemas or `SKILL.md` / `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` / `.cursorrules` / `.cursor/rules/*.mdc` / `mcp.json` |
| `CapNativeBinary` | `NATIVE_BINARY` | Precompiled native `.node` addon binary bundled in the archive (quarantined when newly introduced; zero-delta patches on existing native packages stay in the fast lane) |

**Result:**
- A benign patch or emergency CVE fix that introduces **zero new capabilities** (`delta.Added == 0` and no `MCPDiffs`) enters **`ALLOW_FAST_LANE`** in milliseconds—**0-minute wait**, even 10 seconds after publish.
- A compromised release (even with valid Sigstore provenance or >72h age) that newly couples credential/env access (`CapEnvAccess` | `CapSecretPaths`) with network egress or execution (`CapNetEgress` | `CapCodeExec`), adds an install hook / `binding.gyp`, combines obfuscation with execution, or mutates MCP agent instructions hits **`QUARANTINE`** immediately with exact `file:line` forensic evidence and a SHA-512 approval command.

---

## 2. End-to-End Architecture & Data Flow

### (a) HTTP Proxy, `singleflight`, Streaming Tarball, `ΔCap`, and CAS Pipeline

```mermaid
flowchart LR
    Client["npm / pnpm / npx -y client"] -->|"GET /pkg/-/pkg-ver.tgz or packument"| Proxy["capgate HTTP Proxy"]
    Proxy -->|"Check approval by exact SHA-512"| StoreRead["CAS Store (~/.capgate)"]
    Proxy -->|"Coalesce concurrent requests by pkg@ver"| SF["singleflight.Group"]
    SF -->|"1 leader fetches if cache miss"| Upstream["Upstream npm Registry"]
    Upstream -->|"Bounded io.LimitReader .tgz stream"| Tar["tarball Inspector (compress/gzip + archive/tar)"]
    Tar -->|"Verify npm SRI sha512 and zip-bomb/traversal limits"| Lex["lexer + capability Analyzer"]
    Tar -->|"Extract SKILL.md / mcp.json / MCP tools"| MCPDiff["mcpdiff Engine"]
    SF -->|"Best-effort bounded query (1.5s timeout)"| OSV["osv.dev Client"]
    StoreRead -->|"Lookup v_prev Fingerprint via latest_index.json"| Lex
    Lex -->|"Build Fingerprint and compute DeltaReport"| Policy["policy.Engine.Evaluate"]
    MCPDiff -->|"Populate MCPDiffs"| Policy
    OSV -->|"Populate CVEList (fail-open)"| Policy
    Policy -->|"Persist Fingerprint, Tarball, AuditEvent"| StoreWrite["CAS + audit.jsonl"]
    Policy -->|"ALLOW_FAST_LANE / ALLOW_APPROVED / ALLOW_WARN"| Client200["200 OK stream .tgz"]
    Policy -->|"QUARANTINE"| Client403["403 Forbidden + ForensicLines + approve hint"]
```

#### Component Responsibilities

1. **HTTP Proxy & Packument Rewriter:** Accepts npm registry HTTP requests from `npm`, `pnpm`, `yarn`, or `npx`. Packument metadata responses are rewritten so tarball download URLs route back through `capgate`, while `dist.integrity` (`sha512-...`) is preserved for SRI verification.
2. **Coalescing (`internal/singleflight`):** When `npm install` or CI workers resolve the same `pkg@ver` concurrently across dozens of goroutines, `singleflight.Group.Do` ensures the upstream fetch, decompression, and static analysis execute **once** per key (with panic recovery so waiting callers never deadlock).
3. **Streaming Tarball Inspector (`internal/tarball`):** Processes `.tgz` streams purely in memory with stdlib `compress/gzip` and `archive/tar`, never invoking `tar` subprocesses. Enforces strict zip-bomb bounds (`MaxCompressedBytes`, `MaxUncompressedBytes`, `MaxFiles`, `MaxSingleFileBytes` via `io.LimitReader`) and rejects `..`, absolute paths, and escaping symlinks/hardlinks before reading file contents.
4. **Zero-Dep Lexer & Capability Analyzer (`internal/lexer`, `internal/capability`):** Strips `//` and `/* ... */` comments with accurate 1-based line tracking, preserves strings/template literals/regexes, performs constant folding across adjacent string concatenation (e.g., `"child_" + "process"`), detects computed bracket access (`process["env"]`, `globalThis["fetch"]`), measures Shannon entropy, and emits pinned `model.Evidence` structs plus `model.MCPArtifact` records.
5. **MCP Diff & OSV Enrichment (`internal/mcpdiff`, `internal/osv`):** Diffs agent-facing artifacts (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `mcp.json`, and registered MCP tool descriptions) between `v_prev` and `v_new`, and queries `api.osv.dev` (`POST /v1/query`) with a 1.5s bounded timeout and fail-open TTL cache so offline or slow OSV responses never stall installs.
6. **Content-Addressed Store & Tamper-Evident Audit Log (`internal/store`):** Pure Go, zero-CGO storage layout under a configurable `baseDir` (default `~/.capgate`, owner-only `0700`/`0600` permissions, per-subsystem `RWMutex`es + cryptographic owner-token cross-process lockfiles):
   - `tarballs/sha512/<2hex>/<hex>.tgz` (bounded by configurable LRU disk quota `--max-cache-mb`, default `1024 MiB`, re-verified with SHA-512 on read)
   - `fingerprints/sha512/<2hex>/<hex>.json` (stamped with `AnalyzerVersion` so analyzer upgrades automatically invalidate stale cache entries; requested `pkg@version` bound at evaluation time)
   - `latest_index.json` (`pkg@version` -> `sha512` hex for `v_prev` resolution)
   - `approvals.json` (atomic temp-file + `Sync()` + `os.Rename` persistence of `model.ApprovalRecord` with optional `ExpiresAt` TTL and `capgate revoke`)
   - `audit.jsonl` (append-only SHA-256 `prev_hash -> entry_hash` chained `model.AuditEvent` stream with cross-process lock serialization, size rotation `--max-audit-mb`, and `capgate audit --verify`)
7. **Resilience, Egress Guardrails & Observability (`internal/proxy`, `internal/policy`):** `net.Dialer.Control` SSRF IP guard (blocking loopback/RFC1918/CGNAT/cloud metadata `169.254.169.254` against DNS rebinding), redirect host allowlist + HTTPS downgrade rejection, auth-partitioned `packCache`, fail-closed SRI verification on both cold and warm hits, detached `singleflight` contexts, concurrency semaphore (`--max-concurrent-fetches`), declarative policy profiles (`--profile balanced|strict|audit-only`, `--policy`), and Prometheus exposition at `GET /metrics?format=prometheus`.

---

### (b) Policy Decision State Machine

The policy engine (`internal/policy`) maps `(delta, next, prev, approval, cves)` deterministically to one of the four `model.DecisionKind` states:

```mermaid
stateDiagram-v2
    [*] --> CheckApproval: Evaluate(delta, next, prev, approval, cves)

    CheckApproval --> ALLOW_APPROVED: approval matches next.SHA512
    CheckApproval --> HardQuarantine: no matching SHA-512 approval

    state HardQuarantine {
        [*] --> RuleCheck
        RuleCheck --> Triggered: BehavioralCoupling is true
        RuleCheck --> Triggered: Added has INSTALL_HOOK or PHANTOM_GYP
        RuleCheck --> Triggered: Added has OBFUSCATION and next has CODE_EXEC
        RuleCheck --> Triggered: MCPDiffs non-empty
        RuleCheck --> Triggered: prev is nil and slopsquat or install-hook or env+net
        RuleCheck --> Clean: no hard-quarantine trigger
        Triggered --> [*]
        Clean --> [*]
    }

    HardQuarantine --> QUARANTINE: Triggered -> HTTP 403 + ForensicLines
    HardQuarantine --> CheckDelta: Clean

    CheckDelta --> ALLOW_WARN: delta.Added != 0 (non-coupled capability)
    CheckDelta --> ALLOW_FAST_LANE: delta.Added == 0 (0-minute instant allow)

    ALLOW_APPROVED --> [*]
    QUARANTINE --> [*]
    ALLOW_WARN --> [*]
    ALLOW_FAST_LANE --> [*]
```

#### Decision Semantics

| `model.DecisionKind` Constant | String Value | HTTP Outcome | Trigger Condition | Operational Meaning |
| --- | --- | --- | --- | --- |
| `DecisionAllowApproved` | `ALLOW_APPROVED` | `200 OK` | `approval != nil && approval.SHA512 == next.SHA512` | Human explicitly audited and pinned this exact tarball digest via `capgate approve <pkg>@<ver> --sha512 <hash>`. |
| `DecisionQuarantine` | `QUARANTINE` | `403 Forbidden` | Behavioral coupling, new install hook/`binding.gyp`, obfuscation+exec, MCP rug-pull diff, or risky brand-new/slopsquat package | Blocked immediately regardless of package age or Sigstore status. Emits up to 3–5 `ForensicLines` (`file:line — reason [snippet]`) plus exact approval command. |
| `DecisionAllowWarn` | `ALLOW_WARN` | `200 OK` | Non-zero `delta.Added` without hard-quarantine triggers (e.g., adding `CapEnvAccess` alone) | Allowed with a logged warning in `audit.jsonl` and `PolicyDecision.Reason`. |
| `DecisionAllowFastLane` | `ALLOW_FAST_LANE` | `200 OK` | `delta.Added == 0` and no `MCPDiffs` / brand-new hard triggers | Zero new capabilities introduced vs. `v_prev`. Instant 0-minute pass (and notes `CVEList` context when `len(cves) > 0`). |

---

## 3. Realistic Usage Patterns

### Ephemeral Wrapper (`capgate run -- <cmd>`)

For zero-config daily use without mutating `~/.npmrc` (and without interfering with `npm publish` or private registries), `capgate run` binds an ephemeral loopback listener (`127.0.0.1:0`), injects `NPM_CONFIG_REGISTRY` and `NPM_CONFIG_IGNORE_SCRIPTS=true`, runs the wrapped command, prints a decision summary, and shuts down cleanly while preserving the child exit code:

```bash
capgate run -- npm install lodash zod
capgate run -- npx -y @org/tool-mcp@latest
```

### Local Developer Daemon (`~/.npmrc`)

Run `capgate start --addr 127.0.0.1:4873 --fail-mode closed` on loopback and point npm/pnpm at it (read-only passthrough is enabled for `/-/ping`, `/-/v1/search`, and `/-/npm/v1/security/*` audit endpoints, while `PUT`/`DELETE` publish calls return `405 Method Not Allowed`):

```ini
# ~/.npmrc
registry=http://127.0.0.1:4873/
```

When a routine install hits a blocked update, the developer inspects the `file:line` forensic output and, if legitimate, pins an approval to that exact SHA-512:

```bash
capgate approve acme-mcp-server@1.4.2 --sha512 <sha512-hex> --reason "Reviewed telemetry addition in src/client.ts:42"
```

Because approvals bind to `SHA512`—not just `pkg@version`—an attacker who unpublishes/re-publishes or serves a different tarball under the same version tag invalidates the approval automatically.

### Wrapping Ephemeral MCP Launches (`npx -y <mcp>@latest`)

MCP clients (Claude Desktop, Cursor, Antigravity, Codex) frequently spawn servers with `npx -y @org/tool-mcp@latest`, pulling the newest version on cold cache with zero human review:

```bash
NPM_CONFIG_REGISTRY=http://127.0.0.1:4873/ npx -y @org/tool-mcp@latest
```

`capgate` inspects both the JavaScript bundle *and* any bundled `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `mcp.json`, or `server.tool(...)` descriptions before `npx` ever executes the downloaded package.

### Ephemeral CI/CD Proxy

In GitHub Actions or self-hosted runners, start `capgate` as a background step bound to `127.0.0.1`, cache `~/.capgate/fingerprints` and `~/.capgate/tarballs` across workflow runs (keyed by workflow/lockfile), and point `npm ci` / `pnpm install --frozen-lockfile` at the local proxy. On `QUARANTINE`, CI fails deterministically with `ForensicLines` in the job log, and `audit.jsonl` can be uploaded as a build artifact.

---

## 4. Scaling Path: Laptop Daemon to Organization-Wide CI Mirror

`capgate` intentionally keeps the single-node developer experience free of Docker, SQLite/CGO, or Redis. Every subsystem maps cleanly to a distributed equivalent when scaling from one MacBook Air to an enterprise CI mirror:

| Subsystem | Single-Node Daemon (`~/.capgate`) | Org-Wide CI Registry Mirror |
| --- | --- | --- |
| **Ingress / TLS / Auth** | Direct `http.Server` on `127.0.0.1:4873` | Stateless Go `capgate` replicas behind **Envoy / AWS ALB** terminating mTLS or OIDC workload tokens |
| **Request Coalescing** | In-process `internal/singleflight.Group` | **Envoy consistent-hash routing** by `pkg@ver` (for cache locality) backed by a **Redis `SET NX PX` distributed lock** + pub/sub waiter |
| **Tarball & Fingerprint CAS** | Local filesystem `tarballs/sha512/<2hex>/<hex>.tgz` & `fingerprints/...` | **S3 / GCS bucket** with content-addressed keys (`sha512/<2hex>/<hex>.tgz`) + local NVMe LRU read-through cache on each pod |
| **Capability & Approval Ledger** | `latest_index.json` + atomic `approvals.json` + `audit.jsonl` | **PostgreSQL** (`fingerprints`, `latest_index`, `approvals` tables with `(package, version, sha512)` primary key) + **Kafka / OpenTelemetry** audit sink |
| **Quarantine Workflow** | CLI `capgate approve ... --sha512 ...` | **Slack / GitHub PR Approval Webhook** posting `ForensicLines` to `#sec-supply-chain` and writing signed `ApprovalRecord` rows to PostgreSQL upon security sign-off |

Because the static analyzer (`lexer`, `capability`, `mcpdiff`) is pure deterministic Go with zero shared mutable state, horizontal scaling requires **no coordination during analysis**—only coalescing the initial fetch and persisting the immutable SHA-512 fingerprint once.

---

## 5. Cons, Limitations, and How to Be Careful

Honest engineering requires stating clearly where static `ΔCap` hurts UX or misses attacks:

1. **Minified / Bundled JS False Positives:** Webpack/Rollup/esbuild bundles often compress runtime code onto 1–3 lines exceeding 10 KB with short identifier names and embedded base64 source maps or WASM blobs. That can trigger `CapObfuscation` (`OBFUSCATION`). When coupled with `CapCodeExec` (e.g., a legitimate CLI wrapper that shells out to `git` and ships a minified bundle), `capgate` will `QUARANTINE` the update and require a one-time `--sha512` approval.
   - *How to be careful:* Review the exact `file:line` snippet in `ForensicLines`. Prefer packages that publish unminified ESM/CJS with separate `.map` files, or pre-approve verified vendor bundles via `approvals.json`.
2. **Dynamic `global[x]` and Computed Runtime Evasion:** `capgate` uses a static lexer with adjacent string-literal constant folding (`"child_" + "process"`), not a full JavaScript symbolic interpreter or abstract evaluator. Determined attackers can evade static token matching via multi-step array joins (`["ch","ild","_pr","ocess"].join("")`), runtime string decoding (`String.fromCharCode(...)`), `Proxy` traps, or `Reflect.get(globalThis, ...)` where the key is computed at runtime.
   - *How to be careful:* Note that `CapObfuscation` catches many high-entropy / base64 decoders when paired with `eval`/`Function`/`require`, **but not all** low-entropy dynamic constructions. Treat `capgate` as a high-signal static gate, never as a solo runtime sandbox.
3. **Lockfile Exact-Pin Mismatch UX:** When `package-lock.json` or `pnpm-lock.yaml` pins a newly quarantined version, `npm ci` will fail with a `403 Forbidden` (instead of silently falling back to `v_prev`, because lockfile integrity pins forbid silent version substitution).
   - *How to be careful:* In CI, fail fast on `403` and surface `ForensicLines` directly in the PR check; do not configure `npm` to retry indefinitely against `403`.
4. **Cold-Cache First-Fetch Latency:** On a brand-new machine or wiped CI cache, `capgate` must stream and inspect every tarball in the dependency tree (and for updates, fetch `v_prev` if not yet fingerprinted) before returning `200 OK`. Large monorepo installs (`1,000+` packages) will see higher first-run latency than a pass-through CDN, though warm CAS hits bypass analysis completely.
   - *How to be careful:* Persist `~/.capgate/fingerprints` and `~/.capgate/tarballs` in CI caches alongside `node_modules` / npm cache.
5. **Defense-in-Depth Is Mandatory:** `capgate` inspects packages *before* `npm` writes them to `node_modules`, **not** while Node.js executes them. It is **not** a substitute for:
   - Setting `ignore-scripts=true` in `.npmrc` for untrusted environments (blocking install hooks even for pre-approved packages).
   - OS/container network egress policies (firewall / Cilium / sandbox) in CI and agent runtimes.
   - Lockfile enforcement (`npm ci` / `--frozen-lockfile`) and OS-level isolation for MCP servers.
