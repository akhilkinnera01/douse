# `capgate` Engineering Case Studies

Real failures, security audit findings, concrete code fixes, and verified Docker benchmark proof collected while hardening `capgate` from `v0.2.0` to `v0.3.0`.

---

## Case Study 1: Zero-Execution Real-World Calibration & Live npm Install

### Problem
Synthetic test fixtures do not capture the complexity of multi-megabyte production npm packages (`@anthropic-ai/sdk` at ~3 MB, `react-dom` at ~1.4 MB, `zod` at ~1.1 MB, `axios`, `vite`, `esbuild`, `@modelcontextprotocol/sdk`). Single-version static scanners routinely flag legitimate HTTP clients, bundlers, and env loaders—driving developer fatigue until teams disable the security gate.

### Live Verification
1. **Ephemeral Docker `npm install` (`node:24-alpine`):**
   - Installed `lodash`, `zod`, `axios`, and `@modelcontextprotocol/sdk` (109 total packages, 233 registry requests, `--ignore-scripts`) through `capgate run`.
   - **Outcome:** `109/109` packages passed via `ALLOW_FAST_LANE` with **`0` false positives** and **`0` quarantines**.
   - Live OSV.dev integration automatically annotated emergency CVE patches (`lodash@4.18.1` with `CVE-2026-2950`, `fast-uri@3.1.9` with `CVE-2026-110725`).
   - **Real bottleneck observed:** During the 109-package cold install, concurrent tarball writes serialized behind a single global `Store.mu` mutex while `PutTarball` walked the entire CAS directory for LRU eviction on every write (`zod@4.6.7` waited ~7.8s).
   - **Real false positive caught live:** When we initially added `"prepublish"` to `lifecycleScripts`, live `capgate run --profile strict -- npm install lodash zod axios` immediately quarantined `function-bind@1.1.2` (a transitive dep of `axios`) because `function-bind@1.1.2` added `"prepublish": "not-in-publish || npm run prepublishOnly"`. Per the npm lifecycle spec, `prepublish` never runs when installing a dependency tarball from a registry (only on `npm publish` or bare local `npm install`). Removing `prepublish` from install-hook detection eliminated the false positive while keeping `preinstall`, `install`, `postinstall`, `preprepare`, `prepare`, and `postprepare` strictly gated.
2. **Code Fix:** Split `Store` locking into per-subsystem `RWMutex`es (`tarballMu`, `indexMu`, `approvalMu`, `auditMu`) and tracked CAS byte totals in memory so `filepath.WalkDir` only runs when the disk quota is actually exceeded.
3. **Zero-Execution Calibration (`capgate calibrate`):**
   - Streamed **39 real consecutive stable npm release pairs** across 13 adversarial benign packages (`lodash`, `zod`, `axios`, `express`, `chalk`, `commander`, `dotenv`, `ws`, `esbuild`, `vite`, `react-dom`, `@anthropic-ai/sdk`, `@modelcontextprotocol/sdk`) with **zero JavaScript execution**.
   - **Verified Results:**
     - `balanced` profile: **39/39 `ALLOW_FAST_LANE`**, **0/39 FP (`0.0%` FPR)**, static analysis `p50 = 46.47 ms`, `p95 = 246.73 ms`.
     - `strict` profile (quarantines *any* newly added capability): **39/39 `ALLOW_FAST_LANE`**, **0/39 FP (`0.0%` FPR)**, static analysis `p50 = 44.21 ms`, `p95 = 260.37 ms`.

---

## Case Study 2: Closing Real-World Static & Proxy Evasion Vectors

### Audit Findings (Real Gaps Found in `v0.2.0`)
A line-by-line security audit uncovered four real evasion and SSRF vectors:
1. **Tarball File-Drop Bypass:** `internal/tarball/tarball.go` only retained `.js`, `.ts`, `.mjs`, `.cjs`, silently discarding `.jsx`, `.tsx`, `.mts`, `.cts`, and extensionless `#!/usr/bin/env node` CLI binaries before `capability.AnalyzeSource` ever ran.
2. **Opaque Binary & Dependency Smuggling:** Prebuilt `.node` native addons, `.wasm` binaries, and non-registry `https://`/`git+` URLs in `optionalDependencies` bypassed static JS analysis.
3. **JS Runtime Evasion Primitives:** Bare `Function(...)()`, prototype-chain `({}).constructor.constructor(...)()`, `process.binding`/`dlopen`, `node:worker_threads`, `node:http2`/`tls`/HTTP-client imports, `String.fromCharCode(...)` payload floods, and `.cursor/rules/*.mdc` rug-pulls were undetected.
4. **Proxy SSRF & Integrity Fallback:** `dist.tarball` URLs from untrusted packuments were fetched with a default `http.Client` (no IP dialer guard, no redirect downgrade check), and packuments missing both `dist.integrity` and `dist.shasum` were silently hashed and accepted.

### Code Fixes & Proof
- Implemented `net.Dialer.Control` IP filtering (`internal/proxy/ssrf.go`) blocking loopback, RFC1918, CGNAT, and link-local/cloud metadata (`169.254.169.254`, IPv4-mapped IPv6) right before socket `connect()` to prevent DNS rebinding TOCTOU, plus HTTPS downgrade blocking, redirect cap (5), and mandatory SRI verification in `--fail-mode closed`.
- Updated `internal/tarball` to retain modern JS/TS extensions and bounded extensionless `#!` scripts, extract `.node`/`.wasm` indicators and `.cursor/rules/*.mdc`/`GEMINI.md`/`.cursorrules` artifacts, and added `CapNativeBinary` to `internal/model` and `internal/policy`.
- **Verified Proof:**
  - **Sealed Offline Distroless Container (`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=128 --memory=256m`):** **21-case adversarial corpus** -> **0/10 benign FP (`0.0%` FPR)** and **11/11 attacks detected (`100.0%` recall)** vs. Plain 72h Cooldown (`80.0%` FPR, `63.6%` recall) and Single-Version Static Scanner (`40.0%` FPR, `27.3%` recall).
  - **Native Go Fuzzing:** `FuzzExtractTokens` (**631,519 execs/6s**) and `FuzzInspectBytes` (**903,885 execs/6s**) — **1.53M+ fuzzed inputs, 0 crashes, 0 panics, 0 memory/file limit escapes**.

---

## Case Study 3: Tamper-Evident Operations & Strict Production Guardrails

### Problem
On shared CI runners and long-lived security gateways, local storage permissions, stale manual overrides, and mutable JSONL logs become secondary attack surfaces.

### Code Fixes & Verified Proof
- **Owner-Only Storage & Read-Side Verification (`internal/store`):** Tightened all CAS directories/files to `0700`/`0600`, added cross-process `O_CREATE|O_EXCL` lockfiles with stale-lock recovery for concurrent CLI/daemon writes, and enforced SHA-512 verification on `GetTarball` reads (catching on-disk CAS corruption/tampering).
- **Cryptographic Audit Chain (`internal/store/audit_chain.go`):** Chained every `audit.jsonl` record with `prev_hash -> entry_hash` (SHA-256) spanning log rotations, verifiable via `capgate audit --verify`.
- **Declarative Strict Guardrails (`internal/policy/config.go`):** Added `--profile strict|balanced|audit-only`, strict `DisallowUnknownFields` JSON policy files (`policy/capgate.strict.json`) with unbypassable org blocklists and capability denylists, expiring SHA-512 approvals (`capgate approve ... --ttl 24h`), and `capgate revoke`.
- **Hardened Container Posture (`Dockerfile`, `docker-compose.yml`):** Verified non-root distroless execution (`65532:65532`) under `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit=128`, `--memory=256m`, loopback-only port binding (`127.0.0.1:4873`), and detached `singleflight` contexts so one client cancel cannot abort 49 coalesced callers.
