# Issue #93 — Phase 1 Performance Baseline, Truthful Inspection Coverage, and Profiling Report

> **Later measurements:** [ISSUE93_REPEAT_INSTALLS.md](ISSUE93_REPEAT_INSTALLS.md) has the repeat-install matrix measured after Phase 2 PRs 1 to 3, the state of the Phase 2 plan below, what each mode inspects, and a profile of the warm data-directory path. This document keeps the Phase 1 baseline at `7d819c4` unchanged.

> **Scope (Phase 1 — Measurement & Profiling Only):** This document establishes the reproducible post-PR #101 performance baseline (including the three parallel npm-native pre-run configuration probes), documents truthful post-run inspection coverage across all cache states, and ranks Phase 2 optimization opportunities strictly by measured wall-clock, CPU, memory, disk I/O, and profiling impact. **No security-sensitive hot paths were modified in Phase 1.**

## 1. Measurement Environment & Methodology

- **Baseline commit:** `7d819c429be8da49d53b3dfad1d66acc6607ed75` (merged `main` with PR #102 and PR #101, including all three parallel npm-native pre-run config probes) + lock-free read-only telemetry and post-run coverage audit.
- **Runner:** Linux `x86_64` (`6.18.33.2-microsoft-standard-WSL2`), `13th Gen Intel(R) Core(TM) i9-13900` (32 logical CPUs), 16 GiB RAM.
- **Toolchain:** `go1.26.11 linux/amd64`, Node `v24.23.0`, npm `11.21.3`, static `CGO_ENABLED=0` `douse v1.2.0` binary (`10 MiB`, zero third-party Go modules).
- **Harness:** [`bench/results/run_repeat_install_baseline.cjs`](../../bench/results/run_repeat_install_baseline.cjs) wrapped with [`bench/results/testdata/measure_cmd.go`](../../bench/results/testdata/measure_cmd.go) (`wait4` `rusage` for both raw `npm` and `douse`).
- **Raw data:** [`bench/results/repeat_install_baseline.json`](../../bench/results/repeat_install_baseline.json) (retains all raw per-iteration samples, request counts, byte volumes, stage timings, CPU, peak RSS, disk I/O, and coverage records).
- **Lockfile-derived recorded graph verification:** Each workload generates one pinned canonical `package-lock.json` up front. Every iteration across all 10 modes asserts an **identical SHA-256 digest of the sorted `(path, package, version, integrity)` records in `node_modules/.package-lock.json`**. This establishes matching recorded package identities from npm's installed-tree metadata across modes and iterations; it is **not** cryptographic verification of actual extracted filesystem contents on disk.
- **Installed instances vs. unique artifacts:** Throughout this report and in `RunCoverage`, **installed package instances** (`installed_instances`) count total package entries recorded in `node_modules/.package-lock.json` (e.g. `68` in `app_express` where two packages appear at multiple `node_modules/` paths), while **unique artifacts** (`installed_artifacts`) count distinct registry-aware `(origin, package, version, digest)` identities (e.g. `66` in `app_express`).
- **Isolation:** 5 interleaved iterations per workload across 10 modes; warm npm cache and warm Douse CAS directories are copied cleanly before each iteration to avoid cross-iteration drift.

| Workload | Requested Dependencies | Installed Instances / Unique Artifacts | Recorded Graph Metadata SHA-256 (prefix) | Warm CAS Size | Warm npm Cache |
| --- | --- | ---: | --- | ---: | ---: |
| `small_zod` | `zod@3.24.2` | 1 / 1 | `96b4b2e5ec47b0c5` | 0.13 MB (9 files) | 4.31 MB |
| `medium_toolchain` | `esbuild@0.28.2`, `typescript@5.8.3` | 3 / 3 | `5f282d461a0aae16` | 9.11 MB (20 files) | 31.04 MB |
| `web_vite_react` | `vite@6.3.5`, `react@19.1.0` (`rollup@4.40.0` aged override) | 14 / 14 | `123a55af0c3bc9e6` | 7.16 MB (57 files) | 75.45 MB |
| `app_express` | `express@5.1.0` (`content-disposition@1.0.1` aged override) | 68 / 66 | `7aef35a1fb906aff` | 1.11 MB (207 files) | 5.44 MB |

---

## 2. Full Cache & Repeat-Install Matrix (Median of 5 Interleaved Runs)

All `*_ci` modes execute fresh-checkout `npm ci --no-audit --no-fund --ignore-scripts` against the identical pinned lockfile. Repeat `existing_nm` modes copy a pre-populated `node_modules` tree and run `npm install`.

### 2.1 Wall-Clock Latency (ms, median `[min .. max]`)

| Mode | `small_zod` (1 pkg) | `medium_toolchain` (3 pkgs) | `web_vite_react` (14 pkgs) | `app_express` (68 entries / 66 uniq) |
| --- | ---: | ---: | ---: | ---: |
| **`npm_cold_ci`** (raw npm, cold cache) | 590.9 `[538.9..759.1]` | 8,207.4 `[6,889.2..13,685.4]` | 5,778.7 `[3,274.9..7,479.8]` | 1,182.3 `[1,053.4..1,729.9]` |
| **`npm_warm_ci`** (raw npm, warm cache) | 187.9 `[181.0..199.5]` | 367.5 `[315.1..378.9]` | 294.6 `[285.8..300.0]` | 326.7 `[317.8..333.7]` |
| **`npm_repeat_existing_nm`** (raw `npm install`) | 156.6 `[151.8..164.2]` | 165.7 `[147.4..172.9]` | 158.4 `[153.6..164.3]` | 176.0 `[170.7..220.0]` |
| **`douse_cold_npm_cold_cas_ci`** (`douse run`) | 1,734.6 `[1,673.7..3,174.2]` | 34,182.2 `[26,867.4..57,256.0]` | 26,841.2 `[23,725.4..36,024.0]` | 4,724.5 `[4,336.7..5,234.4]` |
| **`douse_cold_npm_warm_cas_ci`** (`douse run`) | 1,606.2 `[1,486.6..1,701.0]` | 3,723.8 `[2,763.1..3,920.4]` | 5,365.1 `[3,841.2..7,964.2]` | 3,846.5 `[3,649.7..4,359.1]` |
| **`douse_warm_npm_cold_cas_ci`** (`douse run`, canonical lock) | 266.6 `[259.4..276.3]` | 445.5 `[376.4..478.3]` | 358.7 `[349.3..381.6]` | 390.3 `[380.5..418.6]` |
| **`douse_warm_npm_warm_cas_ci`** (`douse run`, canonical lock) | 265.2 `[262.5..277.1]` | 445.4 `[378.0..471.3]` | 365.5 `[352.0..367.0]` | 395.5 `[380.3..421.8]` |
| **`douse_repeat_existing_nm`** (`douse run -- npm install`) | 244.8 `[233.2..246.2]` | 255.8 `[212.2..261.9]` | 226.8 `[226.3..242.8]` | 246.7 `[236.5..270.9]` |
| **`douse_warm_npm_warm_cas_omitted_resolved_ci`** *(diagnostic: #88 omitted `resolved`)* | 2,072.0 `[1,741.3..2,352.2]` | 7,527.0 `[4,201.0..12,075.8]` | 8,707.7 `[5,465.8..20,062.6]` | 4,603.9 `[4,412.7..6,535.0]` |
| **`douse_start_cold_npm_warm_cas_ci`** *(diagnostic: persistent daemon)* | 270.5 `[268.3..2,427.7]` | 2,301.0 `[1,999.7..3,516.3]` | 6,302.4 `[3,565.9..7,048.2]` | 1,212.3 `[487.5..4,170.1]` |

> **Key empirical insight from the `douse start` daemon diagnostic (median-to-median comparison):** Comparing median wall-clock latency of `douse_start_cold_npm_warm_cas_ci` against ephemeral `douse_cold_npm_warm_cas_ci`, the persistent daemon achieved **`1,212.3 ms` vs. `3,846.5 ms` (`3.17×` faster)** on `app_express`, **`270.5 ms` vs. `1,606.2 ms` (`5.94×` faster)** on `small_zod`, and **`2,301.0 ms` vs. `3,723.8 ms` (`1.62×` faster)** on `medium_toolchain` — even with an empty npm cache, full SHA-512 verification, live policy evaluation, audit fsyncs, and redundant `HEAD` probes. Across individual iterations (`min..max` range), latency varied widely depending on whether the daemon's 30 s in-memory `PackumentTTL` remained warm between interleaved iterations (for example, `web_vite_react` iterations exceeded 30 s per cycle, expiring `PackumentTTL` between every daemon iteration and yielding a `6,302.4 ms` median). This confirms that re-fetching full packuments and issuing unbatched OSV lookups across ephemeral `douse run` processes are primary latency drivers.

---

## 3. Truthful Inspection Coverage Semantics & Empirical Findings

Douse's post-run coverage audit (`cmd/douse/run_coverage.go`, `internal/proxy/run_summary.go`) reconciles the recorded metadata in `node_modules/.package-lock.json` (audited before lockfile normalization strips ephemeral listener URLs) against registry-aware, auth-context-aware, digest-bound `(registry_origin, auth_scope, package, version, sha512/integrity)` proxy observations. It reports both `installed_instances` (total recorded package entries) and `installed_artifacts` (unique registry-aware artifact identities), and strictly distinguishes:

1. **`evaluated_current_policy` (`evaluated_fresh` + `evaluated_warm_cas`):** Unique artifacts Douse actually evaluated and delivered for that exact registry origin and digest during this run under the current policy, approval state, and OSV advisory state, with unambiguous authentication provenance. Warm CAS hits reuse only the cached tarball (re-verified by SHA-512/SRI) and cached static fingerprint (checked against `AnalyzerVersion` and `flow_diff` mode) — they **always** re-run policy, approval, and OSV evaluation.
2. **`prior_verdict_reused`:** Currently **always `0`**. Exposed explicitly so cached artifact reuse is never conflated with skipping current policy/advisory evaluation.
3. **`unobserved`:** Unique recorded artifacts in `node_modules/.package-lock.json` for which Douse cannot establish unambiguous registry- and digest-bound delivery on this run (e.g., satisfied by npm's warm `_cacache`, pre-existing `node_modules`, a different or scoped registry origin `@scope:registry`, conflicting authentication contexts for the same artifact, omitted `resolved` with ambiguous provenance, or a tampered/missing digest). **Douse never infers inspection from an npm cache hit or an on-disk CAS file alone, and conservatively reports ambiguous provenance as `unobserved`.**

> **Post-run coverage is lockfile-metadata auditing, not preventive enforcement or filesystem content hashing.** Preventive enforcement requires blocking uninspected execution before lifecycle scripts run (`--ignore-scripts=true`, pre-run effective config validation, and future `--fresh-npm-cache` / pre-install verification).

### 3.1 Observed Coverage Across All Modes (`web_vite_react`: 14 instances / 14 unique artifacts; `app_express`: 68 instances / 66 unique artifacts)

| Mode | Lockfile Shape | `evaluated_fresh` | `evaluated_warm_cas` | `prior_verdict_reused` | `unobserved` | Why? |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `douse_cold_npm_cold_cas_ci` | Canonical (`resolved` present) | 14 / 66 | 0 / 0 | 0 / 0 | 0 / 0 | All tarballs fetched & inspected fresh through Douse |
| `douse_cold_npm_warm_cas_ci` | Canonical (`resolved` present) | 0 / 0 | 14 / 66 | 0 / 0 | 0 / 0 | All tarballs requested from Douse; CAS bytes re-verified & re-evaluated under current policy/OSV |
| `douse_warm_npm_cold_cas_ci` | Canonical (`resolved` present) | 0 / 0 | 0 / 0 | 0 / 0 | **14 / 66** | `pacote` short-circuited via `cacache.get.stream.byDigest` (0 HTTP requests to Douse) |
| `douse_warm_npm_warm_cas_ci` | Canonical (`resolved` present) | 0 / 0 | 0 / 0 | 0 / 0 | **14 / 66** | Same — even though Douse's CAS holds the tarballs on disk, Douse never saw this run |
| `douse_repeat_existing_nm` | Canonical (`resolved` present) | 0 / 0 | 0 / 0 | 0 / 0 | **14 / 66** | npm saw existing `node_modules` matched lockfile (0 HTTP requests to Douse) |
| `douse_warm_npm_warm_cas_omitted_resolved_ci` | Douse portable (`resolved` omitted) | 0 / 0 | **14 / 66** | 0 / 0 | 0 / 0 | Without `resolved`, `pacote/lib/fetcher.js` cannot short-circuit via `cacache` and fetches packument + tarball from Douse |

### 3.2 Crucial Empirical Discovery in `pacote/lib/fetcher.js`

Inspecting npm 11's bundled `pacote/lib/fetcher.js` (and verified identically on npm `10.9.9` and `11.21.3` in `TestRunCoverageRealNPMCacheMatrix`):

```js
const fromCache = (!this.preferOnline && this.integrity && this.resolved)
  ? streamHandler(this.#tarballFromCache()) ...
  : null
```

- When a repo's `package-lock.json` retains canonical `"resolved": "https://registry.npmjs.org/..."` + `"integrity": "sha512-..."`, `npm ci` with a warm npm cache bypasses Douse completely (`unobserved = ALL`, wall time = `npm_warm_ci + ~60-72 ms` for the 3 probes).
- When `package-lock.json` omits `"resolved"` (from #88's portable normalization), `this.resolved` is falsy, so `npm ci` **cannot** short-circuit via `cacache` — it sends both abbreviated packument requests (`GET /<pkg>`) and tarball requests to Douse even with a warm npm cache. Today that costs **8,708 ms** on `web_vite_react` (because Douse fetches `10.07 MB` of abbreviated packuments **plus** `56.68 MB` of full security packuments + 28 OSV calls + 14 bogus `HEAD` calls!).

### 3.3 State-Change Verification (`cmd/douse/run_coverage_test.go`)

Automated tests (`TestRunCoverageTruthfulnessAndStateChanges`, `TestRunCoverageRealNPMCacheMatrix`, `TestRunSummaryCoverageAndTelemetry`) verify:
- **Policy changes:** Adding `--policy` `blocked_packages` or tightening `--profile audit-only` -> `--profile strict` immediately quarantines previously admitted warm CAS artifacts (`cache_hits=1`, `exit 1`).
- **Approval changes:** `douse approve <pkg>@<ver> --sha512 <hex>` transitions a quarantined warm CAS artifact to `ALLOW_APPROVED` (`exit 0`, `evaluated_warm_cas=1`); `douse revoke` immediately restores `QUARANTINE` (`exit 1`).
- **OSV advisory changes:** Flipping a mock OSV server from `{}` to `MAL-*` immediately quarantines a warm CAS artifact (`cache_hits=1`, `exit 1`); withdrawing the advisory recovers cleanly on the next run. Meanwhile, under `warm_npm_warm_cas` with a canonical lockfile, npm bypasses Douse via its own cache and Douse truthfully reports `unobserved` rather than claiming enforcement.
- **Tampered, cross-registry, cross-auth, and ambiguous entries:** Tampered digests, identical `(pkg, version, digest)` entries originating from a different registry origin (never collapsed in deduplication), identical artifacts observed across conflicting authentication contexts (or quarantined under another auth context), and omitted-`resolved` entries with ambiguous or external-scope provenance are all conservatively classified as `unobserved`.

---

## 4. Per-Stage Latency, Requests, Bytes, CPU, Memory, and Disk I/O Attribution

### 4.1 CLI Wrapper Stage Breakdown (`douse run`, median ms)

| Workload / Mode | `config_probe` (3 npm probes) | `proxy_startup` | `child_command` (`npm`) | `lockfile_normalize` | `coverage_audit` | Total Wall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `small_zod` / `cold_npm_warm_cas` | 69.3 ms | 2.0 ms | 1,534.1 ms | 0.1 ms | 0.1 ms | 1,606.2 ms |
| `small_zod` / `repeat_existing_nm` | 72.0 ms | 2.0 ms | 166.4 ms | 0.0 ms | 0.2 ms | 244.8 ms |
| `web_vite_react` / `cold_npm_cold_cas` | 60.6 ms | 2.1 ms | 26,770.9 ms | 0.2 ms | 0.2 ms | 26,841.2 ms |
| `web_vite_react` / `cold_npm_warm_cas` | 63.8 ms | 2.4 ms | 5,292.6 ms | 0.2 ms | 0.2 ms | 5,365.1 ms |
| `web_vite_react` / `warm_npm_warm_cas` | 60.7 ms | 2.3 ms | 294.1 ms | 0.1 ms | 0.3 ms | 365.5 ms |
| `web_vite_react` / `repeat_existing_nm` | 60.2 ms | 2.2 ms | 160.0 ms | 0.1 ms | 0.4 ms | 226.8 ms |
| `app_express` / `cold_npm_cold_cas` | 60.7 ms | 2.1 ms | 4,653.3 ms | 0.3 ms | 0.8 ms | 4,724.5 ms |
| `app_express` / `cold_npm_warm_cas` | 60.6 ms | 3.8 ms | 3,774.7 ms | 0.5 ms | 0.7 ms | 3,846.5 ms |
| `app_express` / `repeat_existing_nm` | 62.7 ms | 4.0 ms | 173.8 ms | 0.1 ms | 0.7 ms | 246.7 ms |

> On Linux, the three parallel npm-native config probes cost a flat **60–72 ms** per `douse run` invocation — representing **88% of Douse's entire overhead** on `repeat_existing_nm` and `warm_npm_*` runs, and negligible (<1.5%) on cold/warm-CAS downloads today (though it will become a top-3 component once warm-CAS network stalls are eliminated!).

### 4.2 Proxy Cumulative Stage Latencies, Requests, and Bytes Transferred (median across 5 runs)

*Note: Proxy stage durations sum wall time across concurrent request goroutines and therefore overlap; they indicate relative per-stage work across goroutines and **cannot** be summed or read directly as elapsed installation wall-clock latency.*

| Workload / Mode | Packument Up (client / security) | Security Packument Bytes / ms | Tarball Up (target + prev) | CAS Lookup & Verify (`cas_vfy`) | Tarball Inspect | Predecessor Baseline (`prev`) | OSV HTTP / Wait (`tgt` + `base`) | Policy Eval | Store Writes (`audit` + `dec` + `cas`) | Deliver (`tarball_resp`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `medium_toolchain` / `cold_cas` | 0 / 3 | 17.49 MB / 4,836 ms | 3 + 8 (35.30 MB) | 0 ms | 654.9 ms | 44,485 ms | 9 / 3,183 ms | 0.0 ms | 3.2 + 2.8 + 25.7 ms | 10.3 ms (9.03 MB) |
| `medium_toolchain` / `warm_cas` | 0 / 3 | 17.49 MB / 4,342 ms | 0 + 0 | **444.1 ms** | 0 ms | 1,804 ms | 6 / 1,792 ms | 0.1 ms | 8.2 + 3.0 + 0 ms | 14.8 ms (9.03 MB) |
| `web_vite_react` / `cold_cas` | 0 / 14 | **56.68 MB** / 27,558 ms | 14 + 23 (30.65 MB) | 0 ms | **312.0 ms** | 51,364 ms | 33 / 10,875 ms | **0.2 ms** | 11.7 + 12.9 + 54.2 ms | 3.8 ms (6.87 MB) |
| `web_vite_react` / `warm_cas` | 0 / 14 | **56.68 MB** / 17,024 ms | 0 + 0 | **2,367.2 ms** | 0 ms | 8,183 ms | 28 / 8,405 ms | **0.2 ms** | 29.2 + 15.2 + 0 ms | 6.3 ms (6.87 MB) |
| `web_vite_react` / `omitted_resolved` | **14** / **14** | 10.07 + 56.68 MB / 35,489 ms | 0 + 0 | **2,694.9 ms** | 0 ms | 8,731 ms | 28 / 9,289 ms | **0.2 ms** | 38.1 + 19.1 + 0 ms | 3.6 ms (6.87 MB) |
| `app_express` / `cold_cas` | 0 / 65 | 4.53 MB / 9,147 ms | 66 + 69 (1.84 MB) | 0 ms | **53.3 ms** | 41,474 ms | **135** / 35,176 ms | **0.9 ms** | 69.8 + 91.0 + 264.5 ms | 5.2 ms (0.77 MB) |
| `app_express` / `warm_cas` | 0 / 65 | 4.53 MB / 7,957 ms | 0 + 0 | **4,025.4 ms** | 0 ms | 33,374 ms | **135** / 35,408 ms | **0.7 ms** | 133.6 + 85.6 + 0 ms | 4.5 ms (0.77 MB) |

### 4.3 CPU, Memory (Peak RSS / Go Heap), and Disk I/O (median)

| Workload / Mode | Wall (ms) | Douse CPU (ms) | Douse Peak RSS | Go Total Allocs / GC | Douse Disk Write (`io_write_bytes`) | Tarball Payload Served | Write Amplification |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `medium_toolchain` / `cold_cas` | 34,182 ms | 3,795 ms | **349.1 MB** | 699.4 MB / 19 GC | **107.22 MB** | 9.03 MB | **11.9×** |
| `medium_toolchain` / `warm_cas` | 3,724 ms | 209 ms | 23.8 MB | 19.7 MB / 7 GC | 43.86 MB | 9.03 MB | 4.9× |
| `web_vite_react` / `cold_cas` | 26,841 ms | 2,723 ms | **101.7 MB** | 451.4 MB / 33 GC | **65.04 MB** | 6.87 MB | **9.5×** |
| `web_vite_react` / `warm_cas` | 5,365 ms | 515 ms | 25.9 MB | 30.5 MB / 13 GC | 27.16 MB | 6.87 MB | 4.0× |
| `app_express` / `cold_cas` | 4,725 ms | 724 ms | 26.0 MB | 109.1 MB / 40 GC | **19.06 MB** | 0.77 MB | **24.8×** |
| `app_express` / `warm_cas` | 3,847 ms | 315 ms | 24.0 MB | 36.6 MB / 19 GC | **9.29 MB** | 0.77 MB | **12.1×** |

*(Note: On Linux, `/proc/self/io` `write_bytes` includes child processes' writes flushed through pipes/fds or Douse's own atomic temp writes/fsyncs; `douse_io_wchar_bytes` for `app_express` cold CAS is `15.96 MB` across `9,471` `write()` syscalls for `0.77 MB` of packages!)*

---

## 5. Profiling Evidence (Live `pprof` + Offline Microbenchmarks)

### 5.1 Live `pprof` Profiles (`go build -tags profile` on `web_vite_react` & `app_express`)

*Methodology note: Cumulative goroutine block durations (`block.pprof`) sum wait time across all concurrent goroutines and overlap heavily; they identify dominant blocking stacks, not elapsed installation wall-clock time. Likewise, low Douse CPU utilization alone does not prove network blocking (elapsed wall time also includes child `npm` execution, disk `fsync`, and mutex waits), so CPU utilization and network-wait profiling evidence are reported separately below.*

1. **Observed Douse CPU utilization vs. elapsed wall time:**
   - `vite_cold`: `33.52 s` elapsed wall time, **`2.50 s` Douse CPU time (`7.46%` of wall)**.
   - `vite_warm`: `7.12 s` elapsed wall time, **`430 ms` Douse CPU time (`6.04%` of wall)**.
   - `express_warm`: `4.15 s` elapsed wall time, **`200 ms` Douse CPU time (`4.82%` of wall)**.
2. **Network-related blocking evidence (`block.pprof`, overlapping goroutine sums):**
   - `vite_cold`: `437.8 s` cumulative overlapping goroutine block delay, dominated by `runtime.selectgo` inside HTTP/2 transport waits.
   - `vite_warm`: `115.25 s` cumulative overlapping block delay, led by HTTP/2 `doRequest` (`37.78 s` / `32.78%` of block samples) and `getOrFetchPackument -> fetchSecurityPackumentStream` (`22.07 s` / `19.15%`).
   - `express_warm`: `203.93 s` cumulative overlapping block delay, led by `osv.(*Client).Lookup -> queryPage` (`77.15 s` / `37.83%` of block samples).
3. **Surprise #1 — `Npm-Auth-Type` triggers bogus upstream `HEAD` probes on EVERY public warm CAS hit:**
   - `npm` sends `Npm-Auth-Type: web` on every anonymous public request. `lockfile_bindings.go` (`isAnonymousPublicRequest`) already ignores it, but `fetcher.go:1370` (`authScopeHash`) includes `Npm-Auth-Type`, causing `authScope != "anon"`, setting `fp.AuthGated = true` on every public package, and forcing `verifyTarballDownloadAuth` (`HEAD https://registry.npmjs.org/...`) on **every single warm CAS hit**.
   - Measured overlapping cumulative stage cost (`cas_vfy`): **`4,025 ms` across 68 `HEAD` requests** on `app_express`, **`2,367 ms` across 14 requests** on `web_vite_react`, and **`444 ms`** on `medium_toolchain`.
4. **Surprise #2 — `PutFingerprint` runs an O(N²) full `filepath.WalkDir` under `indexMu.Lock()` on every write:**
   - In `express_cold/mutex.pprof` (`285.52 ms` cumulative contention): **`store.(*Store).PutFingerprint` = `233.27 ms` (`81.70%` of mutex contention)**, and in `express_cold/allocs.pprof`: `os.(*unixDirent).Info` (`8.0 MB`, `7.09%`) + `os.(*File).readdir` (`5.51 MB`, `4.88%`) + `os.lstatNolog` (`5.50 MB`, `4.87%`).
   - Unlike `PutTarballFromReader` (which caches `s.cacheBytes`), `PutFingerprint` unconditionally calls `evictFingerprintsLocked` -> full `filepath.WalkDir` on every single package.
5. **Surprise #3 — `listPreviousVersions` accounts for 25.6% of all allocations on `vite_warm`:**
   - In `vite_warm/allocs.pprof` (`44.58 MB` total): `proxy.listPreviousVersions` = **`11.41 MB` (`25.60%`)**, led by `strings.genSplit` (`7.17 MB`, `16.08%` inside `compareSemver` during sorting of thousands of historical versions) and `os.statNolog` (`2.56 MB`, `5.74%` calling `isDisallowedBaseline` on every historical version before sorting, even though `predecessorWalk` only ever visits up to `maxPredecessorBootstrapHops = 4` candidates).
6. **Cold CPU & Heap Allocators (`vite_cold`):**
   - CPU (`2.50 s` total): `compress/flate` (`700 ms`, `28.0%`), `lexer.(*scanner).run` (`310 ms`, `12.4%`), `capability.(*fileScan).analyze` (`310 ms`, `12.4%`), `jsonStreamScanner.skipString` (`140 ms`, `5.6%`, skipping 56.68 MB of full packuments).
   - Allocations (`424.3 MB` total): `capability.(*dxAnalysis)` (`~176 MB`, `41.5%` across `addBinding`, `findFunctions`, `collectCalls`, `matchBrackets`, `indexBindings`, `collectAssignments`), `lexer.lexRawInto` (`104.5 MB`, `24.6%`), `tarball.readBoundedEntry` (`28.3 MB`, `6.7%`).
7. **Warm Mutex Contention (`express_warm`):**
   - `121.38 ms` cumulative contention: `store.(*Store).AppendAudit` = **`67.77 ms` (`55.83%`)**, `lockVersions` = `23.74 ms` (`19.56%`), `store.putDecision` = `11.46 ms` (`9.44%`).

### 5.2 Offline Deterministic Hot-Path Microbenchmarks (`bench/results/hotpath_profile_test.go`)

```text
BenchmarkHotPathWarmCASHit-32                   1,811,366 ns/op (1.81 ms)   146,913 B/op     725 allocs/op
BenchmarkHotPathColdCASInspect-32               6,530,512 ns/op (6.53 ms)   367,639 B/op   3,855 allocs/op
BenchmarkHotPathLargePackumentRewrite-32        1,387,649 ns/op (1.39 ms) 1,477,598 B/op   9,739 allocs/op
BenchmarkHotPathStoreAuditAndDecisionCommit-32  1,664,718 ns/op (1.66 ms)    47,448 B/op      78 allocs/op
```

**92% of offline warm CAS latency (`1.66 ms` of `1.81 ms/op`) is `AppendAudit` + `PutDecisionAfterOSVAnswer` disk `fsync` + full `decisions.json` atomic rewrite!**

---

## 6. Projected Phase 2 Optimization Backlog (Estimates — Not Measured in Phase 1)

> **Distinction between measured results and projections:** Sections 2–5 report **measured Phase 1 baseline data**. The table and targets below are **unmeasured engineering projections** to guide independently reviewable Phase 2 PRs, each of which must be benchmarked against its immediate predecessor while preserving Douse's single-binary, zero-third-party-Go-dependency architecture and all security invariants (integrity verification, live OSV advisory freshness without cross-process persistent OSV caching, auth isolation, durable hash-chained audit, and fail-closed semantics).

| Seq | Optimization (Independently Reviewable PR) | Measured Phase 1 Bottleneck Addressed | Projected Impact (Estimate) | Security Invariant Requirement |
| :---: | --- | --- | --- | --- |
| **1** | **Anonymous public authentication classification fix (`Npm-Auth-Type`)** | `cas_vfy`: `4,025 ms` overlapping cum (68 bogus `HEAD` calls) on `express_warm`, `2,367 ms` (14 calls) on `vite_warm`, `444 ms` on `toolchain_warm` | Eliminates 100% of bogus public warm-CAS `HEAD` round-trips | Real credentials (`Authorization`, `Cookie`, `Npm-Otp`, `Proxy-Authorization`), existing `AuthGated` records, and `--verify-warm-cache-auth` continue to enforce per-request `verifyTarballDownloadAuth` |
| **2** | **Incremental fingerprint cache accounting and durable store group commit** | `PutFingerprint` = `81.7%` of cold mutex contention; `AppendAudit` + `putDecision` = `92%` of offline warm hit (`1.66 ms/op`) and `12–25×` disk write amplification | Projected >2× faster offline warm CAS commit and removal of O(N²) dir walks | Strict fail-closed durability: `f.Sync()` before returning, exact FIFO audit chaining, and every caller depending on an uncommitted batch mutation inherits persistence failures |
| **3** | **Canonical-public-only conditional disk packument caching (`ETag` / `If-None-Match`)** | `sec_pack`: `56.68 MB` (`17.0 s` overlapping cum) on `vite_warm`, `17.49 MB` (`4.3 s` cum) on `toolchain_warm`, `7.96 s` cum on `express_warm` | Projected major warm-CAS bandwidth and latency reduction via `304 Not Modified` | Restricted strictly to anonymous requests against the canonical public npm registry; live `If-None-Match` validation on every fresh run; live quarantine/malware marks always applied |
| **4** | **Live OSV `/v1/querybatch` micro-batching (no persistent OSV cache)** | `osv_base` + `osv_tgt`: `135` HTTP POSTs (`35.4 s` overlapping cum) on `express_warm`; `28` POSTs on `vite_warm` | Projected steep drop in OSV HTTP request count and upstream throttling without cross-run staleness | Hydrates every non-empty hit via `/v1/query`; preserves `MAL-*` stubs on hydration failure; never caches errors; `osv-fail-mode=closed` unchanged |
| **5** | **Strict provenance- and scope-bound lockfile pre-warming** | Wave-by-wave npm socket serialization (`maxsockets=15`) splitting OSV and `304` checks across multiple serial waves | Projected consolidation of lockfile graph checks into one live OSV batch + parallel `304` checks | Triggered lazily on first anonymous request only; bound strictly to effective npm `@scope:registry` routing and verified public-origin provenance; skips all private/ambiguous entries |
| **6** | **Cold-path predecessor and baseline-OSV pipelining** | `prev` (`51.4 s` overlapping cum on `vite_cold`, `44.5 s` cum on `toolchain_cold`) runs serially after target fetch + inspect | Projected cold-install wall reduction by overlapping target and predecessor work | Preserves exact trust bootstrap state machine, 72 h continuity anchor, memory budget backpressure, and panic-safe resource release |
| **7** | **Analyzer, allocation, zero-alloc semver, and warm-CAS read optimizations** | `listPreviousVersions` = `25.6%` of `vite_warm` allocs; `dxAnalysis` + `lexer` = `66%` of `vite_cold` allocs (`280 MB`) | Projected lower CPU, GC churn, and warm-CAS syscalls | Verified by output-equivalence tests across corpus, replay, and fuzzing suites |
| **8** | **npm configuration probe optimization** | `config_probe_ms` = `60–72 ms` on Linux (`88%` of `repeat_existing_nm` & `warm_npm_*` overhead) | Projected lower process-spawn overhead on flag-free commands | Preserves npm-native CLI/env/`.npmrc` parsing, random sentinel checks whenever any flag token is present, and exact `replace-registry-host === "npmjs"` validation |

### Projected Phase 2 Targets vs. Measured Phase 1 Baseline (Linux `node:24-slim`)

| Workload / Metric | Measured Phase 1 Baseline (`7d819c4`) | Measured Raw `npm_cold_ci` / `npm_warm_ci` | Projected Phase 2 Target (Estimate) |
| --- | ---: | ---: | ---: |
| `web_vite_react` Cold CAS (`douse run -- npm ci`) | 26.84 s | 5.78 s cold | Improve cold ratio vs. same-run `npm_cold_ci` (interleaved comparison) |
| `web_vite_react` Warm CAS (`douse run -- npm ci`, empty npm cache) | 5.37 s | 5.78 s cold / 0.29 s warm | **< 2.0 s** (faster than cold npm, live OSV + live ETag) |
| `app_express` (68 instances / 66 unique artifacts) Warm CAS (`douse run -- npm ci`) | 3.85 s | 1.18 s cold / 0.33 s warm | **< 1.6 s** (comparable to or faster than cold npm, live OSV + live ETag) |
| `small_zod` Warm CAS (`douse run -- npm ci`, empty npm cache) | 1.61 s | 0.59 s cold / 0.19 s warm | **< 1.1 s** (live OSV + live ETag) |
| Persistent `douse start` Warm CAS (empty npm cache) | 0.27 s – 6.30 s | 0.19 s – 0.37 s warm | **<= 1.4×** raw `npm_warm_ci` with 100% live evaluation |
| Security & coverage regressions | 0 | — | **0 (hard gate)** |
