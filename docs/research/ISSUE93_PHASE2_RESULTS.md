# Issue #93 — Phase 2 Hot-Path Optimization Results

> **Scope (Phase 2 — Hot-Path Implementation & Before/After Verification):** Implements the profile-driven optimizations ranked in [`ISSUE93_PERF_BASELINE.md`](ISSUE93_PERF_BASELINE.md) on top of the Phase 1 baseline (PR #103, commit `4dea9fd`) while preserving Douse's single-binary, zero-third-party-Go-dependency architecture and **all security invariants** (live cryptographic SHA-512/SRI integrity checks, live OSV malware enforcement without cross-run OSV staleness, strict auth isolation, durable `fsync` hash-chained audit logging, and truthful post-run inspection coverage).

---

## 1. Summary of Optimizations Implemented

| # | Optimization | Files | Security & Correctness Invariants Preserved |
| :---: | --- | --- | --- |
| **1** | **Fix `Npm-Auth-Type` warm-CAS bogus `HEAD` probe bug** | `internal/proxy/fetcher.go`, `internal/proxy/cache_security_parity_test.go` | `authScopeHash` treats requests carrying no credential headers (`Authorization`, `Cookie`, `Npm-Otp`, `Proxy-Authorization`) as `"anon"`, ignoring npm's non-secret `Npm-Auth-Type: web` header. Authenticated requests still isolate all 4 credential headers + `Npm-Auth-Type`, set `fp.AuthGated = true`, and always re-authorize via upstream `HEAD`/`Range` probe on warm CAS hits. |
| **2** | **Persistent conditional (`ETag` / `If-None-Match`) disk packument cache (anonymous public only)** | `internal/store/packument_cache.go`, `internal/store/store.go`, `internal/proxy/fetcher.go`, `internal/proxy/proxy.go` | Stores gzip-compressed security packument metadata (`packuments/meta/`) and abbreviated packument bodies (`packuments/abbr/`) **only for anonymous requests (`authScope == "anon"`)** with a non-empty `ETag`, bounded by `MaxPackumentCacheBytes` (64 MiB default) with incremental byte tracking. Every new `douse run` still performs a live `If-None-Match` check against upstream (`304 Not Modified` = 0 bytes downloaded, zero staleness) and always applies live quarantine/malware state from `decisions.json`. Authenticated requests never read or write the disk packument cache. |
| **3** | **OSV `/v1/querybatch` micro-batching + `LookupBatch` in-flight coalescing + lazy public-only lockfile pre-warm** | `internal/osv/osv.go`, `internal/osv/batch.go`, `internal/osv/batch_test.go`, `internal/proxy/prewarm.go`, `internal/proxy/proxy.go`, `cmd/douse/main.go` | Transparent 6 ms micro-batcher coalesces concurrent `Lookup` calls (`>= 4` unique items -> `/v1/querybatch`; `1..3` items -> parallel `/v1/query` in 1 RTT to avoid double-RTT CVE hydration on small installs). Auto-falls back to `/v1/query` on `404`/`405`/`501` or non-batch mock responses; hydrates every non-empty hit via `/v1/query` (preserving `MAL-*` stubs on hydration failure); never caches errors (`osv-fail-mode=closed` unchanged). Lazy `sync.Once` lockfile pre-warm triggers **only on the first incoming anonymous request** (0 upstream/OSV traffic on unobserved `warm_npm_*` runs), strictly skips private registries and `AuthGated` packages, never modifies `package-lock.json`, and cancels immediately on `Server.Shutdown`. |
| **4** | **Cold-path predecessor & baseline-OSV pipelining** | `internal/proxy/fetcher.go`, `internal/proxy/trust.go`, `internal/proxy/advisories.go`, `internal/proxy/budget.go` | Runs `ensurePrevFingerprint` concurrently with target tarball download/inspection when `memBudget.HasHeadroom(16 MiB)` and multiple fetch slots exist; releases target slots/budget before joining on error or panic (`TestPanicReleasesBudgetAndFetchSlot` passes with 0 leaked bytes/slots). Overlaps `baselineMalware` OSV checks with cold predecessor and continuity-anchor downloads. |
| **5** | **Store commit & mutex optimizations** | `internal/store/store.go`, `internal/store/decisions.go` | Incremental `fpCacheBytes` tracking removes O(N²) `filepath.WalkDir` under `indexMu.Lock()` in `PutFingerprint` (81.7% of Phase 1 cold mutex contention). Synchronous leader-follower group commit in `AppendAudit` and `putDecision` preserves strict FIFO hash-chaining and `f.Sync()` before any caller returns, while skipping redundant full-file `decisions.json` rewrites on identical warm-hit decisions. |
| **6** | **CPU, allocation, and warm-CAS read reductions** | `internal/proxy/packument.go`, `internal/store/store.go`, `internal/store/decisions.go`, `internal/proxy/trust.go`, `internal/proxy/fetcher.go`, `internal/proxy/decisions.go`, `internal/capability/downloadexec.go`, `internal/capability/analyzer.go` | Zero-alloc `compareSemver` (`strings.Cut` instead of `strings.Split`); single stat-validated `Store.GetPackageDecisions(pkg)` snapshot in `ensurePrevFingerprint`/`hasAgedRelease` instead of 700+ per-version `os.Stat` calls; single-pass read+verify+buffer for small warm CAS tarballs (`<= 256 KiB`, delivered in `<= 32 KiB` chunks); flat arena packing + compact `tokFlags` bitset + skipping flow-only passes when `!runFlow` in `dxAnalysis`; `maxPooledTokens` raised from `65536` to `262144`. |
| **7** | **Skip redundant CLI-sentinel npm probe on flag-free commands** | `cmd/douse/npm_config.go` | Drops the 2nd sentinel `npm config list` spawn (3 -> 2 parallel npm probes) when `probeArgs` contains zero `-`-prefixed tokens (mathematically unable to set CLI options in `nopt`), while retaining all 3 probes whenever any `-` token is present. |

---

## 2. Before vs. After Benchmark Results (Phase 1 vs. Phase 2)

Measured with the identical harness ([`bench/results/run_repeat_install_baseline.cjs`](../../bench/results/run_repeat_install_baseline.cjs), `ITERS=5` interleaved runs per workload, Linux `node:24-slim` / `npm 11.21.3`, identical verified installed-graph SHA-256 across all 10 modes).
Raw datasets: Phase 1 [`repeat_install_baseline.json`](../../bench/results/repeat_install_baseline.json) vs. Phase 2 [`repeat_install_phase2.json`](../../bench/results/repeat_install_phase2.json).

### 2.1 Wall-Clock Latency (Median of 5 Interleaved Runs, ms)

#### `douse_cold_npm_warm_cas_ci` — Ephemeral `douse run`, empty npm cache, warm Douse CAS (100% live evaluated, `unobserved = 0`)

| Workload | `npm_cold_ci` (same run) | Phase 1 `douse run` | Phase 2 `douse run` | Phase 2 Speedup | Phase 2 vs. `npm_cold_ci` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `small_zod` (1 pkg) | 384.7 ms | 1,606.2 ms | **1,045.2 ms** | **1.54×** | 2.72× |
| `medium_toolchain` (3 pkgs) | 8,700.4 ms | 3,723.8 ms | **1,072.1 ms** | **3.47×** | **0.12× (8.1× faster than cold npm)** |
| `web_vite_react` (14 pkgs) | 10,337.4 ms | 5,365.1 ms | **1,813.1 ms** | **2.96×** | **0.18× (5.7× faster than cold npm)** |
| `app_express` (68 entries / 66 uniq) | 1,672.0 ms | 3,846.5 ms | **1,554.3 ms** | **2.47×** | **0.93× (faster than cold npm)** |

#### `douse_warm_npm_warm_cas_omitted_resolved_ci` — Portable #88 lockfile (`resolved` omitted, 100% live evaluated, `unobserved = 0`)

| Workload | Phase 1 | Phase 2 | Speedup |
| --- | ---: | ---: | ---: |
| `small_zod` (1 pkg) | 2,072.0 ms | **1,380.2 ms** | **1.50×** |
| `medium_toolchain` (3 pkgs) | 7,527.0 ms | **2,021.8 ms** | **3.72×** |
| `web_vite_react` (14 pkgs) | 8,707.7 ms | **4,351.8 ms** | **2.00×** |
| `app_express` (68 entries / 66 uniq) | 4,603.9 ms | **1,666.4 ms** | **2.76×** |

*(Note: In the isolated harness, each omitted-`resolved` iteration starts from a copy of `seed_cas` primed via canonical `npm ci`, so `packuments/abbr/` is cold on each iteration. In real developer usage where the Douse data directory persists across runs, abbreviated packuments also revalidate via `304 Not Modified`, verified empirically at `55.6 ms / 0 B` vs `801.8 ms / 2.37 MB` on `vite`.)*

#### `douse_start_cold_npm_warm_cas_ci` — Persistent `douse start` daemon, empty npm cache, warm CAS (100% live evaluated, `unobserved = 0`)

| Workload | `npm_warm_ci` (same run) | Phase 1 `douse start` | Phase 2 `douse start` | Phase 2 Speedup | Phase 2 vs. `npm_warm_ci` | Phase 2 vs. `npm_cold_ci` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `small_zod` (1 pkg) | 167.5 ms | 270.5 ms | **184.1 ms** | **1.47×** | **1.10×** | **0.48× (2.1× faster)** |
| `medium_toolchain` (3 pkgs) | 318.6 ms | 2,301.0 ms | **406.5 ms** | **5.66×** | **1.28×** | **0.05× (21× faster)** |
| `web_vite_react` (14 pkgs) | 294.5 ms | 6,302.4 ms | **383.1 ms** | **16.45×** | **1.30×** | **0.04× (27× faster)** |
| `app_express` (68 entries / 66 uniq) | 335.1 ms | 1,212.3 ms | **442.5 ms** | **2.74×** | **1.32×** | **0.26× (3.8× faster)** |

#### `douse_cold_npm_cold_cas_ci` — Cold npm + cold Douse CAS (ratio normalized to same-run `npm_cold_ci` to account for live WAN variance)

| Workload | Phase 1 Wall (`vs npm_cold_ci`) | Phase 2 Wall (`vs npm_cold_ci`) | Cold Ratio Improvement |
| --- | ---: | ---: | ---: |
| `small_zod` (1 pkg) | 1,734.6 ms (2.94×) | **1,325.9 ms** (3.45×) | −23.6% wall |
| `medium_toolchain` (3 pkgs) | 34,182.2 ms (4.16×) | **25,651.4 ms** (**2.95×**) | **−25.0% wall / −29% ratio** |
| `web_vite_react` (14 pkgs) | 26,841.2 ms (4.64×) | 50,753.6 ms (4.91×; `npm_cold_ci` spiked 5.78s -> 10.34s) | WAN-bound during window; Go allocs **−21%** (`428.9 MB -> 337.4 MB`) |
| `app_express` (68 entries) | 4,724.5 ms (4.00×) | **4,648.7 ms** (**2.78×**) | **−30% ratio vs. `npm_cold_ci`** |

### 2.2 Per-Stage Telemetry, CPU, Allocations, and Request Reductions (`douse_cold_npm_warm_cas_ci`, iter 3)

| Workload | Metric | Phase 1 | Phase 2 | Reduction |
| --- | --- | ---: | ---: | ---: |
| **`small_zod`** | Security packument bytes / 304s | 4.18 MB / 0 | **0.00 MB / 1** | **−100% bytes** |
| | CAS lookup & verify (`cas_ms`) | 47.3 ms | **0.5 ms** | **95× faster** |
| | Douse CPU (`user + sys`) | 55.8 ms | **34.8 ms** | **−38%** |
| **`medium_toolchain`** | Security packument bytes / 304s | 17.49 MB / 0 | **0.00 MB / 3** | **−100% bytes** |
| | OSV HTTP requests | 6 | **1** | **−83%** |
| | CAS lookup & verify (`cas_ms`) | 444.1 ms | **10.5 ms** | **42× faster** |
| | Douse CPU (`user + sys`) | 204.8 ms | **63.9 ms** | **−69%** |
| **`web_vite_react`** | Security packument bytes / 304s | 56.68 MB / 0 | **0.00 MB / 14** | **−100% bytes** |
| | OSV HTTP requests | 28 | **5** | **−82%** |
| | CAS lookup & verify (`cas_ms`) | 2,645.5 ms | **9.2 ms** | **288× faster** |
| | Douse CPU (`user + sys`) | 581.3 ms | **119.1 ms** | **−80%** |
| | Go total heap allocs | 29.0 MB | **19.3 MB** | **−33%** |
| **`app_express`** | Security packument bytes / 304s | 4.53 MB / 0 | **0.00 MB / 65** | **−100% bytes** |
| | OSV HTTP requests | 135 | **3** | **−98%** |
| | CAS lookup & verify (`cas_ms`) | 5,305.1 ms | **5.4 ms** | **982× faster** |
| | Cumulative OSV baseline wait | 32,375.5 ms | **9,227.1 ms** | **−72%** |
| | Douse CPU (`user + sys`) | 316.7 ms | **138.8 ms** | **−56%** |
| | Go total heap allocs | 35.4 MB | **20.6 MB** | **−42%** |

### 2.3 Offline Deterministic Microbenchmarks (`bench/results/hotpath_profile_test.go`)

| Benchmark | Phase 1 | Phase 2 (Isolated) | Improvement |
| --- | --- | --- | --- |
| `BenchmarkHotPathWarmCASHit` | `1.81 ms/op`, `146,913 B/op`, `725 allocs/op` | **`0.85 ms/op`**, **`70,521 B/op`**, **`700 allocs/op`** | **2.13× faster, −52% alloc bytes** |
| `BenchmarkHotPathStoreAuditAndDecisionCommit` | `1.66 ms/op`, `47,448 B/op`, `78 allocs/op` | **`0.80 ms/op`**, **`8,921 B/op`**, **`50 allocs/op`** | **2.09× faster, −81% alloc bytes** |

---

## 3. Verification Matrix

All checks executed against the Phase 2 branch (`perf/phase2-hotpath-optimizations`):

- **Static analysis & formatting:** `go vet ./...`, `GOOS=windows go vet ./...`, `staticcheck@v0.7.0 ./...`, LF `gofmt` on all modified/new Go files, `python bench/results/generate_charts.py --check` — all clean.
- **Race detector & unit/security suites:** `go test -race -count=1 ./...` — **100% PASS** across all 15 Go packages, including new regression tests:
  - `TestWarmCachePublicNPMAuthTypeNoBogusHeadProbe` (anonymous `Npm-Auth-Type: web` skips bogus `HEAD`; authenticated & `AuthGated` still re-authorize)
  - `TestDiskConditionalPackumentCacheAndAuthIsolation` (ETag 304 across restarts, 200 refresh on ETag change, strict auth isolation)
  - `TestLockfilePrewarmCoalescingAndPrivacy` (0 requests -> no prewarm, private registry URLs never leaked to upstream or OSV, public targets coalesced into 1 `/v1/querybatch` + `304` revalidations)
  - `TestClient_Lookup_MicroBatchesConcurrentRequestsAndHydratesHits`, `TestClient_Lookup_MicroBatchFallbackAndFailClosed`, `TestClient_Lookup_CoalescesOntoInflightLookupBatch`
- **Replay & offline benchmark suites:** `douse bench` (100% recall, 0% FPR, warm full-stack p50 = `0.97–1.03 ms`), `douse replay`, `douse replay --profile strict`, `douse replay --flow-diff enforce` — all 100% PASS with valid audit hash chains.
- **Native Go fuzzing smoke tests:** `FuzzExtractTokens`, `FuzzInspectBytes`, `FuzzSummarize` (5s each, >1.48M executions) — 0 failures.
- **Cross-platform real-npm matrix** (`TestValidateEffectiveNPMRunConfigRealNPM`, `TestPortableNPMLockfile`, `TestRunCoverageRealNPMCacheMatrix`):
  - Linux `node:24-slim` (`npm 11.21.3`) — PASS
  - Linux `node:22-alpine` (`npm 10.9.9`) — PASS
  - Native Windows (`npm 11.17.0`) — PASS
