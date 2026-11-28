# `capgate` Engineering Case Studies

Real failures, independent security audit findings, concrete code fixes, and verified Docker benchmark proof collected while hardening `capgate` from `v0.2.0` through `v0.8.0`.

---

## Case Study 1: Scaling Zero-Execution Calibration (`N = 39` → `N = 60` → `N = 905`)

### Problem
Synthetic fixtures cannot capture multi-megabyte production npm packages (`@anthropic-ai/sdk`, `react-dom`, `zod`, `vite`, `vitest`, `playwright-core`, `webpack`, `ioredis`, `mysql2`). Single-version static scanners flag legitimate capability-rich libraries at 25%–85% FPR, making inline blocking unusable.

### Iterative Real-World Discovery & Resolution
1. **`v0.3.0` Live `npm install` (`function-bind@1.1.2`):** Live `capgate run --profile strict -- npm install lodash zod axios` quarantined `function-bind@1.1.2` (~100M weekly downloads) because it added `"prepublish"`. Per the npm 5+ spec, `prepublish` never executes on registry tarball installs. Removing `prepublish` eliminated the false positive while keeping `preinstall`, `install`, and `postinstall` strictly gated. Also split global `Store.mu` into per-subsystem `RWMutex`es after observing `zod@4.6.7` waiting ~7.8s behind CAS disk walks.
2. **`v0.4.0` `N = 60` Calibration (`uuid@14.0.1` & `uuid@14.0.3`):** Quarantined `uuid` (~160M weekly downloads) at `3.3%` FPR because `uuid` migrated `"prepare"` from `husky` to `lefthook`. Per `npm/arborist`, `prepare` never runs on published registry tarballs (only local repos or git URLs, which `capgate` independently blocks via `NonRegistryDeps`).
3. **`v0.8.0` `N = 905` Production Calibration (`160` packages × `5` consecutive pairs):** Scaling calibration 15× surfaced three subtle bugs that `N = 60` had never hit:
   - **Rollup/Vite/esbuild 8-char Base64URL chunk hashes (`tsx`, `vitest`, `playwright-core`):** `normalizeCoupledFilePath` split on the first `.` and only matched hex hashes, triggering `CG-03` on every release (`base.CYbb9pQW.js -> base.CzXt2BO_.js`, `register-loq3nxmB.mjs -> register-C4vWVmug.mjs`).
   - **TypeScript `.d.ts` ambient declarations (`ioredis`):** `RedisCommander.d.ts` interface declarations of `eval(...)` emitted runtime `CODE_EXEC`.
   - **Scalar parser `String.fromCharCode(code)` calls (`minimatch`, `valibot`, `query-string`, `content-type`, `ioredis`, `mysql2`, `nuxt`, `sinon`):** Overly broad `isDynamicCharCodeUse` flagged ordinary UTF-8/MIME/glob decoders as `CapDynamicReflection`.

### Verified Proof (`v0.8.0`, `AnalyzerVersion = 6`)
- Fixing all three dropped `balanced` quarantines from `22/905 (2.43%)` to **`16/905 (1.77%, 95% CP CI [1.01%, 2.86%])`** and `strict` from `42/904 (4.65%)` to **`27/905 (2.98%, 95% CP CI [1.98%, 4.31%])`**, with **878/905 (97.0%) `ALLOW_FAST_LANE`** (`p50 = 12.14 ms`), **zero recall regression** on the 100-sample Datadog corpus (`87%` balanced / `92%` strict), and **100% detection** of Review `#2`'s 10-line sparse `fromCharCode` + `globalThis[...]` exploit (`rt_21`).
- Crucially, **10 of the 16 remaining `balanced` quarantines** are genuine capability escalations a security team wants to inspect (e.g., `underscore@1.13.5` adding `postinstall`, `meow@14.1.0` adding `child_process`, `xml2js@0.6.1` adding `child_process + process.env`, `dotenv-expand@1000.0.0`), leaving only `6/905` (`0.66%`) benign code-shape reviews.

---

## Case Study 2: Closing Independent Security Audit Findings (`v0.5.0`–`v0.7.0`, `CG-01`–`CG-15`)

### Audit Findings
Two independent principal-engineer audits of `v0.4.0` uncovered structural trust, detection, and systems-level flaws beyond simple signature gaps:
1. **Trust & Baseline Laundering (`CG-01`, `CG-02`, `CG-05`, `CG-15`):** Cold-cache predecessor fetches could launder a malicious `v1.0.1` into `v1.0.2`'s baseline; `GetPrevFingerprint` could pick a *newer* version during rollbacks; `audit.jsonl` read errors could silently reset the hash chain; quarantine state was lost on audit rotation.
2. **Sparse Dynamic Reflection Bypass (Review `#2`):** A 10-line payload using sparse `String.fromCharCode` + computed `globalThis[d([...])]` bypassed `v0.4.0` with `ALLOW_FAST_LANE`.
3. **Structural Delta & MCP Schema Gaps (`CG-03`, `CG-04`, `CG-07`, `CG-11`):** `FileCouplingAdded` only checked `0 -> >=1` instead of full coupled-file set diff; non-registry URL/git deps collapsed into `CapInstallHook | CapNetEgress`; MCP diffs missed schema annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) and sensitive input params.
4. **Production Proxy & Storage Hardening (`CG-06`, `CG-08`, `CG-09`, `CG-10`, `CG-13`, `CG-14`):** Custom 30s-stale lockfiles could lose mutual exclusion; `AppendAudit` read the full log ($O(N)$); fingerprint/index/packCache storage lacked hard byte/entry caps; singleflight keyed only on `pkg@ver` without upstream origin/digest/auth scope; tarball fetches dropped same-origin auth headers; in-flight memory lacked a global byte budget.

### Code Fixes & Proof
- **`v0.5.0` (PR `#14`):** Implemented explicit `TrustState` ledger (`decisions.json`), strict older semver ordering, cold-cache `verifyPredecessorTrust` + 72h temporal continuity anchor, fail-closed audit head loading, `CapDynamicReflection`, `tarball.ErrDuplicatePath`, and fail-closed `package.json` `name`/`version` identity validation.
- **`v0.6.0` (PR `#18`):** Implemented full normalized coupled-file set diff (`nextCoupled \ prevCoupled`), first-class `NonRegistryDeps`, semantic MCP tool schema + bounded LCS diffing, declarative `quarantine_new_egress_hosts` + `allowed_egress_hosts`, and two-sided OSV verification (`CVE_REMEDIATED` / `CVE_PERSISTS` / `CVE_INTRODUCED`).
- **`v0.7.0` (PR `#22`):** Implemented zero-dep OS kernel advisory locks (`syscall.Flock` / `LockFileEx`), bounded $O(1)$ reverse-seek audit tail reader, `256 MiB` fingerprint LRU + `50,000` index cap, 5-tuple `SHA-256(origin|pkg|ver|digest|authScope)` singleflight, same-origin tarball auth forwarding, `256 MiB` cancellable `byteBudget`, `64 MiB` byte-weighted `packCache`, and `@sha256` / 40-char commit SHA pinning across `Dockerfile` and GitHub Actions CI.

---

## Case Study 3: Reproducible Air-Gapped Datadog Malware & GuardDog Benchmark (`v0.8.0`)

### Isolation & Reproducibility Protocol (`bench/datadog/`)
To ensure zero host contamination and complete external reproducibility (`CG-17`), the entire harness is checked into [`bench/datadog/`](../bench/datadog/README.md) with a pinned Datadog dataset commit (`72c723be547033c558244520524b117c8d71663b`), pinned `guarddog==3.2.0`, and digest-pinned `python:3.12-slim` (zero Node.js/npm runtime):
1. **Stage A (Isolated Fetcher):** Non-root `UID 10001` container pulls 20 real benign npm release pairs and 100 deterministically sampled Datadog `samples/npm/malicious_intent/*.zip` archives, decrypting zips in memory into standard `.tgz` archives inside an ephemeral Docker volume (`corpus_lock.json` records every SHA-256).
2. **Stage B (Air-Gapped Evaluator):** `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid,size=512m` evaluates both **Delta vs. Stateless** and a **Symmetric Single-Version Baseline** (no `v_prev` for either tool) plus the 22 author-authored red-team regression vectors.
3. **Stage C (Guaranteed Teardown):** `run.sh` / `run.ps1` destroy the disposable volume and evaluator image automatically.

### Verified `v0.8.0` Results (`N = 20` Benign + `N = 100` Real Datadog Malware)

| Mode / Strategy | Benign FP (`N=20`) | Benign FPR *(95% CP CI)* | Malware TP (`N=100`) | Recall *(95% CP CI)* | Precision | F1 | `p50` / `p95` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| GuardDog 3.2.0 (`all rules`, stateless) | 17/20 | 85.0% `[62.1%, 96.8%]` | 78/100 | 78.0% `[68.6%, 85.7%]` | 82.1% | 80.0% | 513.3 / 1,468.0 ms |
| GuardDog 3.2.0 (`threat-*`, stateless) | 5/20 | 25.0% `[8.7%, 49.1%]` | 66/100 | 66.0% `[55.9%, 75.2%]` | 93.0% | 77.2% | 513.3 / 1,468.0 ms |
| `capgate v0.8.0` (`balanced`, single-version no `v_prev`) | 14/20 | 70.0% `[45.7%, 88.1%]` | 87/100 | 87.0% `[78.8%, 92.9%]` | 86.1% | 86.6% | 4.7 / 191.1 ms |
| `capgate v0.8.0` (`balanced`, **delta $\Delta\text{Cap}^+$**) | **0/20** | **0.0%** `[0.0%, 16.8%]` | **87/100** | **87.0%** `[78.8%, 92.9%]` | **100.0%** | **93.1%** | **4.7 / 191.1 ms** |
| `capgate v0.8.0` (`strict`, **delta $\Delta\text{Cap}^+$**) | 2/20 | 10.0% `[1.2%, 31.7%]` | **92/100** | **92.0%** `[84.8%, 96.5%]` | **97.9%** | **94.9%** | **4.7 / 191.1 ms** |

### Honest Takeaway
- Comparing the single-version row (`70%` FPR) against the delta row (`0%` FPR) demonstrates empirically that **historical $\Delta\text{Cap}^+$ diffing**—not relaxed detection—drives `capgate`'s low false-positive rate.
- On the 100 real Datadog samples, 7 of `capgate strict`'s 8 misses also produced zero findings in GuardDog `all rules` (zero-code transitive wrappers/placeholders), while 1 (`@wizloft/harness`) triggered GuardDog non-threat capability rules.
- Running `capgate` inline as the zero-wait registry proxy paired with `npm config set ignore-scripts true`, frozen lockfiles, and offline deep scanners provides the strongest defense-in-depth posture.
