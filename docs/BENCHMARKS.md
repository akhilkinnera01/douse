# Douse Benchmarks & Reproducible Evaluation (`AnalyzerVersion = 21`)

This document is the central public record of Douse's detection effectiveness, installation latency, streaming memory consumption, concurrent throughput, and real-world npm ecosystem compatibility. Every figure below is generated deterministically from raw JSON files checked into [`bench/results/`](../bench/results/) via [`bench/results/generate_charts.py`](../bench/results/generate_charts.py).

---

## Evaluation Environment & Reproducibility Metadata

| Field | Value |
|---|---|
| **Douse Version** | `douse v1.2.0` (`CGO_ENABLED=0`, static binary `9.7 MiB` stripped) |
| **Analyzer Version** | `AnalyzerVersion = 21` |
| **Evaluated Git Commit** | `bc89763` (zero Go source changes between `4acd3b6` and `b430262`) |
| **Hardware** | 13th Gen Intel Core i9-13900 (32 logical CPUs), 15 GiB RAM |
| **Operating System** | Linux `6.18.33.2-microsoft-standard-WSL2` (`x86_64`) via Docker |
| **Go / Node.js / npm** | `go1.26.11 linux/amd64` · `Node.js v24.23.0` · `npm 11.21.3` |
| **Evaluation Date** | December 2, 2026 |
| **Raw Data & Chart Generator** | [`bench/results/`](../bench/results/) · [`generate_charts.py`](../bench/results/generate_charts.py) |

---

## 1. Detection Effectiveness and Differential FPR

![Detection Effectiveness and Differential FPR (Analyzer 21)](../assets/charts/detection_effectiveness.svg)

### Methodology & Fair Comparison Rules

- **External vs. Synthetic Separation:** Real malware samples come from Datadog's `malicious-software-packages-dataset` at pinned commit `72c723be547033c558244520524b117c8d71663b` (`N = 100`, air-gapped Docker container, zero Node/npm runtime). Author-authored synthetic red-team vectors (`N = 22`) and end-to-end real-proxy incident replays (`N = 16`) are reported in separate tables and never mixed into external recall.
- **Delta vs. Stateless Honesty:** In production, Douse compares upgrades against a trusted predecessor (`v_prev → v_next`), whereas GuardDog `3.2.0` is a single-version static scanner (`v_next` only). We report **both** Douse's production delta mode and a strict **apples-to-apples symmetric single-version baseline** (`empty_prev → v_next`) on the exact same archives.
- **Zero-Error Accounting:** Resource refusals and scanner errors never count as detections (`0` errors across all `142` evaluated archives for both Douse and GuardDog).

### External Air-Gapped Evaluation (`N = 100` Real Malware + `N = 20` Real Benign Upgrades)

| Mode / Scanner | Evaluation Basis | Benign Quarantined (`N=20`) | Benign FPR (95% CP CI) | Malware Quarantined (`N=100`) | Recall (95% CP CI) | Precision / F1 | Archive `p50` / `p95` |
|---|---|---:|---:|---:|---:|---:|---:|
| **`douse v1.2.0` (`balanced`)** | **Delta (`v_prev → v_next`, prod)** | **0 / 20** *(1 warn)* | **0.0%** `[0.0%, 16.8%]` | **83 / 100** *(9 warn, 8 fast)* | **83.0%** `[74.2%, 89.8%]` | **100.0% / 90.7%** | `5.1 ms` / `372.6 ms` |
| **`douse v1.2.0` (`strict`)** | **Delta (`v_prev → v_next`, prod)** | **1 / 20** *(0 warn)* | **5.0%** `[0.1%, 24.9%]` | **90 / 100** *(2 warn, 8 fast)* | **90.0%** `[82.4%, 95.1%]` | **98.9% / 94.2%** | `5.1 ms` / `372.6 ms` |
| `douse v1.2.0` (`balanced`) | Symmetric single-version (no `v_prev`) | 13 / 20 *(6 warn)* | 65.0% `[40.8%, 84.6%]` | 83 / 100 | 83.0% `[74.2%, 89.8%]` | 86.5% / 84.7% | `5.1 ms` / `372.6 ms` |
| `douse v1.2.0` (`strict`) | Symmetric single-version (no `v_prev`) | 19 / 20 *(0 warn)* | 95.0% `[75.1%, 99.9%]` | 90 / 100 | 90.0% `[82.4%, 95.1%]` | 82.6% / 86.1% | `5.1 ms` / `372.6 ms` |
| GuardDog `3.2.0` (`threat-*`) | Single-version (stateless) | 5 / 20 | 25.0% `[8.7%, 49.1%]` | 66 / 100 | 66.0% `[55.9%, 75.2%]` | 93.0% / 77.2% | `506.6 ms` / `1,528.4 ms` |
| GuardDog `3.2.0` (`all rules`) | Single-version (stateless) | 17 / 20 | 85.0% `[62.1%, 96.8%]` | 78 / 100 | 78.0% `[68.6%, 85.7%]` | 82.1% / 80.0% | `506.6 ms` / `1,528.4 ms` |

*Note: GuardDog per-archive latency includes Python + Semgrep CLI startup on every archive invocation.*

### Separate Synthetic Regression & Proxy Replay Suites (Author-Authored)

| Suite | Policy / Mode | Malicious / Incident Blocked | Benign Allowed | Raw Data |
|---|---|---:|---:|---|
| Red-team evasion vectors (`N = 22`) | `balanced` / `strict` | `20/22` *(2 warn)* / **`22/22`** *(GuardDog: `9/22`)* | — | [`analyzer21_datadog_eval.json`](../bench/results/analyzer21_datadog_eval.json) |
| Real-proxy replay (`N = 12`) | `balanced` (`flow_diff: shadow`) | **`7/7` (`100%`)** | **`5/5` (`0% FPR`)** | [`analyzer21_replay_balanced.json`](../bench/results/analyzer21_replay_balanced.json) |
| Real-proxy replay (`N = 12`) | `strict` (`flow_diff: shadow`) | **`7/7` (`100%`)** | **`5/5` (`0% FPR`)** | [`analyzer21_replay_strict.json`](../bench/results/analyzer21_replay_strict.json) |
| Real-proxy replay (`N = 16`) | `balanced` (`flow_diff: enforce`) | **`10/10` (`100%`)** | **`6/6` (`0% FPR`)** | [`analyzer21_replay_enforce.json`](../bench/results/analyzer21_replay_enforce.json) |
| Offline fixture bench (`N = 21`) | `balanced` + 50-worker singleflight | **`11/11` (`100%`)** | **`10/10` (`0% FPR`)** | [`analyzer21_bench.json`](../bench/results/analyzer21_bench.json) |

**Reproduce:** `make bench-datadog` (or `powershell -ExecutionPolicy Bypass -File .\bench\datadog\run.ps1`), `douse replay --flow-diff enforce --json`, `douse bench --concurrency 50 --json`.

---

## 2. Installation Latency: Direct `npm` vs. Douse Cold and Warm CAS

![Installation Latency Comparison](../assets/charts/install_latency.svg)

Measured in Linux Docker (`node:24-slim`, Node `v24.23.0`, npm `11.21.3`) against live `registry.npmjs.org` with `--no-audit --no-fund --ignore-scripts --prefer-online` and an **empty npm cache** on every iteration (`5` interleaved iterations per mode to control for CDN jitter; `--profile balanced --osv=true`).

| Workload | Resolved Pkgs | Direct `npm` `p50` / `p95` (`p99`) | Douse Cold CAS `p50` / `p95` (`p99`) | Cold Overhead (`p50`) | Douse Warm CAS `p50` / `p95` (`p99`) | Warm Delta (`p50`) |
|---|---:|---:|---:|---:|---:|---:|
| **Small** (`zod@3.24.2`) | 1 | `2.13 s` / `7.80 s` (`7.80 s`) | `3.50 s` / `6.43 s` (`6.43 s`) | `+64.3%` | `2.88 s` / `3.22 s` (`3.22 s`) | `+35.4%` |
| **Toolchain** (`esbuild@0.28.2` + `typescript@5.8.3`) | 28 | `6.72 s` / `15.07 s` (`15.07 s`) | `19.47 s` / `42.71 s` (`42.71 s`) | `+189.7%` | **`3.37 s`** / `4.20 s` (`4.20 s`) | **`-49.8%` (faster)** |
| **Web App** (`vite@6.3.5` + `react@19.1.0`) | 65 | `8.20 s` / `9.74 s` (`9.74 s`) | `21.16 s` / `25.67 s` (`25.67 s`) | `+158.1%` | **`7.40 s`** / `7.46 s` (`7.46 s`) | **`-9.8%` (faster)** |

- **Cold-cache cost:** First-time inspection on an empty `~/.douse` store takes roughly 1.6×–2.9× direct `npm` because Douse streams and inspects both `v_next` and predecessor continuity anchors before serving tarballs.
- **Warm-CAS advantage:** Once tarballs and fingerprints are cached locally (normal developer runs or CI jobs caching `~/.douse`), Douse serves SHA-512-verified tarballs over loopback while still performing live OSV lookups — outperforming fresh direct `npm install` by **9.8% to 49.8%** on multi-package trees.
- **Loopback HTTP proxy tiers (`douse bench`):** Cold inspection `p50 = 73.7 ms` (`p95 = 85.2 ms`), warm CAS `p50 = 24.6 ms` (`p95 = 35.3 ms`), with `50` concurrent singleflight workers coalescing into `1` upstream fetch (`49` shared).

**Raw data:** [`bench/results/analyzer21_install_latency.json`](../bench/results/analyzer21_install_latency.json) and [`bench/results/analyzer21_bench.json`](../bench/results/analyzer21_bench.json).

---

## 3. Peak Memory Consumption: Buffered (`v1.1.0`) vs. Streaming (`v1.2.0`)

![Peak Memory Consumption: Buffered vs. Streaming](../assets/charts/memory_streaming.svg)

> **Important distinction:** Douse's `--max-inflight-mb` budget controls **estimated** inspection working sets to bound concurrency before work starts. All memory values below are **measured** Linux process resident set sizes (`/proc/self/status` `VmHWM`) and Go runtime `MemStats` (`HeapAlloc`, `TotalAlloc`, `NumGC`, `PauseTotalNs`).

| Workload | Metric | Before (`v1.1.0`, `79634c6`) | After (`v1.2.0`, default limit) | After (`v1.2.0`, `--max-memory-mb=0`) | Change (default) |
|---|---|---:|---:|---:|---:|
| **`lockdiff`** (16 × 16 MiB tarballs + 18.3 MiB packuments) | Measured Peak RSS (`VmHWM`) | `854.5 MiB` | **`30.3 MiB`** | **`28.2 MiB`** | **-96.5%** |
| Same `lockdiff` workload | Peak `HeapAlloc` / `TotalAlloc` | `704.7` / `2,805.5 MiB` | **`10.3` / `37.5 MiB`** | `10.0` / `40.5 MiB` | **-98.5% / -98.7%** |
| Same `lockdiff` workload | GC Cycles / Wall Time | `16` / `807 ms` | **`10` / `297 ms`** | `13` / `292 ms` | **-37.5% / -63.2%** |
| **`proxy`** (8 × 16 MiB tarballs + 18.3 MiB client packuments) | Measured Peak RSS (`VmHWM`) | `383.3 MiB` | **`199.1 MiB`** | `218.7 MiB` | **-48.1%** |
| Same `proxy` workload | Peak `HeapAlloc` / `TotalAlloc` | `317.7` / `2,798.4 MiB` | **`168.8` / `645.7 MiB`** | `166.0` / `649.2 MiB` | **-46.9% / -76.9%** |
| Same `proxy` workload | GC Cycles / Cold → Warm Latency | `35` / `1,200 → 233 ms` | **`17` / `734 → 60 ms`** | `17` / `764 → 65 ms` | **-51.4% / -38.8% (-74.2%)** |
| **Spill-Disk Verification** (16 × 4.0 MiB tarballs, `Analyzer 21`) | Peak Temp Disk Spill / GC Pause | — | **`64.06 MiB` spill / `0.97 ms` (1 GC)** | — | `0` leftover temp files |

Because `lockdiff` Peak RSS drops to `28.2 MiB` even with `--max-memory-mb=0` (`GOMEMLIMIT` disabled), the memory reduction comes directly from the streaming architecture (32 KiB RFC 8259 streaming packument parser, 1 MiB hybrid spill-to-disk `StagedTarball`, open-fd `tarball.Inspect`, zero-leak pooled gzip readers, and `> 64 KiB` streaming binary SHA-256 hashing) rather than aggressive GC throttling.

**Raw data:** [`bench/results/analyzer21_memory_streaming.json`](../bench/results/analyzer21_memory_streaming.json).

---

## 4. Concurrent Throughput & Memory-Budget Saturation

![Concurrent Throughput Scaling and Budget Saturation](../assets/charts/concurrent_throughput.svg)

Measured with [`bench/results/throughput_test.go`](../bench/results/throughput_test.go) (`go test -tags throughputbench -count=1 -v ./bench/results`) against a real loopback `proxy.Server` inspecting `64` distinct realistic `120 KiB` JS packages on cold CAS, followed by `16` concurrent `4.0 MiB` tarballs across three `--max-inflight-mb` settings:

### Concurrency Sweep (`64 × 120 KiB` JS Packages, Cold CAS + Atomic `fsync`)

| Workers | Throughput (`pkg/s`) | `p50` Latency | `p95` Latency | `p99` Latency | CPU Cores Used | Errors |
|---:|---:|---:|---:|---:|---:|---:|
| `1` | `37.9` | `25.7 ms` | `39.1 ms` | `41.1 ms` | `0.22` | `0` |
| `2` | `44.2` | `43.8 ms` | `49.2 ms` | `98.4 ms` | `0.26` | `0` |
| `4` | `55.0` | `71.3 ms` | `93.6 ms` | `98.2 ms` | `0.33` | `0` |
| `8` | `55.0` | `145.2 ms` | `159.1 ms` | `162.7 ms` | `0.41` | `0` |
| `16` | **`57.3`** | `279.5 ms` | `319.1 ms` | `327.0 ms` | `0.38` | `0` |
| `32` | `47.4` | `500.4 ms` | `922.7 ms` | `1,084.7 ms` | `0.30` | `0` |

*Why throughput plateaus around `55–57 pkg/s` at `< 0.45` CPU cores:* Every cold admission persists atomic `fsync`'d CAS tarballs, fingerprints, `latest_index.json`, `decisions.json`, and `audit.jsonl` entries on a single-node store. Local disk `fsync` serialization—not CPU or Go heap—sets the single-node cold ceiling.

### Memory-Budget Saturation (`16` Concurrent `4.0 MiB` Tarballs)

| Setting | Archive Share | Allowed / Refused | `p50` Latency | Peak Spill Disk | `TotalAlloc` | GC Cycles (Pause) | Behavior |
|---|---:|---:|---:|---:|---:|---:|---|
| Default (`--max-inflight-mb=320`) | `256 MiB` | **`16 / 0`** | `4,243.7 ms` | `64.06 MiB` | `157.0 MiB` | `1` (`0.97 ms`) | Full concurrent admission |
| Tight (`--max-inflight-mb=128`) | `64 MiB` | **`16 / 0`** | `5,283.5 ms` | `64.06 MiB` | `161.6 MiB` | `2` (`0.55 ms`) | Graceful backpressure queueing |
| Saturated (`--max-inflight-mb=80`) | `16 MiB` | **`0 / 16`** (`502`) | `38.7 ms` | `48.92 MiB` | `2.7 MiB` | `0` (`0.00 ms`) | Fast fail-closed budget protection |

**Reproduce:** `go test -tags throughputbench -count=1 -v ./bench/results` · **Raw data:** [`bench/results/analyzer21_throughput.json`](../bench/results/analyzer21_throughput.json).

---

## 5. Real-World Ecosystem Compatibility (8 Categories, 32 Packages, 96 Pairs)

![Real-World Ecosystem Compatibility](../assets/charts/ecosystem_compatibility.svg)

Evaluated live against `registry.npmjs.org` (`douse calibrate --pairs 3 --concurrency 6 --flow-diff shadow --json`) across the 32-package 8-category manifest in [`bench/results/ecosystem_packages.json`](../bench/results/ecosystem_packages.json):

| Ecosystem Category | Packages Tested | `balanced` Allow / Warn / Quar / Err | `strict` Allow / Warn / Quar / Err | Notes |
|---|---|---:|---:|---|
| **React & Frontend** | `react`, `react-dom`, `zod`, `tailwindcss` | **12 / 0 / 0 / 0** | **12 / 0 / 0 / 0** | 100% fast-lane |
| **AI SDKs** | `@anthropic-ai/sdk`, `openai`, `ai`, `@google/genai` | **12 / 0 / 0 / 0** | **12 / 0 / 0 / 0** | 100% fast-lane |
| **Backend Frameworks** | `express`, `fastify`, `hono`, `koa` | **12 / 0 / 0 / 0** | **12 / 0 / 0 / 0** | 100% fast-lane |
| **Database Clients** | `pg`, `ioredis`, `mysql2`, `drizzle-orm` | **11 / 1 / 0 / 0** | 11 / 0 / 1 / 0 | `drizzle-orm@0.45.3` added `NET_EGRESS` |
| **JS Build Tools** | `vite`, `esbuild`, `typescript`, `rollup` | **10 / 2 / 0 / 0** | 10 / 0 / 2 / 0 | `vite@8.4.0` coupled file; `typescript@7.0.2` new platform deps |
| **MCP Servers & SDK** | `@modelcontextprotocol/sdk`, `server-filesystem`, `server-memory`, `server-everything` | **10 / 0 / 2 / 0** | 10 / 0 / 2 / 0 | 2 genuine MCP tool/instruction updates (`2026.7.4`) flagged for review |
| **Native Binaries** | `sharp`, `@img/sharp-linux-x64`, `@esbuild/linux-x64`, `lightningcss-linux-x64-gnu` | 3 / 0 / 9 / 0 | 3 / 0 / 9 / 0 | `sharp` wrapper 3/3 allow; see offline `calibrate` timestamp caveat below |
| **WASM Packages** | `source-map`, `esbuild-wasm`, `@img/sharp-wasm32`, `sql.js` | 2 / 0 / 10 / 0 | 2 / 0 / 8 / 2 | Mutated `.wasm` digests require approval by design (`2` transient `sql.js` fetch errors in strict run) |
| **Subtotal (6 JS/AI/MCP/DB categories)** | **24 packages (`72` pairs)** | **67 / 3 / 2 / 0** *(93.1% fast-lane)* | **65 / 0 / 7 / 0** | **0 operational errors** |
| **All 8 categories combined** | **32 packages (`96` pairs)** | **72 / 3 / 21 / 0** *(100% completed)* | 72 / 0 / 22 / 2 | Inspect `p50 = 69.2 ms` (`p95 = 1,947 ms`) |

### Methodological Limitations & Caveats

1. **Unlabeled registry pairs:** Live registry upgrades in `douse calibrate` do not carry independent malicious/benign ground-truth labels; the table reports exact policy decision distributions, not independently verified false-positive rates.
2. **Offline `calibrate` vs. live proxy on Native Platform Binaries:** Pure OS+CPU platform packages (`@img/sharp-linux-x64`, `@esbuild/linux-x64`, `lightningcss-linux-x64-gnu`) are subject to Douse's 72-hour binary-swap guard in `balanced` mode. In live `douse run` and `douse lockdiff`, Douse reads `PublishedAt` from the registry packument and automatically admits aged (`>= 72h`) platform-binary recompiles on the fast lane. Because `douse calibrate` evaluates pairs without propagating packument `PublishedAt` timestamps onto fingerprints, all 9 recompiled native platform pairs triggered the `<72h` guard in this run.
3. **Opaque `.wasm` binaries:** Static JavaScript analysis cannot inspect compiled WebAssembly instructions, so releases that mutate `.wasm` digests (`source-map@0.7.5`, `esbuild-wasm`, `@img/sharp-wasm32`, `sql.js`) intentionally quarantine until reviewed and approved with `douse approve --sha512`.
4. **Live install latency sample size (`n = 5`):** Network latency to `registry.npmjs.org` exhibits occasional CDN tail spikes (visible in `p95`); interleaved runs mitigate drift, and exact per-iteration samples are preserved in [`analyzer21_install_latency.json`](../bench/results/analyzer21_install_latency.json).

**Raw data:** [`analyzer21_ecosystem_balanced.json`](../bench/results/analyzer21_ecosystem_balanced.json) · [`analyzer21_ecosystem_strict.json`](../bench/results/analyzer21_ecosystem_strict.json).

---

## Historical Evaluations Preserved for Reference

- **Phase 3 (`AnalyzerVersion = 14`, 510 pairs across 102 packages):** [`bench/phase3/README.md`](../bench/phase3/README.md) (`500/510` fast-lane in both `balanced` and `strict`).
- **Phase 1 (`AnalyzerVersion = 12`, frozen 925-pair snapshot across 185 packages):** [`docs/research/VERIFICATION_HISTORY.md`](research/VERIFICATION_HISTORY.md#phase-1-verification).
- **`v0.8.0` Technical Report (`AnalyzerVersion = 6`):** [`docs/WHITEPAPER.md`](WHITEPAPER.md).
