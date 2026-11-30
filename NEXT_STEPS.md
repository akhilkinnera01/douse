# Roadmap and verification history

## Phase 1 verification

The balanced calibration used six consecutive stable versions of each package in [the package list](bench/calibration/packages.txt). For this run, a local registry snapshot served the same 1,110 archives and metadata to each revision. All 925 adjacent pairs completed. Snapshot tarballs were checked against their registry digests. The live registry changes over time, so a later run may select different releases.

| Revision | Fast lane | Warning | Quarantine |
| --- | ---: | ---: | ---: |
| Advisory recovery baseline (`6ccb023`) | 894 | 13 | 18 |
| Predecessor verification (`2ecc4ca`) | 894 | 13 | 18 |
| Reachable modules (`4f1340e`) | 894 | 13 | 18 |
| Binaries and registry dependencies (`e8ea6e3`, analyzer 12) | 888 | 18 | 19 |

The strict profile evaluated the same 925 pairs with zero errors. The advisory recovery baseline yielded 894 fast lane, zero warnings and 31 quarantines. Analyzer 12 yielded 888 fast lane, five warnings and 32 quarantines. The same six pairs changed in both profiles.

The first three balanced revisions agreed on every pair. In the last revision, `source-map@0.7.5` changed the bytes of `lib/mappings.wasm` and moved from fast lane to quarantine. Five upgrades moved from fast lane to warning because a newly declared dependency had no literal import in the scanned sources. They were `@apollo/server@5.5.2`, `nuxt@4.7.0`, `styled-components@6.6.0`, `swc@1.0.11` and `@babel/core@8.1.3`. These counts measure policy decisions. The packages lack malicious/benign ground-truth labels for each individual change.

To run the same protocol with a registry snapshot, build with `make build` and run `./bin/capgate calibrate --registry <snapshot-url> --packages-file bench/calibration/packages.txt --pairs 5 --profile balanced --json`. Calibration compares fingerprints. The live proxy also checks the age of newly added dependencies and the trustworthiness of predecessors. [Dependency history tests](internal/proxy/dependency_history_test.go) � [Predecessor tests](internal/proxy/dropper_quarantine_test.go)

The [CI workflow](.github/workflows/ci.yml) lists the Linux and Windows vet checks, race tests, staticcheck, govulncheck, five native fuzz targets, offline bench, replay and live installation checks. Run replay after building with `./bin/capgate replay` and `./bin/capgate replay --profile strict`.

## Historical roadmap through v0.8.0

The following milestones describe analyzer 6 and earlier releases.

## 1. Completed & Verified Milestones (`v0.4.0` → `v0.8.0`)

All four phases of the independent principal-engineering security & systems audit remediation (`CG-01`–`CG-17` + Review `#2`) are complete, race-tested, fuzz-tested, and verified inside hardened Docker containers:

- **`v0.4.0` (PR `#9`, closed `#1`–`#8`) — Core $\Delta\text{Cap}^+$, SSRF Hardening & SARIF 2.1.0:**
  - `net.Dialer.Control` SSRF IP guard, unconditional cloud metadata lock, redirect host allowlist, warm-cache SRI, Unicode identifier escape decoding, array-join & `const` folding, static `base64`/`hex` decoding, OASIS SARIF 2.1.0, Prometheus `/metrics`, 200-worker thundering herd (`1` upstream fetch), and 3.09M+ native Go fuzz executions (`0` crashes).
- **`v0.5.0` — Phase 1 (PR `#14`, closed `#10`–`#13`) — Trust Model, Sparse Reflection & Archive Integrity:**
  - Explicit `TrustState` lifecycle ledger (`decisions.json`, `CG-15`), cold-cache `verifyPredecessorTrust` + 72h temporal continuity anchor (`CG-01`), strict older semver baseline ordering (`CG-02`), fail-closed audit head loading (`CG-05`), `CapDynamicReflection` closing Review `#2`'s 10-line sparse `fromCharCode` + `globalThis[...]` bypass, `tarball.ErrDuplicatePath`, and fail-closed `package.json` `name`/`version` identity validation.
- **`v0.6.0` — Phase 2 (PR `#18`, closed `#15`–`#17`) — Structural $\Delta\text{Cap}^+$, Semantic MCP & Egress Policy:**
  - Full normalized coupled-file set diff (`CG-03`), first-class `NonRegistryDeps` delta (`CG-04`), semantic MCP tool schema & annotation diffing (`readOnlyHint`, `destructiveHint`, `openWorldHint`, sensitive params, server `instructions`) + bounded order-preserving LCS diffing (`CG-07`), declarative `quarantine_new_egress_hosts` + `allowed_egress_hosts` (`CG-11`), and two-sided OSV verification (`CVE_REMEDIATED` / `CVE_PERSISTS` / `CVE_INTRODUCED`).
- **`v0.7.0` — Phase 3 (PR `#22`, closed `#19`–`#21`) — Production Proxy, Storage Quotas & Digest-Pinned CI:**
  - Zero-dependency OS kernel advisory locks (`syscall.Flock` on Unix, `LockFileEx` on Windows, `CG-09`), bounded $O(1)$ reverse-seek audit tail reader (`CG-10`), `256 MiB` fingerprint LRU + `50,000` index entry cap (`CG-08`), 5-tuple `SHA-256(origin|pkg|ver|digest|authScope)` singleflight + same-origin tarball auth forwarding (`CG-06`), cancellable `256 MiB` global `byteBudget` (`CG-13`), `64 MiB` byte-weighted `packCache` (`CG-14`), and `@sha256` / 40-char commit SHA pinning across `Dockerfile` and `.github/workflows/ci.yml`.
- **`v0.8.0` — Phase 4 (closed `#23`–`#25`) — Reproducible Benchmarks, `N = 905` Calibration & Honest Docs:**
  - Asserted cached decision parity in `internal/eval/eval.go`, relabeled `capgate bench` as Offline Fixture Smoke & Latency Suite with real loopback full-stack HTTP proxy latency tiers (`0.745 ms` cold p50 / `0.292 ms` warm p50, `CG-16`), and added concurrent `--packages-file` + exact Clopper–Pearson 95% CIs to `capgate calibrate`.
  - Checked in the reproducible, zero-escape air-gapped Docker benchmark harness under [`bench/datadog/`](bench/datadog/README.md) (`make bench-datadog`, pinned Datadog commit `72c723be5470`, `guarddog==3.2.0`, `CG-17`) with both delta-vs-stateless and symmetric single-version baselines.
  - Ran `N = 905` live production calibration across 160 npm packages (`make calibrate-large`), caught and fixed Rollup/Vite 8-char Base64URL chunk hash normalization, `.d.ts` skipping, and scalar `String.fromCharCode` precision (`AnalyzerVersion = 6`): **97.0% `ALLOW_FAST_LANE`**, **1.77% `balanced` quarantine rate** (`10` genuine escalations + `6` code-shape reviews), **87% balanced / 92% strict** single-version quarantine rate on 100 Datadog malware archives. GuardDog timing in this harness includes interpreter and scanner startup.

---

## 2. Next-Generation Horizon (`v1.0.0` Candidates)

1. **Transitive Lockfile-Graph $\Delta\text{Cap}^+$ (`capgate lockdiff`):** Analyze entire `package-lock.json` / `pnpm-lock.yaml` PR diffs to catch zero-payload transitive wrapper attacks before install time.
2. **Intra-Procedural Dataflow Taint Slices:** Lightweight token-window source→sink flow tracking for tighter custom-domain egress enforcement on already-coupled SDKs.
3. **External Append-Only Audit Sink:** Optional OpenTelemetry / webhook / S3 Object Lock audit log shipping for multi-replica CI mirrors.
4. **eBPF / Landlock Runtime Companion:** Enforce `capgate`'s statically extracted capability bitmask at runtime during `npx` MCP server execution.
