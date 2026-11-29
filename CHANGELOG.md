# Changelog

All notable changes to `capgate` are documented in this file. The project follows [Semantic Versioning](https://semver.org/) and preserves its complete, un-squashed commit history.

## [Unreleased]

### Added
- **Flow diff (experimental, shadow by default):** every fingerprint now carries a compact flow summary (constant destinations, recipients and remote code sources at known sinks, plus a package-wide literal inventory), and the policy engine diffs it against the trusted predecessor into tiered findings on `DeltaReport.flow_findings` and `flow_baseline`. A new `flow_diff` policy key and `capgate diff --flow-diff` select `off`, `shadow` (default in every profile; no decision changes), `warn` or `enforce`. Tier 1 and 2 findings also appear in SARIF as `CAPGATE015`. `AnalyzerVersion` is unchanged, so cached fingerprints stay valid; those without a summary report baseline `none` and fail open. See `docs/FLOWDIFF.md`.
- **Flow findings in the audit log:** audit events gain an optional `flow_findings` list (one `T<tier> RULE key file:line` line per finding, capped at 32), recorded in every mode including shadow so the findings can be measured before they decide anything. Events without findings are byte-for-byte unchanged, so existing hash chains still verify.
- **Global API hook detection (shadow only):** flow summaries record writes that replace `fetch`, `XMLHttpRequest`, `WebSocket`, wallet providers, `http.request` or the module loader through a global root, `Object.defineProperty`, `Reflect.set` or `Object.assign`, and the diff reports a new one as `NEW_GLOBAL_HOOK`. The rule is capped at Tier 3, so it never changes a decision, until it is calibrated. Guarded polyfills, Symbol-keyed slots and locally bound `self`, `global` and `top` are not hooks.

### Compatibility
- The policy decoder rejects unknown keys, so a policy file that sets `flow_diff` is refused by older capgate binaries.
- Older binaries drop the unknown `flow_findings` key when they re-hash an audit event, so `capgate audit --verify` from a release before this one reports a log that contains flow findings as tampered. Verify with this release or later.

---

## [v1.0.0] - 2026-11-29

### Added
- **Unified Real-Proxy Incident & Benign Replay Harness (`capgate replay`):** Replays 7 reconstructed historical npm/MCP supply-chain compromises (`ua-parser-js`, `@solana/web3.js`, `eslint-config-prettier`, `nx` s1ngularity, `chalk`, `@ctrl/tinycolor` Shai-Hulud, `@mcp/filesystem-helper` rug-pull) plus 5 benign controls end-to-end through a real `proxy.Server` HTTP handler, verifying HTTP `403`/`200` verdicts, `dist-tags.latest` downgrade protection, warm CAS cache parity, and SHA-256 audit chain integrity.
- **Error-Inclusive Calibration Reporting:** `capgate calibrate` now records `AttemptedPackages`, `EvaluatedPackages`, `FailedPackages`, `CompletionRate`, `ErrorCount`, and `EffectiveFailureRate` so fetch or archive errors are counted as failures rather than silently omitted from denominators.
- **Release Engineering & CI Quality Gates:** Added `staticcheck`, `govulncheck`, and coverage reporting (`go test -coverprofile`) to CI, plus `.goreleaser.yaml` and `.github/workflows/release.yml` for cross-platform archives, SHA-256 `checksums.txt`, CycloneDX SBOMs, and GitHub build-provenance attestations.
- **PyPI & ML Supply-Chain Roadmap ADR:** Added `docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md` analyzing capability-delta defenses for Python/ML compromises including `ultralytics` (Dec 2024) and `torchtriton` (Dec 2022).

### Changed
- Rewrote `README.md` with a 30-second quickstart, freshly measured `v1.0.0` replay and live Docker acid-test figures, and explicit threat-model limitations (single-node locking, external audit head anchoring, brand-new package cooldown+OSV reliance, runtime-registered MCP tool evasion, and same-origin auth token forwarding).

---

## [v0.10.0] - 2026-11-29

### Added
- **Single-Pass Streaming Packument Rewriter:** Replaced `map[string]any` packument round-tripping with a zero-AST RFC 8259 byte scanner (`jsonByteScanner`) and byte-patch splicer (`applyBytePatches`), cutting large-packument allocation amplification to ~2.1× (verified on 39 MB `vite` and 31.6 MB `next` packuments).
- **Rewritten Packument Cache with ETag Revalidation & `memBudget`:** Added `packRespCache` supporting `ETag` / `If-None-Match` (`304 Not Modified` → `REVALIDATED`), immediate invalidation on `decisionEpoch` mutations or live approval/quarantine state changes for `dist-tags.latest`, and global `memBudget` backpressure (`503`).
- **Configurable Archive & Packument Limit Flags:** Exposed `--max-packument-mb`, `--max-tarball-mb`, `--max-uncompressed-mb`, `--max-files`, and `--max-file-mb` on `capgate start` and `capgate run`, with raised defaults (`64 MiB` packument, `48 MiB` tarball, `256 MiB` uncompressed, `12,000` files, `16 MiB` single file, `60s` upstream timeout) so `vite`, `next`, `typescript`, and `date-fns` install cleanly out-of-the-box.
- **Apache License 2.0:** Added root `LICENSE` file.

### Changed
- Split `internal/proxy/proxy.go` (~2,260 lines) into focused modules (`proxy.go`, `packument.go`, `fetcher.go`, `trust.go`, `decisions.go`) with zero exported API changes.
- Skipped buffering `.d.ts`/`.d.mts`/`.d.cts` declaration files into RAM in `tarball.Inspect` while still enforcing file count and uncompressed byte limits.
- Normalized 3-part semver tags in `normalizeCoupledFilePath` (e.g. `sharp-wasm32-0.35.5.node.js` → `sharp-wasm32-*.node.js`).
- Added `ENV GOMEMLIMIT=384MiB` to `Dockerfile` (verified at 192.9 MiB RSS inside a hard `--memory=512m` container after 1.11 GB of traffic).

---

## [v0.9.0] - 2026-11-28

### Security
- **Closed `Accept: install-v1+json` Continuity-Anchor Bypass:** Forced `Accept: application/json` on `capgate`'s internal security metadata fetches (`cloneFullPackumentHeaders`), added compact typed `parsePackumentSecurityMeta`, and introduced `--require-publish-timestamps` (default `true`).
- **Redesigned Cold-Cache Trust Bootstrap:** Replaced unsafe implicit bootstrap with an explicit trust-root state machine (SHA-512 approval, lockfile TOFU via `capgate seed --lockfile`, standalone clean admission, and aged `>= 72h` OSV `MAL-*`-checked zero-escalation continuity). Legacy bootstrap-rejected records in `decisions.json` are migrated to `OBSERVED` at startup.
- **Non-Baseline `WARN` Decisions:** `ALLOW_WARN` verdicts record `TrustWarned` and cannot act as trusted baselines for subsequent releases without explicit SHA-512 approval, preventing slow multi-release capability laundering. Added `baseline_sha512` and `baseline_source` to `AuditEvent`.

### Fixed
- **Path-Bounded Secret Matching & Tightened Entropy Heuristic (`AnalyzerVersion = 7`):** Eliminated false positives on `Symbol.for("react.profiler")` / `.profile` member names and long English/URL literals while keeping true-positive secret-path and compact high-entropy obfuscation detection intact.
- **Deterministic CI Fuzzing:** Switched CI fuzz smoke tests to execution-bounded `-fuzztime=20000x -fuzzminimizetime=100x` (working around `golang/go#75804` / `#82362`), added committed seed corpora under `testdata/fuzz/`, nightly fuzz workflow, and extraction determinism/monotonicity invariants.

---

## [v0.8.0] - 2026-11-28

### Added
- Cached parity assertions and full-stack loopback proxy latency tiers in `capgate bench`.
- Reproducible air-gapped evaluation harness under `bench/datadog/` (`make bench-datadog`).
- `AnalyzerVersion = 6`: Rollup Base64URL chunk-hash filename normalization, `.d.ts` declaration skip, and refined scalar `String.fromCharCode` precision calibrated across `N = 905` live npm release pairs.

---

## [v0.7.0] - 2026-11-28

### Security & Reliability
- Cross-process OS kernel locks (`flock` on Unix, `LockFileEx` on Windows) for durable store mutations.
- $O(1)$ audit log tail reader replacing linear scan on append.
- Bounded CAS disk quota (`--max-cache-mb`), audit log rotation (`--max-audit-mb`), 5-tuple singleflight isolation (`H(registry, pkg, ver, digest, authScope)`), same-origin upstream auth forwarding, `256 MiB` global `byteBudget`, `64 MiB` packument metadata cache cap, and SHA-pinned `Dockerfile` and GitHub Actions.

---

## [v0.6.0] - 2026-11-27

### Security
- Full per-file coupled capability set diffing (`ΔFileCoupling`), first-class non-registry URL/git dependency delta tracking, expanded MCP tool/schema diffing, and fail-closed startup audit-chain verification.

---

## [v0.5.0] - 2026-11-27

### Security
- Explicit artifact trust state machine (`OBSERVED`, `ANALYZED`, `ADMITTED`, `APPROVED`, `QUARANTINED`, `REVOKED`), strictly-older semver predecessor enforcement, durable `decisions.json`, and fail-closed audit write handling.

---

## [v0.4.0] - 2026-11-26

### Added
- Initial zero-dependency Go npm security proxy with static JS/TS lexer, capability-delta (`ΔCap+`) analysis, SSRF egress guard, SHA-512 CAS store, hash-chained `audit.jsonl`, human SHA-512 approvals, OSV lookups, SARIF output, and `capgate run` ephemeral wrapper.
