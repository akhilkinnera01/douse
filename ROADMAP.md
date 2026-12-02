# Douse Roadmap

This document tracks Douse's active engineering and product roadmap. Historical calibration snapshots and completed audit remediation milestones (`v0.4.0`–`v0.8.0` and Phase 1–3 verification) are preserved in [docs/research/VERIFICATION_HISTORY.md](docs/research/VERIFICATION_HISTORY.md) and [CHANGELOG.md](CHANGELOG.md).

---

## Shipped Foundation (`v1.2.0`, `AnalyzerVersion = 21`)

- **Core differential engine:** Local zero-dependency Go registry proxy (`douse run`, `douse start`), 11-bit capability lattice (`ΔCap`), behavioral source-sink coupling, `DOWNLOAD_EXEC`, `DYNAMIC_REFLECTION`, `PHANTOM_GYP`, binary magic + per-path SHA-256 `BinaryDigests`, and semantic MCP/agent instruction diffing.
- **Streaming & constant-memory pipeline:** 1 MiB hybrid spill-to-disk `StagedTarball` with streaming SHA-512 verification, open-fd inspection, zero-leak pooled gzip readers, 32 KiB RFC 8259 streaming packument metadata decoding (`FuzzDecodePackumentSecurityMeta` fuzzed in CI), streaming binary SHA-256 hashing (`> 64 KiB`), and soft heap ceilings (`--max-memory-mb` / `GOMEMLIMIT`).
- **PR & lockfile workflows:** `douse lockdiff` (Git refs, SARIF 2.1.0, PR Markdown comments, `--compare-profile` dry-runs, proxy parity on `@img/sharp-*`), `douse scan` (scheduled OSV + local durable malware monitoring), `douse explain`, `douse doctor`, `douse seed`, and `douse audit --verify` (SHA-256 hash chain + optional HMAC-signed webhook).
- **Experimental destination flow-diff (`flow_diff`):** Shipped in `shadow` mode with deterministic linear step budget (`65,536 + 32/token`), opt-in `warn`/`enforce`, and expanded indirect Node.js loader coverage (`AnalyzerVersion = 21`).

---

## Next Up (Public Launch & v1.2 Release)

- [ ] **Fresh `AnalyzerVersion = 21` benchmark suite & charts (`docs/BENCHMARKS.md`):** Re-evaluate detection recall, benign release-pair calibration, cold/warm install latency (`p50`/`p95`/`p99`), concurrent throughput, and before/after streaming peak RSS with reproducible raw artifacts and charts under `assets/charts/`.
- [ ] **Product demonstration media:** Record a reproducible README terminal GIF (`assets/demo.gif`) and a 60–90 second walkthrough video showing `douse run`, `douse replay --flow-diff enforce`, `douse explain`, and `douse audit --verify`.
- [ ] **Pre-public repository & history audit:** Run full-history secret/PII scan, verify fixture redistribution notices and release checksums, publish the first signed GitHub Release under the Douse brand, and open the repository publicly.

---

## Near-Term Roadmap (`v1.3`+)

- **Package manager distribution:** Add automated Homebrew tap, Winget/Scoop, and npm launcher distribution once public release workflows are live.
- **Expanded lockfile formats in `lockdiff` & `scan`:** Native parsing support for `pnpm-lock.yaml` and `yarn.lock` alongside `package-lock.json` (v1/v2/v3).
- **`flow_diff` calibration toward opt-in CI defaults:** Complete fresh large-scale calibration across modern npm ecosystems to satisfy the remaining promotion gates documented in [docs/FLOWDIFF.md](docs/FLOWDIFF.md#gates-before-enforce-becomes-a-default).
- **Large-package inspection budget ergonomics:** Continue optimizing high-file-count monorepo packages (`aws-sdk`, `monaco-editor`) under tight default `--max-inflight-mb` budgets.

---

## Longer-Term Research Directions

- **Python / PyPI & ML supply-chain exploration:** Extending differential capability analysis beyond npm to Python wheels/sdists and AI tooling (see design exploration in [docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md](docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md)).
- **Shared team / CI CAS mirror mode:** Reference deployment architecture for stateless Douse replicas backed by S3/GCS CAS + PostgreSQL trust ledger (outlined in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#4-scaling-path-laptop-daemon-to-organization-wide-ci-mirror)).
- **Runtime capability companion (eBPF / Landlock / seccomp):** Exploring optional OS-level enforcement of Douse's statically extracted capability manifest during `npx` MCP server execution.
