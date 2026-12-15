# Douse Roadmap

This document tracks Douse's active engineering and product roadmap. Historical calibration snapshots and completed audit remediation milestones (`v0.4.0`–`v0.8.0` and Phase 1–3 verification) are preserved in [docs/research/VERIFICATION_HISTORY.md](docs/research/VERIFICATION_HISTORY.md) and [CHANGELOG.md](CHANGELOG.md).

---

## Foundation (`v1.2.0`, `AnalyzerVersion = 22`)

- **Core differential engine:** Local zero-dependency Go registry proxy (`douse run`, `douse start`), 11-bit capability lattice (`ΔCap`), behavioral source-sink coupling, `DOWNLOAD_EXEC`, `DYNAMIC_REFLECTION`, `PHANTOM_GYP`, binary magic + per-path SHA-256 `BinaryDigests`, and semantic MCP/agent instruction diffing.
- **Streaming & constant-memory pipeline:** 1 MiB hybrid spill-to-disk `StagedTarball` with streaming SHA-512 verification, open-fd inspection, zero-leak pooled gzip readers, 32 KiB RFC 8259 streaming packument metadata decoding (`FuzzDecodePackumentSecurityMeta` fuzzed in CI), streaming binary SHA-256 hashing (`> 64 KiB`), and soft heap ceilings (`--max-memory-mb` / `GOMEMLIMIT`).
- **PR & lockfile workflows:** `douse lockdiff` (Git refs, SARIF 2.1.0, PR Markdown comments, `--compare-profile` dry-runs, proxy parity on `@img/sharp-*`), `douse scan` (scheduled OSV + local durable malware monitoring), `douse explain`, `douse doctor`, `douse seed`, and `douse audit --verify` (SHA-256 hash chain + optional HMAC-signed webhook).
- **Experimental destination flow-diff (`flow_diff`):** Shipped in `shadow` mode with deterministic linear step budget (`65,536 + 32/token`), opt-in `warn`/`enforce`, and expanded indirect Node.js loader coverage (`AnalyzerVersion = 21`).

---

## Next Up (Public Launch & v1.2 Release)

- [x] **Fresh `AnalyzerVersion = 21` benchmark suite & charts ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)):** Completed detection recall, 8-category real-world compatibility, cold/warm install latency (median and observed range over 7 runs per mode), concurrent throughput + budget saturation, and before/after streaming peak RSS with raw artifacts in [`bench/results/`](bench/results/) and 5 SVG charts in [`assets/charts/`](assets/charts/).
- [x] **Product demonstration GIF & video production kit:** Added real-output animated [`assets/demo.gif`](assets/demo.gif), reproducible VHS tape [`assets/demo/douse-demo.tape`](assets/demo/douse-demo.tape), and 60–90s video storyboard [`assets/demo/VIDEO_STORYBOARD.md`](assets/demo/VIDEO_STORYBOARD.md).
- [x] **Pre-public repository & Git history audit (2026-12-02):** Found no exposed secrets and no committed key, archive or env files in the Git history as of that date, tightened `.gitignore`, and verified license/fixture redistribution hygiene. Later commits are covered only once the scan is repeated before the switch to public.
- [x] **Portable npm lockfiles ([#88](https://github.com/akhilkinnera01/douse/issues/88)):** `douse run` no longer leaves its temporary loopback address in `package-lock.json`, so ordinary and protected clean installs work from a committed lockfile (PR [#101](https://github.com/akhilkinnera01/douse/pull/101)).
- [x] **Failing exit status for unresolved inspection refusals ([#89](https://github.com/akhilkinnera01/douse/issues/89)):** `douse run` exits `2` when npm succeeds but a download that Douse refused was never inspected and delivered (PR [#102](https://github.com/akhilkinnera01/douse/pull/102)).
- [x] **Packaged npm installs on Windows, macOS and Linux ([#90](https://github.com/akhilkinnera01/douse/issues/90)):** Release validation installs packages with the packaged binary on all three platforms, including clean reinstalls from the lockfile and outage recovery (PR [#101](https://github.com/akhilkinnera01/douse/pull/101)).
- [ ] **Final public release cutover (checklist in [#98](https://github.com/akhilkinnera01/douse/issues/98)):** Repeat the Git history scan, re-run release validation and the upgrade test on the release candidate, record the narrated video from the storyboard, upload `assets/social-preview.png` and set the repository description and topics in GitHub Settings, switch repository visibility to public, enable private vulnerability reporting, and tag the first Douse-branded `v1.2.0` release. Build-provenance attestations are created only once the repository is public.

---

## Near-Term Roadmap (`v1.3`+)

- **Package manager distribution:** Add automated Homebrew tap, Winget/Scoop, and npm launcher distribution once public release workflows are live.
- **Expanded lockfile formats in `lockdiff` & `scan`:** `pnpm-lock.yaml` (`lockfileVersion: '9.0'`) is read since v1.2.0; `yarn.lock`, `bun.lock` and the pnpm 13 lockfile format remain, prioritized by demand as described in [docs/PACKAGE_MANAGERS.md](docs/PACKAGE_MANAGERS.md#prioritizing-other-integrations).
- **`flow_diff` calibration toward opt-in CI defaults:** Complete fresh large-scale calibration across modern npm ecosystems to satisfy the remaining promotion gates documented in [docs/FLOWDIFF.md](docs/FLOWDIFF.md#gates-before-enforce-becomes-a-default).
- **Large-package inspection budget ergonomics:** Continue optimizing high-file-count monorepo packages (`aws-sdk`, `monaco-editor`) under tight default `--max-inflight-mb` budgets.

---

## Longer-Term Research Directions

- **Python / PyPI & ML supply-chain exploration:** Extending differential capability analysis beyond npm to Python wheels/sdists and AI tooling (see design exploration in [docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md](docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md)).
- **Shared team / CI CAS mirror mode:** Reference deployment architecture for stateless Douse replicas backed by S3/GCS CAS + PostgreSQL trust ledger (outlined in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#4-scaling-path-laptop-daemon-to-organization-wide-ci-mirror)).
- **Runtime capability companion (eBPF / Landlock / seccomp):** Exploring optional OS-level enforcement of Douse's statically extracted capability manifest during `npx` MCP server execution.
