# Changelog

All notable changes to `capgate` are documented in this file. The project follows [Semantic Versioning](https://semver.org/) and preserves its complete, un-squashed commit history.

## [v1.1.0] - 2026-12-01

### Highlights
- **Transitive Lockfile PR Diff (`capgate lockdiff`):** Offline and online diffing of npm `package-lock.json` (v1/v2/v3) across the transitive dependency graph with shared fail-closed manifest identity validation, SSRF egress protection, byte-weighted memory budgeting, aged-predecessor continuity baselines for added packages, and OASIS SARIF 2.1.0 output.
- **Tamper-Evident External Audit Webhook Exporter:** Optional `--audit-webhook-url` / `--audit-webhook-secret` (HMAC-SHA256 signed) streaming audit events in lock-ordered sequence (best-effort queue with exponential backoff; documented delivery stats).
- **Performance & Memory Overhaul:** Zero-copy internal lexing with exact `FileTokenCounts` pre-sizing, pooled per-file scratch buffers, fused prescan, stack-backed scanners, and stat-validated in-memory caches with incremental compact JSON writes for `decisions.json`, `latest_index.json`, and `approvals.json` (~4.6x–6.2x faster fingerprinting with >99.9% fewer allocations, ~9,300x faster warm decision lookups).
- **Deterministic `flowdiff` Step Budget & Skip-When-Off:** Replaced the wall-clock default valve with a deterministic step budget (`65,536 + 32/token`), skipped flow summarization when `flow_diff: off` (with automatic `FlowSkipped` CAS rebuild when re-enabled), enforced `flowdiff` on sensitive-capability predecessors, and bumped `AnalyzerVersion` to `16`.
- **Large Native Binary Streaming (`>16 MiB`) & Asset Compatibility:** Native/WASM binaries (`@next/swc`, `@rolldown/binding`, `@img/sharp-libvips`, `@typescript/native-preview`) and oversized unimported assets (`@tensorflow/tfjs` `.js.map`) now stream in 32 KiB chunks with full SHA-256 hashing while keeping oversized imported/executable files fail-closed; new-dependency history lookup cap raised from 32 to 128.
- **Forward-Compatible Audit Verification:** `VerifyAuditChain` now verifies entries containing unknown future fields from raw JSON bytes without sacrificing single-byte tamper detection, ensuring smooth rollbacks from future `v1.2+` releases back to `v1.1.0` (note: rolling back from `v1.1.0` to the previously built `v1.0.0` binary still requires following the snapshot procedure below).

### Experimental destination comparison

Analyzer 14 reads URL scheme offsets from original source bytes and refreshes older cached fingerprints on use. Fingerprints from analyzer 13 onward include a summary of constant destinations at supported calls. Shadow mode records differences by default. Enforcement is opt-in. A downgrade to analyzer 12 can reject an audit chain after a flow finding has been recorded. Follow the rollback procedure below. [Flow comparison](docs/FLOWDIFF.md)

Analyzer 12 recomputes stored fingerprints on use. Package entry points and literal relative imports can select code with unusual filenames. Binary content signatures and per-path digests expose added or changed executables. The proxy checks newly declared registry dependencies for missing imports and young release histories. [Phase 1 calibration and changed decisions](NEXT_STEPS.md#phase-1-verification)

### Upgrade and rollback

Before deploying this release, stop all capgate writers and snapshot the whole data directory, including the rotated audit logs. Verify the snapshot with the previous binary using `capgate audit --verify --data-dir <snapshot>`. A binary from before the OSV audit fields can refuse fail-closed startup once the upgraded binary writes one of those fields into the hash chain.

If the upgrade has accepted traffic or changed security state, retain the upgraded directory and roll forward with a compatible binary. Restoring a pre-upgrade snapshot would discard subsequent decisions, revocations and audit history from the active store. For a rollback before serving traffic or making security changes, stop all writers, keep the upgraded directory for audit, restore the complete snapshot to a separate local directory, verify it with the old binary, and start that binary against the verified copy.

### Fixed
- **Double-publish laundering on a cold cache:** a predecessor published less than 72 hours ago is no longer accepted as a `standalone_clean` baseline on its own. It must show zero capability escalation against an aged anchor release first, so publishing the same dropper several times in a row no longer lets a later copy ride the zero-delta fast lane. On registries without timestamps, each undated anchor must itself be trusted.
- **Inspection memory budget.** Verified downloads wait on disk while the proxy reserves scan and analysis memory. The default in-flight budget is 320 MiB, including a dedicated metadata share of 64 MiB. Archives exceeding the estimated inspection budget are refused. Deterministic limit refusals are remembered by verified digest for 30 seconds.
- **Inspection memory and time are bounded (#42):** analysis memory follows lexer tokens, not bytes, and nothing bounded it: a 16 KiB tarball holding a 16 MiB file of one-character statements passed every archive limit, allocated 7.5 GiB and grew the heap by 3.9 GiB while it was inspected. Inspect now counts the tokens of each source file first and refuses an archive with more than 4M tokens in one file or 32M in all, so that tarball is refused in 0.4s after holding 16 MiB. Analysis also holds less, and what else it can grow with is capped: entry paths at 1024 bytes, the strings constant folding adds at four times the source size plus 1 MiB, and a fingerprint at 20,000 evidence items (the rest are dropped), 10,000 egress hosts, 10,000 suspicious egress sinks, 10,000 MCP artifacts and 8 MiB of MCP artifact text. Matching brackets, finding URL schemes and the other scans whose time grew with the square of a file now mostly take linear time, so a file of 100,000 unclosed braces is analyzed in 0.04s rather than 18s, and a file whose analysis would still take more than 4,096 steps plus 32 per token is refused. An archive past any of these caps or limits but the evidence cap is refused like one over the size limits: HTTP 502, nothing cached or audited, and an approval does not let it through. Fingerprints of the 28 of 31 large npm packages that fit the size limits are unchanged.
- **Egress hosts are classified as URL parsers resolve them (#42):** a host is now normalized as WHATWG URL parsers do before it is classified: lowercased, with the code points IDNA ignores, such as soft hyphens, removed, fullwidth ASCII and ideographic full stops mapped to ASCII, and trailing dots trimmed. Soft hyphens or fullwidth letters inside `oast.fun` no longer hide it, and a host longer than the 253 bytes DNS allows is classified whole and kept as a bounded stand-in that ends in its domain. URL schemes are found in the text itself rather than in a lowercased copy, so invalid UTF-8 before a URL no longer makes analysis panic, and Kelvin signs before it no longer hide its host. Other IDNA mappings, such as mathematical or circled letters, are still not applied.
- **Panics no longer leak memory budget or fetch slots:** the server recovers from a panic while it downloads or inspects a tarball, but the panic skipped releasing that request's memory reservation and, during a download, its fetch slot, so each such panic lowered `--max-inflight-mb` and `--max-concurrent-fetches` until a restart. With waiters served in arrival order, one leaked reservation ahead of a waiter for the whole budget held up every later request until it timed out. Both are now released however the request ends.
- **Upgrading: baselines admitted by earlier versions are checked again.** Earlier versions admitted a young low-capability release on its own, so after an upgrade a dropper they admitted could still vouch for the next copy. An `ADMITTED` record written before this release is now verified once, like a predecessor seen for the first time, before it serves as a baseline while its release is less than 72 hours old or of unknown age; it drops to `OBSERVED` if it fails. When the stored fingerprint has no publish time, the one the registry now sends is used. Approvals are not affected. `ADMITTED` records that capgate writes in `decisions.json` now carry a `trust_rules` revision that marks them as written under the current rules; lockfile seeds from `capgate seed` do not, and are exempt from being verified again.
- **Data race when requests share a predecessor:** requests whose walks reach the same unseen predecessor at the same time share its fingerprint. When the predecessor's agent instruction files or MCP tool descriptions added a risky change over its aged anchor's, the zero-delta check against that anchor wrote to the shared fingerprint while the other requests were reading it. That predecessor is rejected either way, so no verdict changed, but the race detector reported it. The check now works on a copy.
- **OSV malware advisories are enforced on every install:** each requested version, fetched fresh or served from the cache, is looked up in OSV, and a `MAL-*` advisory quarantines it in every profile; neither a SHA-512 approval nor audit-only mode overrides it, and once an approved release is found to carry an advisory that OSV added later, it is no longer advertised as `dist-tags.latest`. Each release considered as a baseline is checked as well, and one with a malware advisory is never used as a baseline when OSV answers for it. Advisory IDs are validated and at most 32 of each kind are listed; the audit log counts the rest in `malware_advisories_omitted` and `new_version_cves_omitted`. A lookup that OSV does not answer, whether for the requested version, a baseline candidate, the aged anchor release that an unseen candidate is verified against, or the aged release that keeps a package without a baseline from being judged brand-new, is logged and counted in `capgate_osv_lookup_errors_total`, and the new `--osv-fail-mode` flag sets what follows: `open` (the default) goes ahead as it would without OSV and records `osv_status: unavailable` for the requested version or `baseline_osv_status: unavailable` for the baseline; `closed` answers 503 instead, for CI, and records no audit event or decision for the requested version. A version already quarantined for a malware advisory stays quarantined while OSV gives no answer for it, including with `--osv=false`: it is refused, kept off `dist-tags.latest` and never used as a baseline, also after a restart, until an OSV lookup for it is answered without the advisory. OSV's query API leaves withdrawn advisories out, so the first answer after a withdrawal clears it. `decisions.json` keeps the advisories in the record's `malware_advisories` through every other write, a revocation or a blocklist verdict included, and no approval or policy file clears them; only `capgate clear-malware-mark` (see Added) does. Such a refusal lists them in `malware_advisories_on_record` in its 403 body and audit event, and its 403 says what clears the mark. At startup, capgate restores missing package-version records for active malware marks from the retained audit logs in one ledger write. Existing decision records take precedence, including explicit clears.
- **Droppers that fetch code and run it are quarantined in the balanced profile.** A release that newly adds a download-and-execute pattern, such as a fetched script passed to `eval`, `Function`, `vm` or `Module._compile`, fetched text run by a shell or piped into an interpreter, or a command line like `curl ... | sh` in source or in an install hook, is quarantined in every profile, and audit-only mode reports it. Before, the balanced profile allowed it with a warning when it was added over a clean baseline, in a brand-new package or in a package whose older releases could not be verified, and both profiles gave it the fast lane when the baseline already made network calls and ran commands, since it then added no capability. The reason reads `download-and-execute pattern introduced`, or `brand-new package contains a download-and-execute pattern`. A pattern the baseline already had stays inherited, and a SHA-512 approval lets a reviewed release through.

### Changed
- **Downgrades need care:** audit entries now carry new fields such as `osv_status`, which an older `capgate` drops when it hashes an entry again. Once this version has written an entry, an older binary reports the audit log as tampered: `capgate audit --verify` fails, and `start` and `run` refuse to start under the default `--fail-mode closed`. To go back, verify `audit.jsonl` with this version and move it aside first; the older binary then starts a new log.
- **Breaking (library API):** `proxy.Config.RequirePublishTimestamps` is replaced by `AllowMissingPublishTimestamps`. The zero value now requires publish timestamps for aged continuity anchors, so embedders get the safe behavior by default. The CLI flag `--require-publish-timestamps` is unchanged.
- **Default soft memory limit:** `capgate run` and `capgate start` set a Go soft heap limit (`--max-memory-mb`, 384 and 512 MiB by default; `0` turns it off; a non-empty `GOMEMLIMIT` is respected when the flag is not given). A cold install of a typical app tree dropped from about 1020 MiB to 533 MiB peak RSS.
- **Recently added capabilities count as new for longer.** An unseen predecessor younger than 72 hours now serves as a baseline only if it gets the fast lane against an older release that has been public for 72 hours (see Fixed), so for 72 hours after a release adds a capability, and longer if four or more releases follow it in that time, later releases are compared with a release without it. A package whose 1.1.0, published 48 hours earlier, added network access got `ALLOW_WARN` for 1.1.2, which adds nothing to 1.1.1, and `QUARANTINE` under the strict profile; v1.0.0 gave it the fast lane.
- **A package is brand-new until a release older than the requested one is 72 hours old.** With no such release, no predecessor can be verified, so the slopsquatting check and the brand-new rules apply to every release in that time, not only the first. Releases newer than the requested one do not count, however long they have been public. A network library with releases 48, 24 and 1 hours old got `ALLOW_WARN` for the newest (`QUARANTINE` under strict) where v1.0.0 gave the fast lane, and a package whose name is within two edits of a popular one is quarantined as a possible slopsquat on each of those releases. An aged release that has an OSV `MAL-*` advisory, or that is quarantined, blocked, revoked or warned without an approval, does not count, so a look-alike whose only aged release is flagged as malware is still quarantined as a possible slopsquat.
- **Registries that send no publish times.** With the default `--require-publish-timestamps`, no release can be shown to be 72 hours old, so every package such a registry serves is treated as brand-new: a network library with three releases got `ALLOW_WARN` (`QUARANTINE` under strict), and `react-dnd`, two edits from `react-dom`, was quarantined as a possible slopsquat although its releases declare no capability, where v1.0.0 gave both the fast lane. With the opt-in, an undated release can anchor another only after its own trust is established. On an empty store, seed a reviewed lockfile or approve a release. Until then, the proxy evaluates the requested version without a verified baseline.
- **A young predecessor whose anchor is gone.** If the anchor's tarball cannot be downloaded and no older release qualifies, the request is evaluated without a baseline and all of its capabilities count as added: a network library whose aged 1.0.0 returned 404 got `ALLOW_WARN` for 1.0.2 (`QUARANTINE` under strict), where v1.0.0 gave it the fast lane against the young 1.0.1.
- **More downloads and repeated checks.** Checking a young predecessor downloads its anchor as well, and a predecessor that fails sends the walk on to older releases, up to four predecessors per request. The cold requests in the examples above downloaded up to four tarballs where v1.0.0 downloaded two, and one whose four predecessors all failed downloaded six. A young predecessor that fails stays `OBSERVED` and is checked again, and its record rewritten, on every request whose walk reaches it until it is 72 hours old. With 3000 records in `decisions.json`, a warm request for the package in the first example took about 250 ms against about 105 ms in v1.0.0, and one for a six-release package from a registry without publish times about 410 ms against about 135 ms.
- **Baseline source `unverified`.** A request judged without a baseline although the package has an aged older release, for example one whose tarball is gone or whose younger releases each fail verification, is recorded with `baseline_source: unverified` instead of `none`, on a cold cache and on a cache hit. Its reason ends with `unverified history: older releases exist but none could be verified as a baseline, so every capability counts as added`, or, on the fast lane, says `no verified baseline` as before. A brand-new package keeps `none`. Audit queries that read `none` as "no baseline" should count `unverified` too.

### Added
- `--max-file-tokens` and `--max-archive-tokens` on `capgate start`, `capgate run` and `capgate inspect` set the token limits, 4,000,000 per source file and 32,000,000 per archive by default, with room above the largest file (2.79M tokens) and archive (15.2M) among 31 large npm packages. Analyzing a file at the per-file limit holds up to about 340 MiB of live heap, more than the default in-flight budget of 256 MiB, so estimates above the archive budget are refused before inspection.
- `FuzzPackumentRewrite`, which checks that every tarball URL an npm client would read from a rewritten packument points back at the proxy, and runs in the CI fuzz smoke step.
- `capgate clear-malware-mark <pkg>@<ver> --reason "..." [--by user]` clears the OSV malware advisories on record for a version, for an operator who has checked them while OSV cannot be reached or is turned off. It first writes a `MALWARE_MARK_CLEARED` audit event naming the advisories, the operator and the reason, and keeps the record's state. A running capgate keeps refusing the version until it restarts, and an OSV answer that still lists an advisory marks the version again.
- **`DOWNLOAD_EXEC` capability** for fetched content run as code. A bounded flow analysis follows data from `fetch`, `http`/`https` and common HTTP clients through variables, callbacks, promise chains and function returns within one file into a code sink, and a small shell matcher reads command lines in source and in install hooks. Evidence also carries `NET_EGRESS` and `CODE_EXEC`, SARIF reports it as `CAPGATE015` (`DownloadExecute`), and `deny_capabilities` accepts it by name. Binary installers that download, write and run a program, fetched values inside a larger command, `eval` of a literal next to a fetch, and printed install instructions do not set it. The phase 1 calibration and analyzer revisions are recorded in [NEXT_STEPS.md](NEXT_STEPS.md#phase-1-verification).

---

## [v1.0.0] - 2026-11-29

### Added
- **Unified Real-Proxy Incident & Benign Replay Harness (`capgate replay`):** Replays six synthetic reconstructions of npm incidents and one constructed MCP scenario (`ua-parser-js`, `@solana/web3.js`, `eslint-config-prettier`, `nx` s1ngularity, `chalk`, `@ctrl/tinycolor` Shai-Hulud, `@mcp/filesystem-helper` rug-pull) plus 5 benign controls end-to-end through a real `proxy.Server` HTTP handler, verifying HTTP `403`/`200` verdicts, `dist-tags.latest` downgrade protection, warm CAS cache parity, and SHA-256 audit chain integrity.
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
