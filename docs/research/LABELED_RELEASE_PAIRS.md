# Upgrade decisions on labeled release pairs

This is the first run of the [labeled release pair protocol](EVALUATION_PROTOCOL.md) (`douse-pairs-v1`, with amendment 1), at analyzer 21. It answers two questions separately for the `balanced` and `strict` profiles: how often Douse quarantines a benign upgrade, and how often it blocks a compromised one. The generated tables are in [BENCHMARKS.md](../BENCHMARKS.md#labeled-release-pairs), the per-pair decisions in [`analyzer21_labeled_pairs.json`](../../bench/results/analyzer21_labeled_pairs.json), and the manifests, labels and harness in [`bench/pairs/`](../../bench/pairs/README.md).

## Summary

- **Benign upgrades, primary estimate.** On the 124 held-out pairs of the `random` bucket, through `douse lockdiff`, balanced quarantined 1 (0.8%, Wilson 95% interval 0.1% to 4.4%) and warned on 4. Strict quarantined 5 (4.0%, 1.7% to 9.1%) and warned on 2. No pair in this group was inconclusive.
- **Benign upgrades, all 211 pairs.** The feature buckets oversample install scripts, native code and other changes Douse is built to stop, so the rate over all pairs is higher: balanced quarantined 12 of 208 conclusive pairs (5.8%, 3.3% to 9.8%) and strict 21 of 208 (10.1%, 6.7% to 14.9%). Three pairs were inconclusive because a release exceeded Douse's default archive limits.
- **Every quarantine was reviewed.** 19 of the 21 quarantined pairs are changes the profile is designed to block: 13 rebuilt native or WebAssembly binaries, 2 new or changed install scripts, 3 capability additions that only strict blocks, and 1 MCP tool description that gained a link. The other 2 are analyzer artifacts: a bundler renamed a chunk, and Douse read the renamed file as new coupling. None raised doubt about the benign label.
- **Compromised upgrades remain unmeasured.** 103 candidate upgrades were assembled from public incident reports and the development set, and 81 of them are confirmed by a malware advisory for the exact version. The protocol does not download compromised tarballs, so every confirmed row is `unavailable here` and none has a Douse decision.

## How these numbers relate to the earlier ones

The earlier figures measure different things and stay as they were recorded. None is pooled with the new cohorts.

| Figure | What it measures | Where |
| --- | --- | --- |
| 83/100 balanced, 90/100 strict flagged | Standalone malware archives from the Datadog dataset, each compared against an empty predecessor. Not an upgrade measurement. | [Detection](../BENCHMARKS.md#detection) |
| 0/20 balanced, 1/20 strict quarantined | The latest two stable releases of 20 hand-picked, high-churn packages, compared with `douse diff`. A convenience sample with no label record; at v0.8.0 the same design gave 0/20 and 2/20. | [Detection](../BENCHMARKS.md#detection) |
| 7/7 reconstructions blocked | Replay of incident reconstructions written by the authors. Regression checks, not evidence about real compromised releases. | [Synthetic regression fixtures](../BENCHMARKS.md#synthetic-regression-fixtures) |
| 1/124 balanced, 5/124 strict quarantined | Held-out benign pairs of the `random` bucket, selected and labeled before the run, through `douse lockdiff`. | This document |
| 0 of 81 confirmed compromised upgrades measured | Historical compromised upgrades with a malware advisory; the artifacts were not obtained. | This document |

The 20-pair figure and the new estimate do not conflict. With 20 pairs, the exact 95% interval for 0 quarantines reaches 16.8%, so the earlier sample could not tell a 1% rate from a 10% one. The new primary estimate puts the upper end of the balanced rate at 4.4% for the population it samples.

## Method in brief

The protocol fixed every rule below before the run; this section only summarizes it.

- **Population.** Every package that the npm registry search endpoint returned for 72 keyword queries, two pages each: 60 general topics, and 12 queries for native addons, WebAssembly, ES modules and install scripts. That gave 28,302 packages.
- **Exclusions.** Packages already used to develop or calibrate Douse (450 names) and `@types` packages. The walk reached 15 of the 450 names; the search returned no `@types` package.
- **Pairs.** For each package, next is the highest stable release published before 2026-11-01 and prev is the highest stable release below it, the predecessor the registry proxy would pick. One pair per package.
- **Selection.** Packages were walked in the order of a salted SHA-256 of their names, which does not depend on anything Douse computes. Each eligible package filled every bucket it qualified for while the bucket had room: a `random` bucket of 150 from the general queries and eight feature buckets of 20. The walk visited 2,515 packages and stopped at its cap of 2,500 packuments: 257 had fewer than two stable releases before the cutoff, 10 had a deprecated next release, 15 were development packages, none had a malware advisory, and 211 were selected. The `bundled` bucket reached 4 of 20.
- **Split.** Pairs whose name falls in the lowest quarter of a second salted hash are calibration pairs (45). The other 166 are held out and may not be used to tune anything.
- **Labels.** Labeler A is a rule: no malware advisory from the npm bulk advisory endpoint for either release, both releases still listed, next published before the cutoff and not deprecated, and the labels frozen at least 30 days after the cutoff. The label therefore means no public evidence of compromise. Labeler B, a person who reviews each pair without seeing Douse's output, has not reviewed any pair yet.
- **Runs.** `douse lockdiff` on generated lockfiles is the primary path: it verifies each tarball against its SHA-512 value and reads registry publish times for rebuilt platform binaries. `douse diff` on the same tarballs is the secondary path, for comparison with the 20 earlier pairs. OSV was off because `api.osv.dev` is not reachable from the environment that ran this. Douse v1.2.0 was built from commit `6dbdcf8` with Go 1.26.0 and `go build -trimpath`; a second build from a clean export of that commit produced the same binary hash.
- **Verdicts.** A quarantine of a benign pair is a false quarantine and a warning is counted apart. An operational error, such as an archive over Douse's limits, is inconclusive: it is left out of the rate, and a fail-closed column counts it as a quarantine.
- **Intervals.** Wilson score intervals at 95%, with exact Clopper-Pearson intervals alongside. The results are descriptive; no correction for multiple comparisons is applied.

The order of events, from the commits and the timestamps in the files (UTC, 2026-12-14):

| Time | Event |
| --- | --- |
| 14:58:11 | Protocol committed ("Register an evaluation protocol for labeled release pairs") |
| 14:58:15 to 15:00:00 | Search population retrieved |
| 15:00:10 to 15:02:00 | Selection walk; packuments and advisories read |
| 15:04:24 | 211 pairs and their labels committed ("Select and freeze 211 benign release pairs before running them") |
| 15:08:17 | Amendment 1 committed ("Stop counting hijacking vulnerabilities as malware advisories") |
| 15:08:29 to 15:09:40 | Compromised candidates checked against advisories and registry metadata |
| 15:10:19 | Compromised candidates committed ("List historical compromised upgrades with their advisory evidence") |
| 15:11:48 to 15:14:10 | First Douse run |
| 15:18:51 to 15:21:04 | Second Douse run |
| 15:34:57 to 15:37:14 | Third Douse run, with the committed harness; these are the recorded results |

Douse ran three times with the same binary. The second run changed only how results were written (scratch paths removed from error text, verdicts stored with each pair). The third used the committed harness, which differs from the second only in comments, unused imports and how the output file is named. All 844 decisions and reasons (211 pairs, two paths, two profiles) were identical in the three runs. Each run downloads about 1.2 GB of tarballs from the public registry.

## Benign results

| Scope | Profile | Pairs | Quarantined | Warned | Allowed | Inconclusive | False quarantine rate (Wilson 95%) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Held-out, `random` (primary) | balanced | 124 | 1 | 4 | 119 | 0 | 0.8% (0.1% to 4.4%) |
| Held-out, `random` (primary) | strict | 124 | 5 | 2 | 117 | 0 | 4.0% (1.7% to 9.1%) |
| Held-out, all buckets | balanced | 166 | 9 | 8 | 147 | 2 | 5.5% (2.9% to 10.1%) |
| Held-out, all buckets | strict | 166 | 17 | 4 | 143 | 2 | 10.4% (6.6% to 16.0%) |
| Calibration, all buckets | balanced | 45 | 3 | 2 | 39 | 1 | 6.8% (2.3% to 18.2%) |
| Calibration, all buckets | strict | 45 | 4 | 2 | 38 | 1 | 9.1% (3.6% to 21.2%) |

Most quarantines come from the feature buckets, as intended. Over both splits, balanced quarantined 7 of the 19 conclusive `install-script` pairs and 4 of the 19 conclusive `native` pairs, against 1 of the 150 `random` pairs and none of the 20 `popular` pairs. Strict quarantined 10 of the 19 conclusive `native` pairs; 5 of them are rebuilt single-platform binaries that balanced allows once the release is over 72 hours old.

**Warnings.** Balanced warned on 10 pairs: 6 add a registry dependency that no file imports statically, 3 add a capability outside any coupled file (a minified bundle, a high-entropy string in a test script and an HTTP bridge), and 1 renames a coupled chunk in a package that already had coupled files. Strict turns the last 4 into quarantines and still warns on the 6.

**Paths.** `douse diff` quarantined 5 more pairs than `lockdiff` in balanced (17 against 12 over all pairs), all of them rebuilt single-platform binaries. Without publish times, `diff` cannot tell that a rebuild is over 72 hours old. Strict decisions were identical on both paths.

**Inconclusive.** Three pairs exceeded Douse's default archive limits on both paths. `cppzst` ships a 20 MiB test fixture, over the 16 MiB single-file limit. `@pepperize/cdk-organizations` ships a 23.9 MB Lambda handler bundled into one JavaScript file. Both `@aws-amplify/data-construct` tarballs are about 72 MB, over the 48 MiB compressed limit. Fail-closed enforcement would quarantine all three, as the fail-closed column in [BENCHMARKS.md](../BENCHMARKS.md#benign-upgrades) does. The last two are half of the `bundled` bucket, which holds only 4 pairs, so that bucket says little.

## Review of every quarantine

Each benign pair that either profile quarantined on either path was reviewed from Douse's stated reason and a static reading of both releases, as protocol section 4.4 requires. Nothing from a release was run. Whoever ran the protocol did the review, not an independent labeler, and it explains the counts without changing them. The full list is in [`quarantine_review.tsv`](../../bench/pairs/quarantine_review.tsv).

| Stated reason | Pairs | Class | What the release changed |
| --- | ---: | --- | --- |
| Rebuilt binary in a single-platform package | 5 | designed to block | Strict blocks every changed binary. Balanced `lockdiff` allows these because each release was over 72 hours old; balanced `diff` blocks them because it has no publish time. |
| Other changed native or WebAssembly binary | 8 | designed to block | Rebuilt prebuilds for several platforms, a rebuilt WebAssembly plugin, replaced `ffmpeg` and `ffprobe` executables, and two single-platform packages that fall outside the platform-binary exception (see below). |
| New or changed install script | 2 | designed to block | A new `preinstall` that runs a package manager check through `npx`, and a `postinstall` that dropped a flag. |
| Capability added (strict only) | 3 | designed to block | A minified browser bundle and a sample payment URI in a test script (both `OBFUSCATION` under its documented rules), and an HTTP bridge that wraps `XMLHttpRequest` (`NET_EGRESS`). |
| MCP tool description change | 1 | designed to block | Two tool descriptions gained a link to the vendor's own website; a new external URL in a tool description is a documented MCP rug-pull signal. |
| New coupling of capabilities in one file | 2 | analyzer artifact | A bundler renamed a chunk that already held the same capabilities; see below. |

No quarantine raised doubt about a benign label, so the review opened no disagreement row.

### What the review found about the analyzer

These are observations for the owner, not changes. P109, P166, P167 and P179 are held-out pairs, so under protocol section 3.6 any analyzer change they prompt moves them to calibration in the next protocol version, and the next held-out estimate must be drawn fresh.

1. **Some chunk hashes are not normalized.** In `palbase` (P109) every chunk in `dist/chunks/` was renamed between releases, and the coupled one went from `KYDXOXBY.js` to `VAC32QIB.js` at the same size. In `@crvouga/mockingbird-service-s3` (P166), `dist/chunk-SWLTKLTD.js` became `dist/chunk-TOYOL22V.js`, 37 bytes larger. `normalizeCoupledFilePath` masks a hash only when a `-` or `.` precedes it in the file name, and a hash without digits only when it mixes upper and lower case or is hexadecimal. So `KYDXOXBY.js` and `chunk-SWLTKLTD.js` keep their names while `chunk-TOYOL22V.js` becomes `chunk-*.js`, and the rename reads as a newly coupled file. Strict quarantined both pairs. Balanced warned on P109 and quarantined P166 because of the next finding.
2. **A parsing base URL counts as an egress host.** In P166 the signal that escalated balanced was a new egress host, `copy.source`. It comes from a `new URL(...)` call that uses `http://copy.source` as a placeholder base to parse the `x-amz-copy-source` request header and read its `versionId` parameter. No request goes to that host.
3. **A `types` export rules out the platform-binary exception.** `@xbbg/core-win32-x64` (P167) and `@opentui/core-win32-arm64` (P179) declare `os` and `cpu`, run no install script, and rebuilt their native binary. Their `exports` map the `types` condition to `./index.d.ts`, and Douse treats every file that `exports` names as a possible entry point, so the declaration file counts as a nonstandard module. The package then no longer qualifies for the exception, and balanced quarantines the rebuild however old the release is. Whether a `types` target should disqualify the exception is a policy choice.

## Historical compromised upgrades

[`incidents.tsv`](../../bench/pairs/incidents.tsv) lists 103 candidate upgrades: 46 versions named by 14 public incidents (event-stream and eslint-scope in 2018; ua-parser-js, coa and rc in 2021; node-ipc in 2022; the Ledger Connect Kit in 2023; the LottieFiles player and `@solana/web3.js` in 2024; rand-user-agent, `is`, eslint-config-prettier, chalk and related packages, and DuckDB in 2025), and the 57 malicious rows of the development flow regression set. For each exact version, the npm bulk advisory endpoint was asked for advisories and abbreviated registry metadata was read to see whether the version is still listed. No tarball was requested.

| | Upgrades |
| --- | ---: |
| Candidates | 103 |
| Labeled malicious: a malware advisory covers the exact version | 81 |
| Excluded: the advisory also covers the predecessor (protocol 5.2) | 2 |
| Unconfirmed: no malware advisory for that version from the endpoint | 20 |
| Measured here | 0 |

By source, the incident reports give 40 confirmed and 6 unconfirmed rows (three LottieFiles player versions and three rand-user-agent versions), and the development set gives 41 confirmed, 14 unconfirmed and 2 excluded.

All 81 confirmed upgrades are `unavailable here`: a measurement needs both tarballs, and the protocol never downloads a compromised one. The registry no longer lists 101 of the 103 compromised versions. Two were still listed at the snapshot, both from the development set: `cline@2.3.0`, which has a malware advisory, and `@emilgroup/setting-sdk@0.2.2`, which has none.

The development-set rows point to real artifacts kept outside the repository and pinned by SHA-256. Their recorded decisions come from analyzer 7 with flow diff in `enforce` mode, so they are not current measurements. Rerunning them at analyzer 21 in an environment authorized to hold the artifacts would give the first measured recall on genuine compromised upgrades. [`devset_labels.tsv`](../../bench/pairs/devset_labels.tsv) sets the development labels next to the advisory evidence.

[`reconstructions.tsv`](../../bench/pairs/reconstructions.tsv) lists the seven replay reconstructions. Five are named after the exact version of a candidate: four of those (ua-parser-js 0.7.29, `@solana/web3.js` 1.95.6, chalk 5.6.1 and `@ctrl/tinycolor` 4.1.1) are confirmed by an advisory, and nx 21.5.0 is unconfirmed. Reconstructions stay in the synthetic results.

## Labels and disagreements

[`disagreements.tsv`](../../bench/pairs/disagreements.tsv) holds 18 rows, none for a benign pair:

- **14 development-set rows labeled malicious** for which the endpoint returned no malware advisory for that version, among them the nx, rspack and `@react-native-aria/focus` releases and `postmark-mcp`. Some of these incidents are widely reported, but protocol 5.3 counts a row only with an advisory for that exact version, so they stay `unconfirmed` and are not counted.
- **2 development-set rows excluded** because their advisory also covers the predecessor, so they are not upgrades of a clean release (protocol 5.2).
- **2 notes on reconstructions.** The eslint-config-prettier reconstruction is named after 10.1.8, which is still listed and has no malware advisory; the compromised versions in the candidate list are 8.10.1, 9.1.1, 10.1.6 and 10.1.7. The nx reconstruction is named after 21.5.0, for which the endpoint returned no malware advisory.

Labeler B's review is pending for all 211 benign pairs, so no adjudicated sensitivity analysis exists yet.

## Limits on generalization

- The population comes from registry search, which ranks popular packages first; it is a defined sample of npm, not the whole registry.
- Each package contributes one pair, its latest before 2026-11-01. Rates for older releases, or for packages that publish many releases a week, may differ.
- The benign label means no public evidence of compromise at the snapshot. A compromise nobody has reported would be counted as benign.
- OSV was not consulted, so OSV `MAL-` records that are not in the GitHub Advisory Database were not checked.
- The registry proxy adds a predecessor trust walk, an age check on new dependencies and OSV lookups. None ran here, so proxy decisions on this cohort are not measured.
- Everything ran in one Linux sandbox, against the live registry, on one day. The three runs agree with each other but were not repeated elsewhere.
- The feature buckets are small (20 pairs each, and 4 for `bundled`), so their rates are rough.
- Recall on genuine compromised upgrades is still unmeasured.

## Reproducing

```sh
go build -trimpath -o /tmp/douse ./cmd/douse
python3 -I bench/pairs/run_pairs.py --douse /tmp/douse --work "$(mktemp -d)" \
    --built-from "$(git rev-parse HEAD)" --freeze-commit <commit that froze pairs.tsv> --where "<where it ran>"
python3 bench/results/generate_charts.py
```

The harness stops before running Douse if the registry reports an integrity value that differs from the frozen manifest, and stops without writing results if the binary's analyzer version differs from the checkout's. A rerun overwrites the results file, so `git diff` shows any decision that changed. [`bench/pairs/README.md`](../../bench/pairs/README.md) describes how the selection and the compromised candidate list are rebuilt.

## What remains

- A second labeler's review of the 211 benign pairs, with any disagreement recorded and an adjudicated sensitivity analysis.
- A run of the 57 development-set artifacts, and of any other confirmed compromised upgrade whose artifacts can be obtained legitimately, at the current analyzer in an environment authorized to hold them.
- The OSV `MAL-` cross-check of every label from an environment that can reach `api.osv.dev`.
- The same cohort through the registry proxy, which adds checks neither path here runs.
- A rerun on a second runner, such as a GitHub Actions job, to confirm the decisions do not depend on the environment.
- A next protocol version with a fresh held-out draw (a new salt or a later cutoff) before any analyzer change prompted by held-out pairs is evaluated.
