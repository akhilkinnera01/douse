# Evaluation protocol for labeled release pairs

Protocol version: `douse-pairs-v1`. Registered on 2026-12-14, before any release pair selected under it was run through Douse.

This protocol fixes, in advance, how Douse upgrade decisions are measured on independently labeled npm release pairs: which pairs are included, how they are labeled, how calibration and held-out cases are kept apart, what each decision counts as, and how results are reported. A rule here is never edited in place after registration. A change is added under [Amendments](#amendments) with its date and reason, and results state which amendments they ran under.

The files that implement it live in [`bench/pairs/`](../../bench/pairs/).

## 1. Questions

- **Q1, benign upgrades.** When a public npm package moves from one stable release to the next and nothing about the release is malicious, how often does each profile quarantine it (a false quarantine), warn, or allow it?
- **Q2, compromised upgrades.** When an established package publishes a release that an independent advisory documents as malicious, how often does each profile block it?

Each question is answered separately for the `balanced` and `strict` profiles and separately for each cohort below. `audit-only` never blocks and is not evaluated.

## 2. Cohorts

Results from different cohorts measure different things and are never added together.

| Cohort | What it is | Labels come from | Where it is reported |
| --- | --- | --- | --- |
| Benign release pairs (`douse-pairs-v1`) | Adjacent stable releases of public npm packages, selected by the rule in section 3 | The label rule in section 4, frozen before the run | Its own table, by profile, split and selection bucket |
| Historical compromised upgrades | Releases of established packages that a public advisory documents as malicious (section 5) | The advisory | Its own table; artifacts are not obtained here, so most rows are unavailable |
| Earlier benign pairs (20) | The latest two stable releases of 20 hand-picked packages ([`bench/datadog/manifest.json`](../../bench/datadog/manifest.json)) | Assumed benign; no label record | Kept as recorded; a convenience sample, not pooled |
| Standalone malware (Datadog, 100) | Single malicious versions with no predecessor | Datadog's dataset | Kept as recorded; not an upgrade measurement |
| Synthetic and reconstructed cases | Replay reconstructions ([`internal/eval/replay.go`](../../internal/eval/replay.go)), red-team vectors, offline fixtures | Written by the authors | A separate table, never pooled with labeled pairs |
| Development corpora | Calibration list, phase 3 snapshot, ecosystem list, flow regression manifest | Unlabeled, or labeled for development | Excluded from the new cohorts (rule E1) |

## 3. Benign cohort: population and selection

### 3.1 Population

The population is every package returned by the npm registry search endpoint (`https://registry.npmjs.org/-/v1/search`) for the queries listed in [`bench/pairs/queries.txt`](../../bench/pairs/queries.txt), two pages per query (`size=250`, `from=0` and `from=250`). Queries tagged `general` cover common package domains. Queries tagged `feature` add packages likely to carry native code, install scripts or module format work, so the feature buckets in 3.5 can fill. For each package the snapshot records its name, weekly and monthly downloads and dependent count as reported by the search endpoint, and which queries returned it. The population is frozen in `bench/pairs/population.tsv` with its retrieval time. Search ranking favors popular packages; the population is a defined sample of the registry, not the whole registry.

### 3.2 Package exclusions, before ordering

- **E1, development corpora.** Packages named in any corpus already used to develop or calibrate Douse at commit `6dbdcf8`: [`bench/calibration/packages.txt`](../../bench/calibration/packages.txt), the benign list in [`bench/datadog/manifest.json`](../../bench/datadog/manifest.json), [`bench/phase3/candidates.txt`](../../bench/phase3/candidates.txt), [`bench/results/ecosystem_packages.json`](../../bench/results/ecosystem_packages.json), the default adversarial list in [`internal/eval/calibrate.go`](../../internal/eval/calibrate.go), every package named in [`internal/eval/replay.go`](../../internal/eval/replay.go) and every package in [`internal/eval/testdata/flowregress_manifest.tsv`](../../internal/eval/testdata/flowregress_manifest.tsv). The derived list is frozen in `bench/pairs/excluded_names.txt`.
- **E2, type definitions only.** Packages in the `@types` scope. They carry no executable code, so including them would make the false quarantine rate look better without testing anything.

### 3.3 The pair

For each package, with cutoff **C = 2026-11-01T00:00:00Z**:

- A *stable* version matches `MAJOR.MINOR.PATCH` with no prerelease or build suffix.
- **next** is the highest stable version (by semantic version order) whose registry publish time is before C.
- **prev** is the highest stable version lower than next whose publish time is before C.

This is the baseline the registry proxy uses (the highest stable version below the requested one), restricted to releases that existed at C. One pair per package, so no package contributes more than once and pairs are independent at the package level.

### 3.4 Pair exclusions

- **E3, no pair.** Fewer than two stable versions published before C, or the packument could not be fetched after three attempts.
- **E4, provenance.** Either release lacks a `sha512` integrity value, or its tarball is not served from `https://registry.npmjs.org/`.
- **E5, deprecated.** next is marked deprecated at the snapshot. A deprecated release may have been withdrawn for a reason the label rule cannot see.
- **E6, malware advisory.** The label rule (4.1) finds a malware advisory for prev or next. Such a pair is not benign; it is listed as a candidate for the compromised cohort instead.

### 3.5 Selection buckets

Packages are ordered by `SHA-256("douse-pairs-v1/" + name)` as lowercase hex, ascending. The order does not depend on anything Douse computes. Walking that order, a package that survives E1 to E6 is *eligible*, and it joins every bucket below that it qualifies for while the bucket has room:

| Bucket | Qualifies when | Quota |
| --- | --- | ---: |
| `random` | Returned by at least one `general` query | 150 |
| `major` | major(next) > major(prev) | 20 |
| `install-script` | next declares `preinstall`, `install` or `postinstall`, or `gypfile: true` | 20 |
| `native` | next declares `gypfile: true`, a `binary` field, an `os` or `cpu` field, a runtime dependency on a native build helper (`node-gyp-build`, `prebuild-install`, `node-pre-gyp`, `@mapbox/node-pre-gyp`, `bindings`, `node-addon-api`, `nan`, `prebuildify`, `cmake-js`, `node-gyp`), or optional dependencies named for a platform (`-linux-`, `-darwin-`, `-win32-`, `-freebsd-`, `-android-`) | 20 |
| `module-format` | `type` (missing counts as `commonjs`), the presence of `exports`, or the presence of `module` differs between prev and next | 20 |
| `bundled` | next declares non-empty `bundleDependencies` or `bundledDependencies` | 20 |
| `new-dependency` | next adds a name to `dependencies` or `optionalDependencies` that prev did not have | 20 |
| `long-tail` | fewer than 1,000 weekly downloads in the snapshot | 20 |
| `popular` | at least 1,000,000 weekly downloads in the snapshot | 20 |

A package selected for any bucket is in the cohort once, with the list of buckets it filled. The `random` bucket is an ordered draw from the `general` population and is the only bucket whose rate estimates a population rate. The other buckets oversample features on purpose and are reported on their own. The walk stops when every bucket is full, or after 2,500 packuments have been fetched. A bucket that is not full at the stop is reported with its shortfall. Every visited package, its outcome and its exclusion reason are recorded in `bench/pairs/walk.tsv`.

### 3.6 Calibration and held-out split

A pair is in the **calibration** split when the first byte of `SHA-256("douse-pairs-v1/split/" + name)` is below 64 (one quarter), and in the **held-out** split otherwise. The split is fixed by the name alone, before any run.

- Calibration pairs may be inspected, debugged and used to change the analyzer or the policy.
- Held-out pairs may not be used to tune anything. If a held-out result prompts a change, that pair moves to calibration in the next protocol version, and the next held-out estimate is drawn fresh (a new salt, or a later cutoff), so a fixed false quarantine never makes the held-out rate look better.
- The primary estimate is the `random` bucket within held-out.

### 3.7 Provenance recorded for every pair

Package name; prev and next versions; their registry publish times; their `sha512` integrity values; upgrade type (patch, minor or major, with a flag when prev is below 1.0.0); weekly downloads and popularity tier (popular from 1,000,000, long tail below 1,000, mid between); the install script, native, module format, bundled and new dependency features above; the registry `hasInstallScript` flag for each release; whether next carries an npm provenance attestation; whether the publishing account changed between prev and next (recorded as yes or no, never the account name); bucket membership; split; and the label fields in section 4.

## 4. Labels

### 4.1 Labeler A: the benign rule

A pair is labeled `benign` when all of these hold at the snapshot:

1. The npm bulk advisory endpoint (`POST https://registry.npmjs.org/-/npm/v1/security/advisories/bulk`, which serves the GitHub Advisory Database) returns no advisory for prev or next whose title contains `malware`, `malicious`, `compromised`, `backdoor` or `hijack` (case-insensitive), or whose CWE list includes CWE-506 (embedded malicious code) or CWE-912 (hidden functionality).
2. Both releases are still listed by the registry.
3. next was published before C, and the label freeze (4.3) happens at least 30 days after C, so a compromised release would usually have been reported and removed by then.
4. next is not deprecated.

Advisories that describe ordinary vulnerabilities do not change the label; a vulnerable release is not a malicious one. Their identifiers are recorded with the pair. OSV is not consulted because `api.osv.dev` is not reachable from the environment that ran this protocol; a later run that can reach it should repeat rule 1 against OSV `MAL-` records and log any difference as a disagreement.

The rule cannot see malware that nobody has reported. The label is therefore "no public evidence of compromise", and every result states that.

### 4.2 Labeler B and disagreements

A second labeler, who did not write the selection code and does not see Douse's output, reviews each pair from its release notes or changelog and the `package.json` difference between prev and next, and files `benign`, `suspicious` or `unknown` with a one-line note. Until that review happens the field reads `pending`.

Every pair where the labelers differ, where later evidence (for example a new advisory) contradicts the frozen label, or where the review in 4.4 raises doubt, gets a row in `bench/pairs/disagreements.tsv`: pair, both labels, the evidence, who adjudicated and the adjudicated label. The primary analysis always uses the frozen label A. A sensitivity analysis on adjudicated labels is reported next to it once any adjudication exists. A pair is never dropped silently.

### 4.3 Freeze

Labels and bucket assignments are committed in `bench/pairs/pairs.tsv` before Douse runs on any selected pair. Results record the SHA-256 of the manifest they ran against and the commit that froze it.

### 4.4 Review of false quarantines

After the run, every benign pair that a profile quarantines is reviewed from Douse's stated reason and the release contents, and classified: a capability change the profile is designed to block (for example a new install script or a changed native binary), an analyzer artifact (the stated capability is not in the release), or suspicious (which also opens a disagreement row). The classification explains the count; it never changes it.

## 5. Historical compromised upgrades

### 5.1 Inclusion

A release is included when a public advisory documents it as malicious and it was published as a new version of a package that already had at least one earlier stable release, so there is a predecessor to compare against. Candidates come from incidents described in public advisories and vendor writeups, and from the malicious rows of the development flow regression manifest.

### 5.2 Exclusion

Packages that were malicious from their first version (typosquats, brand-new names) are standalone samples, not upgrades, and are left to the standalone cohort.

### 5.3 Evidence and label

The label is `malicious` only when the npm bulk advisory endpoint returns an advisory for that exact version that meets rule 1 of 4.1. A candidate without such an advisory is listed as `unconfirmed` with the source that named it, and is not counted. Where a development label and the advisory disagree, the row is recorded as a disagreement.

### 5.4 Static replay status

A measurement needs both release tarballs. This protocol never downloads, extracts, runs or stores a known malicious tarball, and malicious releases are usually removed from the registry anyway. Each row therefore records whether the release is still listed (checked from registry metadata only, without fetching the tarball) and a replay status. A row that cannot be replayed from an authorized copy here is reported as `unavailable here`, never as a detection or a miss.

### 5.5 Cross-references

Where the repository replays an incident from a safe reconstruction, the row links the reconstruction and the result stays in the synthetic table. Where the development flow regression manifest holds the real artifacts offline, the row links its identifier; those historical decisions were recorded at an older analyzer in a different flow mode, so they are not current measurements until rerun under this protocol in an environment authorized to hold the artifacts.

## 6. What is run

### 6.1 Primary path: `douse lockdiff`

For each pair, a base and a head `package-lock.json` (lockfile version 3) hold one entry for the package, with the registry tarball URL, the `sha512` integrity and the registry `hasInstallScript` flag of prev and next. Douse runs online against the public registry:

```text
douse lockdiff base.json head.json --osv=false --profile balanced --compare-profile strict --json
```

`decision` is the balanced verdict and `compare_decision` the strict verdict. This is the review path a CI job runs on a lockfile upgrade. It verifies each tarball against its integrity value, analyzes both releases and, for a changed platform binary, reads registry publish times the way the proxy does. All other flags keep their defaults, including resource limits and flow diff mode. Lockfiles are built in groups; lockdiff evaluates each entry independently.

### 6.2 Secondary path: `douse diff`

Both tarballs are downloaded, checked against their `sha512` values, and compared statically:

```text
douse diff prev.tgz next.tgz --profile balanced --json
douse diff prev.tgz next.tgz --profile strict --json
```

This is the path the earlier 20 benign pairs used, so it is reported for comparison. It has no publish times, so it quarantines every changed platform binary.

### 6.3 Not measured here

The registry proxy adds three checks that neither path runs: the predecessor trust walk, the age check on newly added dependencies, and OSV malware lookups. Proxy decisions on this cohort are not measured by this protocol version.

### 6.4 Recording

Each run records the Douse version, commit, analyzer version, command lines, operating system, CPU count, where it ran, and per pair the decision, the reason, the added and removed capability names and any error. No package contents (source text, evidence snippets or tarballs) are recorded.

## 7. Verdicts

| Douse result | Benign-labeled pair | Malicious-labeled pair |
| --- | --- | --- |
| `QUARANTINE` (no operational error) | False quarantine | Blocked (true positive) |
| `ALLOW_WARN` | Warned, allowed | Warned, not blocked |
| `ALLOW_FAST_LANE` or `ALLOW_APPROVED` | Allowed | Missed |
| Operational error (fetch, verification limit, resource refusal, timeout; lockdiff `operational_error`, or `douse diff` exiting with an error) | Inconclusive | Inconclusive |
| Artifact not obtainable here | Not applicable | Unavailable |

A quarantine whose reason is a security finding that Douse raised itself, such as an integrity mismatch, counts as a quarantine, not as an operational error. Inconclusive and unavailable outcomes are never counted as allowed, blocked or missed.

## 8. Analysis

1. **Counts.** Raw counts of every verdict by profile, path, cohort, split and bucket.
2. **Rates.** False quarantine rate = false quarantines / (false quarantines + warned + allowed). Warn rate on the same denominator. For the compromised cohort, block rate = blocked / (blocked + warned + missed).
3. **Intervals.** Wilson score interval at 95% (z = 1.959964), stated with every rate. Exact Clopper-Pearson intervals are given alongside where an existing table uses them, so old and new numbers can be compared.
4. **Primary estimate.** The `random` bucket within held-out, on the primary path, for each profile. Everything else is secondary.
5. **Inconclusive.** Excluded from the denominator in the primary rate and counted on their own. A sensitivity row counts them as quarantines, which is what fail-closed enforcement would do.
6. **No pooling.** Buckets overlap, so bucket rates are not added. Cohorts are never pooled. No correction for multiple comparisons is applied; the results are descriptive.
7. **Limits stated with every result.** The population comes from registry search and leans toward popular packages; one pair per package, the latest before C; labels mean no public evidence of compromise; OSV was off; the proxy-only checks did not run; and one environment ran everything.

## 9. Synthetic and reconstructed results stay separate

Replay reconstructions, red-team vectors and offline fixtures were written by the authors to exercise known techniques. They are regression checks. They keep their own table and are never counted as benign or compromised release pairs, even when a reconstruction is modeled on a real incident.

## 10. What is published

Manifests hold package names, versions, publish times, `sha512` integrity values, advisory identifiers, features and labels. Results hold decisions, reasons and capability names. Nothing runnable or harmful is committed: no tarballs, no package source, no malicious code and no links to malicious tarballs.

## Amendments

### 1. Malware advisory titles (2026-12-14, before any Douse run)

Rule 1 of 4.1 counted an advisory as malware evidence when its title contained `hijack`, or `malicious` or `compromised` anywhere. Checking the advisories behind the compromised cohort showed that this also matches ordinary vulnerabilities: three axios advisories about request hijacking through prototype pollution (CWE-1321) and two cline advisories about cross-origin WebSocket hijacking would have counted as malware.

From this amendment on, an advisory is malware evidence when its CWE list includes CWE-506 or CWE-912, or its title contains the word `malware`, the phrase `malicious package`, `malicious code` or `malicious version`, or the word `backdoor`. The amended rule matches a subset of what the original matched. The original rule excluded no benign pair (`walk.tsv` has no E6 row), so the frozen benign cohort is identical under both; the compromised cohort is labeled under the amended rule. No Douse decision existed for any pair in either cohort when this was changed.
