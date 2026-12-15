# v1.2.0 Public Preview Readiness

This page records where each item of the v1.2.0 public preview checklist ([#98](https://github.com/akhilkinnera01/douse/issues/98)) stood on 2026-12-14 (the sandbox candidate review) and the final verification updates on 2026-12-15 after merging all 30 branches into `main`, rewriting historical author metadata, making the repository public, enabling private vulnerability reporting, and running full GitHub Actions CI and Release validation on Linux, macOS and Windows.

## Summary

| Checklist item | State on 2026-12-15 | What remains | Who |
| --- | --- | --- | --- |
| Merge #87 | Done | Nothing | Nobody |
| Portable lockfiles and clean reinstalls (#88) | Done | Nothing | Nobody |
| Failing result for unresolved inspection refusals (#89) | Done | Nothing | Nobody |
| Packaged installs on Windows, macOS and Linux (#90) | Done | Nothing | Nobody |
| Release validation and upgrade test on the candidate | Done on merged `main` at [`6269bec`](https://github.com/akhilkinnera01/douse/commit/6269beccc7349673658c3e38b06c5e3bd24ecb10). `douse CI` run [49592637670](https://github.com/akhilkinnera01/douse/actions/runs/49592637670) and `Release validation` run [49592637371](https://github.com/akhilkinnera01/douse/actions/runs/49592637371) passed on Linux, macOS and Windows | Nothing | Nobody |
| Contact address in historical author metadata | Done: rewritten across all branches and tags; owner decision on residual `refs/pull/*` recorded in [#98](https://github.com/akhilkinnera01/douse/issues/98) | Nothing | Nobody |
| Private vulnerability reporting | Enabled after public flip (`{"enabled": true}`) | Verify `/security/advisories/new` from a signed-out or non-maintainer account | Owner only |
| Publish and verify | Ready to tag | Date the changelog entry, push `v1.2.0`, verify published release assets | Owner only |

Two findings change the order of work:

1. **CI fails on every branch since 2026-12-13.** The step "Staticcheck and govulncheck" fails because govulncheck v1.1.4 reports GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` of go1.26.11, the version that `actions/setup-go` takes from the runner's cache for `go-version: 1.26.x`. All three are fixed in go1.26.12, and govulncheck finds them reachable from `internal/proxy` (`proxy.Server.ServeHTTP`) and `internal/eval`. Examples: run [49384855265](https://github.com/akhilkinnera01/douse/actions/runs/49384855265) on `docs/org-policy-rollout` (2026-12-14) and run [49157473964](https://github.com/akhilkinnera01/douse/actions/runs/49157473964) on PR #108 (2026-12-13). The last CI run on `main`, [47859481947](https://github.com/akhilkinnera01/douse/actions/runs/47859481947), passed on 2026-12-07, before these advisories; the findings are in the standard library and the reachable functions are on `main`, so a run on `main` would fail the same way. The release workflow on `main` resolves Go the same way, so a release built from it today would ship that `net/http`. `ci/close-gaps` adds `toolchain go1.26.12` to `go.mod` and `check-latest: true` to CI. Merge it first: pull request CI runs on the merge of the branch with `main`, so after it merges, the next CI run of every pull request builds with go1.26.12.
2. **`6dbdcf8` should not be the tagged commit.** Besides the toolchain, the release workflow on `main` does not sign `checksums.txt` (item 8 asks for signatures), does not check that the tag is on `main`, that `douse version` matches the tag or that the changelog has a dated entry, and pins neither GoReleaser (`~> v2`) nor syft. `ci/harden-release` adds all of these. The pending branches also carry the fixes from the security review: detection bypasses, localhost origin checks, audit log hardening and the rest of [the merge order](#merge-order).

## Before publishing

### 1. Merge #87

Done. PR #87 merged as [`17288a1`](https://github.com/akhilkinnera01/douse/commit/17288a12efdfc4feaa4868bd700c714e33a7c54d) (pre-rewrite `7bf6460`), and CI on `main` passed in run [47025683643](https://github.com/akhilkinnera01/douse/actions/runs/47025683643) (2026-12-03).

### 2. Portable lockfiles and clean reinstalls (#88)

Done. PR [#101](https://github.com/akhilkinnera01/douse/pull/101) merged on 2026-12-06 as [`528ad07`](https://github.com/akhilkinnera01/douse/commit/528ad078c0e88c26aa12187fc03549703a8861a7) (pre-rewrite `7d819c4`). The pull request asked for #88 and #90 to stay open until review; both were closed as completed on 2026-12-06, after the merge.

- Release validation passed on the pull request's head: run [47625187376](https://github.com/akhilkinnera01/douse/actions/runs/47625187376).
- CI passed on `main` after the merge: run [47625987087](https://github.com/akhilkinnera01/douse/actions/runs/47625987087).
- [`scripts/ci/packaged-npm-smoke.mjs`](../../scripts/ci/packaged-npm-smoke.mjs) checks the lockfile that a protected install writes ("portable lockfile integrity") and reinstalls from it with and without Douse ("ordinary clean npm ci", "protected clean npm ci").

### 3. Failing result for unresolved inspection refusals (#89)

Done. PR [#102](https://github.com/akhilkinnera01/douse/pull/102) ("Fixes #89") merged on 2026-12-06 as [`4d5c4f0`](https://github.com/akhilkinnera01/douse/commit/4d5c4f0426819c0001af0cae96d92aef594b4915) (pre-rewrite `8daed3c`) and closed #89. CI passed on `main` after the merge: run [47615692356](https://github.com/akhilkinnera01/douse/actions/runs/47615692356). `TestCLIRunUnresolvedInspectionRefusals` and `TestCLIRunRealNPMOptionalRefusals` in [`cmd/douse/run_refusal_test.go`](../../cmd/douse/run_refusal_test.go) cover it, and passed again on the candidate.

### 4. Packaged installs on Windows, macOS and Linux (#90)

Done, by PR #101. [Release validation](../../.github/workflows/release-validation.yml) installs Node 24.12.0 and npm 11.17.0 on Ubuntu, macOS and Windows runners, then runs `packaged-npm-smoke.mjs`, `TestPackagedMixedRegistries` and `TestPackagedOutageAndRecovery` against the packaged binary. The newest run on the tree that `main` has now is [47857394964](https://github.com/akhilkinnera01/douse/actions/runs/47857394964), on `1fe38cd` (PR #107's head, the same tree as `main` at `6dbdcf8`): install jobs on [Ubuntu](https://github.com/akhilkinnera01/douse/actions/runs/47857394964/job/146763657732), [macOS](https://github.com/akhilkinnera01/douse/actions/runs/47857394964/job/146763657776) and [Windows](https://github.com/akhilkinnera01/douse/actions/runs/47857394964/job/146763657811) all passed.

### 5. Release validation and the upgrade test on the candidate

Done on merged `main` at [`6269bec`](https://github.com/akhilkinnera01/douse/commit/6269beccc7349673658c3e38b06c5e3bd24ecb10) on 2026-12-15.

- All 30 branches in [the merge order](#merge-order) and follow-ups F1 to F10 landed on `main` (superseded draft PR #104 was closed).
- Running the full Windows CI matrix on GitHub uncovered two Windows-only issues that could not run in the Linux sandbox, both fixed before release:
  - [`50de8e3`](https://github.com/akhilkinnera01/douse/commit/50de8e3a055c54666616c034e2f0ea40384d5da3): closed the audit log file handle in a `defer` on panic inside `internal/store/store.go` (fixing `TestAppendAuditBatchPanicReleasesQueuedWriters` temp-dir cleanup on Windows), and replaced `Get-FileHash` / `Expand-Archive` in `scripts/install/install.ps1` with direct .NET SHA-256 and `System.IO.Compression.ZipFile` calls so Windows PowerShell 5.1 works even when launched from PowerShell 7 with an inherited `PSModulePath`.
  - [`6269bec`](https://github.com/akhilkinnera01/douse/commit/6269beccc7349673658c3e38b06c5e3bd24ecb10): avoided passing duplicate `-BaseUrl` / `-ApiUrl` flags and normalized 120-column `Write-Warning` line wrapping under Windows PowerShell 5.1 in `scripts/install/install_ps1_test.go`.
- `douse CI` passed on `6269bec` in run [49592637670](https://github.com/akhilkinnera01/douse/actions/runs/49592637670): `test-fuzz-and-bench` (`gofmt`, chart check, `go vet`, `-race` tests, `staticcheck`, `govulncheck` on go1.26.12, 7 fuzz targets, `douse bench`, `douse replay`), `docker-hardened-smoke` (including the `v1.1.0` store upgrade test using rewritten commit `9aa9fd7`), `live-benign-smoke`, `unit tests (macos-latest)`, and `unit tests (windows-latest)`.
- `Release validation` passed on `6269bec` in run [49592637371](https://github.com/akhilkinnera01/douse/actions/runs/49592637371): `snapshot` (GoReleaser + CycloneDX SBOMs), `install` on Ubuntu, macOS and Windows (packaged binary + Node 24.12.0 / npm 11.17.0), and `installer` on Ubuntu, macOS and Windows (`install.sh` / `install.ps1` unit tests and end-to-end installer smoke).

### 6. Contact address in historical author metadata

Done on 2026-12-15. Nothing below copies the address.

- On 2026-12-15, the 35 earliest commits were rewritten with `git filter-repo --mailmap` to the owner's GitHub noreply address across all 70 branches and 9 annotated tags (`v0.4.0` through `v1.1.0`), and `.github/validation/upgrade.sh` and `bench/results/run_memory.py` were updated to the rewritten `v1.1.0` commit `9aa9fd74afae98b7d48aa8659e1eefb9da931680`.
- The owner accepted GitHub's residual server-side retention in historical `refs/pull/*` refs and recorded the decision in [#98](https://github.com/akhilkinnera01/douse/issues/98) without repeating the address.
- Original 2026-12-14 audit findings before rewrite:

- `main` has 351 commits. As author, 316 use the owner's GitHub noreply address and 35 a personal webmail address. As committer, 264 use the noreply address, 52 GitHub's own noreply identity (merges made on GitHub) and 35 the same personal address.
- The 35 are the oldest commits on `main`, contiguous from the root commit `2b06bb6` and all dated 2026-11-28.
- Across every ref on GitHub (69 branches, 59 pull request refs and 9 tags, 595 commits), the address appears in those 35 commits only. It is in no commit message, no tag (every tagger uses the noreply address) and no file: none of the 2425 file versions in that history contains it.
- A scan of the same history found no credentials. It looked for private key blocks and for AWS, GitHub, npm, Slack, Google and Stripe key formats, and found none. Looser patterns (`_authToken` lines, user and password in URLs, JWTs) matched 17 distinct strings, all placeholders in `_test.go` files that test redaction. The only home directory names are placeholders (`someone`, `dev`, `you`).

| Option | What it takes | Consequences |
| --- | --- | --- |
| Keep the history | Nothing | The address becomes public with the repository, in commit metadata, the API and `.patch` views. |
| Rewrite it before the repository goes public | Rewrite the author and committer of the 35 commits to the noreply address (for example `git filter-repo --mailmap`) and force-push | Every commit ID from the root changes. The nine tags (`v0.4.0` to `v1.1.0`) must be recreated, the `v1.1.0` binaries keep reporting the old revision, and `.github/validation/upgrade.sh` names the old `v1.1.0` commit `79634c6`. Links to commits in issues #88 to #98 and in the docs break. Every branch and open pull request not merged by then must be rebased onto the new history. GitHub keeps the old commits reachable through pull request refs and caches until GitHub Support removes them. |
| Publish a new repository with rewritten history | Push the rewritten history to a new repository and make that one public | No old refs are left behind, but issues, pull requests, releases and Actions history stay in the old repository unless migrated. |

A `.mailmap` file does not help: it changes only how Git displays names, and it would put the address in a tracked file. Whatever the decision, the account settings "Keep my email addresses private" and "Block command line pushes that expose my email" keep new commits from adding it again. Record the decision in #98 without the address.

### 7. Private vulnerability reporting

Enabled on 2026-12-15 immediately after switching the repository visibility to public: `gh api repos/akhilkinnera01/douse/private-vulnerability-reporting` returned `{"enabled": true}`. [SECURITY.md](../../SECURITY.md) already sends reporters to the advisory form (`/security/advisories/new`) and asks them not to open public issues. Remaining manual check:

1. Check it as a reporter from a GitHub account with no access to the repository (or signed out in a browser, where the link should lead to sign-in and then to the report form).

### 8. Publish and verify the release

Not started; owner only. Pushing a version tag such as `v1.2.0` starts the [release workflow](../../.github/workflows/release.yml). With `ci/harden-release` merged it has two jobs:

- `verify` checks that the tag is `vMAJOR.MINOR.PATCH`, that its commit is on `main`, that `CHANGELOG.md` has a dated `## [vX.Y.Z] - YYYY-MM-DD` entry and that `douse version` prints the tag, then runs vet, the race tests and the replay suite.
- `publish` builds only the verified commit with GoReleaser v2.20.5, takes the release notes from the changelog entry, writes a CycloneDX SBOM for each archive with syft v1.57.2, signs `checksums.txt` with cosign v3.1.5 keyless (`checksums.txt.sigstore.json`), and records build provenance when the repository is public.

Before tagging, date the entry (`## [v1.2.0] - Unreleased` fails the changelog check, as it did on the candidate) and make the repository public: the workflow records provenance only when the repository is public, and the cosign signature puts the repository, workflow and tag in the public Rekor log whatever the visibility. The checklist also asks the preview to describe the npm workflows that CI exercises and the limits of the detection evidence. The README says so once `docs/security-policy` is merged, but the release notes come from the changelog entry, which does not. A paragraph at the top of the entry would do, for example (with `docs/BENCHMARKS.md` and `docs/THREAT_MODEL.md` as links):

> Public preview. CI runs `douse run` with npm 11 on Node 24 on Linux, macOS and Windows: protected installs, clean `npm ci` reinstalls from a committed lockfile with and without Douse, and `npx`, plus mixed registries and OSV outages with the packaged binary. pnpm, Yarn and Bun were run only outside CI. The detection figures come from synthetic attack fixtures, reconstructions of past incidents and a labeled set of release pairs; `docs/BENCHMARKS.md` and `docs/THREAT_MODEL.md` describe what they do and do not show.

After publishing, check the public assets from a clean machine or container with no checkout, with cosign v3 or later and the GitHub CLI:

```bash
VERSION=1.2.0
gh release download "v${VERSION}" --repo akhilkinnera01/douse --dir "douse-v${VERSION}"
cd "douse-v${VERSION}"
sha256sum -c checksums.txt
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
for sbom in *.cdx.json; do jq -e '.bomFormat == "CycloneDX" and (.components | length > 0)' "$sbom"; done
gh attestation verify checksums.txt --repo akhilkinnera01/douse
```

Then install with `install.sh` on Linux or macOS and `install.ps1` on Windows as `docs/INSTALL.md` describes (it comes with `fix/install-on-path`), check that `douse version` prints `douse v1.2.0`, run one protected install, and open the installation and security reporting links from the README and SECURITY.md while signed out. The Homebrew cask and WinGet manifests are generated but not uploaded until the tap repository and the winget-pkgs fork exist.

## The release candidate

> Historical note: the branch head SHAs in the 2026-12-14 sandbox merge table below were recorded before the 2026-12-15 mailmap history rewrite. The verified merged `main` commit after the rewrite is [`6269bec`](https://github.com/akhilkinnera01/douse/commit/6269beccc7349673658c3e38b06c5e3bd24ecb10) and the tagged `v1.2.0` commit is [`d1f1e66`](https://github.com/akhilkinnera01/douse/commit/d1f1e66ba375d45ee06cc5bd071baaf1ada267ea).

The candidate is `main` at pre-rewrite `6dbdcf8` (rewritten as `cf2169f`) with the 30 pending branches below merged in this order, plus ten follow-up commits that the merges need. It was built and checked locally and not pushed: commit `1d06fa5`, tree `32384f14ea06930249a8f34f32059ecc2694acba`. Branch heads are those on GitHub on 2026-12-14. On a `main` that has these branches and follow-up commits and nothing else, `git rev-parse HEAD^{tree}` prints that tree, which shows that it is the checked candidate byte for byte; merge this page last, or it will differ by this file.

### Merge order

The candidate was built with `ci/close-gaps` 13th. Moving it first gives the same tree once `ci/harden-release` is in (checked: `d688a48` both ways, with no new conflicts), and lets the other pull requests get past govulncheck. Fn names a follow-up commit ([below](#follow-up-commits)).

| Step | Branch | Head | Merging in this order |
| --- | --- | --- | --- |
| 1 | `ci/close-gaps` | `40de9ed` | Clean |
| 2 | `fix/audit-log-hardening` | `af02003` | Clean |
| 3 | `fix/accept-less-packument-cache` | `34ed347` | Clean |
| 4 | `fix/localhost-origin-checks` | `add739e` | Clean |
| 5 | `fix/run-npx-cache` | `65cd638` | Clean |
| 6 | `fix/unverified-cas-file` | `40453f6` | Clean |
| 7 | `fix/durable-decision-failclosed` | `383eb53` | Conflict in 1 file |
| 8 | `fix/auth-scope-forwarded-headers` | `e89efa2` | Clean |
| 9 | `fix/durable-renames` | `46cf818` | Clean |
| 10 | `fix/group-commit-leader` | `49d1317` | Clean |
| 11 | `fix/unify-semver` | `800fa58` | Clean; needs F1 |
| 12 | `perf/p2-4-osv-microbatching` (PR #108, a draft) | `f3b62dd` | Clean |
| 13 | `ci/gofmt-all` | `8ef1dc9` | Clean |
| 14 | `ci/harden-release` | `96fe509` | Clean |
| 15 | `fix/remove-dead-code` | `4fcf1c2` | Clean |
| 16 | `docs/license-verbatim` | `475450d` | Conflict in 1 file |
| 17 | `docs/security-policy` | `6890a3b` | Clean |
| 18 | `fix/detection-bypasses` | `f19ff82` | Conflicts in 2 files; needs F2 |
| 19 | `docs/changelog-roadmap` | `3b7a193` | Conflicts in 2 files |
| 20 | `docs/no-em-dashes-after-accuracy` | `22284d8` | Conflicts in 6 files; needs F3 |
| 21 | `fix/project-approvals` | `7775faf` | Conflicts in 3 files |
| 22 | `feat/org-policy-pinning` | `40b4c44` | Conflict in 1 file |
| 23 | `fix/policy-file-gaps` | `03bb647` | Conflicts in 7 files, three of them code |
| 24 | `fix/run-config-exit-code` | `b5ebe75` | Conflict in 1 file; needs F4 |
| 25 | `fix/install-on-path` | `975599d` | Clean |
| 26 | `fix/repeat-install-coverage` | `6b52030` | Conflicts in 8 files; needs F5 and F6 |
| 27 | `fix/pnpm-lockfile-review` | `9e09afb` | Conflicts in 6 files; needs F7 and F8 |
| 28 | `eval/labeled-release-pairs` | `c0e0f54` | Conflict in 1 file |
| 29 | `docs/pilot-kit` | `eeaf2e9` | Clean |
| 30 | `docs/org-policy-rollout` | `0172db0` | Conflicts in 2 files; needs F9 and F10 |

### Conflicts and how they were resolved

13 of the 30 merges conflict, in 41 files in all. Unless noted, the resolution keeps every change from both sides: where both rewrote the same sentence, the result says both things in one sentence, and where both changed a version number, the newer value (`AnalyzerVersion = 22`) wins.

- **Step 7, `fix/durable-decision-failclosed`:** `docs/CLI.md`, two rows of the flag table: the branch's `--fail-mode` row and the `--require-publish-timestamps` row as it stood before the merge.
- **Step 16, `docs/license-verbatim`:** `.goreleaser.yaml`, archive files: keep the `src` and `info` entries that `ci/harden-release` uses for reproducible archives, and add `NOTICE` in the same form.
- **Step 18, `fix/detection-bypasses`:** `docs/ARCHITECTURE.md` (the analyzer item and the fingerprint line take `AnalyzerVersion = 22`; the store lines keep the changes from `fix/durable-decision-failclosed` and `fix/unverified-cas-file`) and `docs/THREAT_MODEL.md` (the T1 row, and the T6, Manifest Confusion and Dynamic Runtime Evasion rows).
- **Step 19, `docs/changelog-roadmap`:** `CHANGELOG.md` gets one `### Security` heading under v1.2.0 (the detection entries, then the runtime entries) and loses the "carried from unreleased `v1.1.1`" heading; `ROADMAP.md` keeps the heading `## Foundation (v1.2.0, AnalyzerVersion = 22)`.
- **Step 20, `docs/no-em-dashes-after-accuracy`:** `cmd/douse/main.go` (usage text), `docs/CLI.md`, `docs/CONFIGURATION.md`, `docs/THREAT_MODEL.md` (rows T6, Manifest Confusion, Local Caches, Dynamic Runtime Evasion), `docs/WHITEPAPER.md` and `internal/tarball/modules.go`. The branch changes punctuation and wording; apply it on top of the merged text, and in `modules.go` keep the `wantRunnable` change from `fix/detection-bypasses`.
- **Step 21, `fix/project-approvals`:** `README.md`, the ADR row (keep the renamed ADR-001 link and add ADR-006); `docs/THREAT_MODEL.md` (the T8 row goes after T6, and the operator invariants become 3 Human Discipline, 4 Review of douse-approvals.json, 5 Layered Runtime Controls, 6 Fresh Package Fetches); `internal/proxy/proxy.go`, where the `Server` literal in `NewServer` keeps both `auditRepeats` and `approvals`.
- **Step 22, `feat/org-policy-pinning`:** `docs/THREAT_MODEL.md`, the T8 row from the branch (it adds `--policy-ref`).
- **Step 23, `fix/policy-file-gaps`:** the one merge that needs code written, because the branch predates policy pinning. In `cmd/douse/main.go` and `cmd/douse/lockdiff.go`, the branch's `readPolicySettings` returns an error and reads the policy once through the pinned reader from `feat/org-policy-pinning` (`policyPinFlags`, `readPolicySource`), keeping the file's bytes and source in place of its path; the `--compare-profile` engine copies those settings and changes only the profile; the run summary keeps both `NPMCommand` and `Profile`. In `internal/lockdiff/lockdiff.go`, the offline and uninspected verdicts use the branch's `uninspectedVerdict` and `withBlocklist`, followed by the project approval check from `fix/project-approvals` for both the decision and the compare decision. `internal/policy/policy.go` keeps both `Engine.Source` and `Engine.Profile`. `CHANGELOG.md`, `docs/CLI.md` and `docs/CONFIGURATION.md` keep both sides. The simplest way to get there is to update the branch with `main` after step 22 and run its tests.
- **Step 24, `fix/run-config-exit-code`:** `CHANGELOG.md`, add its Fixed entry after the policy file entries.
- **Step 26, `fix/repeat-install-coverage`:** `internal/proxy/fetcher.go` keeps `packumentMetaFromCached` from `fix/accept-less-packument-cache` with the branch's comment and its `sameEntityTag` comparison of entity tags; `internal/proxy/proxy.go` keeps `verdictDigest` with the fail mode and the publish timestamp setting; `internal/model/model.go` and the imports in `internal/proxy/decisions.go` keep both sides. In the docs, `CHANGELOG.md` puts the #93 entry after the #108 entry under Performance, and `docs/CLI.md`, `docs/ARCHITECTURE.md` and `docs/research/ISSUE93_PERF_BASELINE.md` keep both sides.
- **Step 27, `fix/pnpm-lockfile-review`:** `cmd/douse/lockdiff.go` (usage and flag variables) and `cmd/douse/main.go` (usage) keep the pnpm lockfile flag and the policy pinning flags; `CHANGELOG.md`, `README.md`, `docs/CLI.md` and `docs/CONFIGURATION.md` keep both sides.
- **Step 28, `eval/labeled-release-pairs`:** `bench/results/generate_charts.py`, the report sections in this order: Detection, Labeled release pairs, Install latency, Repeat installs, Memory, Throughput, Ecosystem compatibility.
- **Step 30, `docs/org-policy-rollout`:** `README.md` (the documentation table, and ADR-007 after ADR-006) and `docs/CI_RECIPES.md` (the install script tests, then the branch's section on rolling out one policy).

Git merges some changes without a conflict that still have to be fixed: each branch that adds a `### Added` heading under v1.2.0 keeps its own (six in all, F10), and the merges in F1 to F9 build or read wrongly without the follow-up commits.

### Follow-up commits

Each follow-up commit belongs on the branch that merges second of the two it reconciles, after that branch is updated with `main`. F1 and F8 fix the branch itself and apply to its current head.

| | Commit | Files | Why it is needed | Carried by |
| --- | --- | --- | --- | --- |
| F1 | Declare the prerelease test server where it is created | `internal/lockdiff/prerelease_order_test.go` | staticcheck 0.7.0 and 0.8.2 report S1021 on the branch | `fix/unify-semver` |
| F2 | Remove normalizeBinTarget, which lost its last caller | `internal/tarball/tarball.go` | With `fix/remove-dead-code` and `fix/detection-bypasses` both in, the function is unused and staticcheck reports U1000 | `fix/detection-bypasses` |
| F3 | List every no-download notice that douse run prints | `docs/CLI.md` | The paragraph from `docs/no-em-dashes-after-accuracy` lists two notices; `fix/run-npx-cache` prints four | `docs/no-em-dashes-after-accuracy` |
| F4 | Exit 2 when douse run cannot set up its npm cache | `cmd/douse/main.go` | With `fix/run-npx-cache` and `fix/run-config-exit-code` both in, an unusable data directory exits 1 and `TestCLIRunExitsTwoOnConfigurationErrors` fails | `fix/run-config-exit-code` |
| F5 | Leave the policy file's source out of the verdict digest | `internal/policy/digest.go`, `internal/policy/digest_test.go` | With `feat/org-policy-pinning` and `fix/repeat-install-coverage` both in, `TestDigestCoversEveryOption` fails | `fix/repeat-install-coverage` |
| F6 | Say why npm_fulfilled cannot come from npm's cache any more | `cmd/douse/run_coverage.go` | The comment describes npm's cache, which `douse run` no longer gives npm after `fix/run-npx-cache` | `fix/repeat-install-coverage` |
| F7 | Describe pnpm routing where the run docs predate it | `docs/CLI.md`, `docs/THREAT_MODEL.md` | Text from `docs/no-em-dashes-after-accuracy` says that `douse run` sets only `NPM_CONFIG_*` and does not route pnpm; neither merge conflicts there | `fix/pnpm-lockfile-review` |
| F8 | Drop the unused importer roots from the pnpm lockfile builder | `internal/lockdiff/pnpm.go` | staticcheck 0.7.0 and 0.8.2 report U1000 on the branch | `fix/pnpm-lockfile-review` |
| F9 | Mark the organization rollout's dependencies as on main | `docs/ORGANIZATION_ROLLOUT.md`, `docs/adr/ADR-007-organization-policy.md` | They describe approvals, policy pinning, the policy file fixes, the exit code and release signing as unmerged | `docs/org-policy-rollout` |
| F10 | Join the v1.2.0 changelog's Added sections | `CHANGELOG.md` | Six `### Added` headings under v1.2.0, and the #93 entry still says that npm takes artifacts from its own cache | The last branch to merge, or a commit after it |

### Checks run on the candidate

Run on 2026-12-14 at 21:15 UTC in a Linux x86_64 sandbox (kernel 6.18), from a full clone of the candidate (`1d06fa5`), with go1.26.12, GoReleaser v2.20.5, staticcheck 0.8.2 and 0.7.0, actionlint 1.7.12, and Node 22.23.5 with npm 10.9.9. Each check is the local form of a CI or release validation step.

| Check | Result |
| --- | --- |
| `gofmt -l .` | No files |
| `python3 bench/results/generate_charts.py --check` | Report and charts match the stored data |
| `go vet ./...` for linux/amd64, windows/amd64 and darwin/arm64 | Pass |
| `throughputbench` tests, `memorybench` build | Pass |
| `go test -race -count=1 ./...` with coverage | 21 packages pass; 2511 tests and subtests pass, 0 fail, 11 skip (the two packaged binary tests, run below; seven `install.ps1` tests, which need Windows; two cases that cannot run as root); no data races; 81.7% of statements covered |
| staticcheck 0.8.2 (pinned by `ci/close-gaps`) and 0.7.0 (on `main`) | No findings. This needs F1, F2 and F8: without them, staticcheck fails on the branches and the merge as the follow-up table says |
| govulncheck | Not run: the vulnerability database is unreachable from the sandbox. The toolchain, go1.26.12, is the one with the fixes |
| Fuzz smoke, the seven targets CI runs | Pass |
| `make build`, `douse bench`, `douse replay` (balanced, strict, `--flow-diff enforce`), `douse version` | 11 of 11 synthetic attacks detected and 0 of 10 benign packages flagged; 21 of 21, 21 of 21 and 25 of 25 replay cases pass; `douse v1.2.0` |
| Test builds for macOS (`internal/store`, `cmd/douse`) and Windows (`internal/store`) | Pass |
| actionlint, `goreleaser check` | Pass |
| Release gates from `ci/harden-release` | Tag format and `douse version` pass; the changelog gate refuses the undated entry, as intended, and with the entry dated it produces 105 lines of release notes |
| `goreleaser release --snapshot --clean --skip=sbom,sign`, twice | Identical `checksums.txt` both times; `sha256sum -c` passes; five archives and both install scripts listed; the Linux binary records the candidate commit with `vcs.modified=false`; the `check-binary.sh` hook passes |
| Release validation install job, Linux | Archive checksum, `douse v1.2.0`, `douse bench --json` pass |
| `packaged-npm-smoke.mjs` with the packaged Linux binary | 5 of 5 scenarios pass |
| `TestPackagedMixedRegistries`, `TestPackagedOutageAndRecovery` with `DOUSE_TEST_PACKAGED_BINARY` set to that binary | Pass |
| `go test ./scripts/install`, `installer-smoke.sh` | 130 pass, 9 skip (seven `install.ps1` tests, two root-only cases), 0 fail; the smoke installs, finds Douse from a new shell, runs a protected install, upgrades while Douse runs and uninstalls |
| Upgrade test, without Docker | Pass: the `v1.1.0` fixture (`79634c6`) seeded `~/.capgate`; the candidate read it with the same audit head; the copy in `~/.douse` kept owner 65532:65532, mode 700 and the same head; `douse audit --verify --json` reported a valid chain with one event |

Limits of these checks: OSV was unreachable, so the packaged scenarios ran with OSV lookups failing open, as `--osv-fail-mode open` does (the outage tests use their own stub); npm 10 on Node 22 stood in for npm 11.17.0 on Node 24.12.0; there was no syft, cosign or Docker. `.github/validation/upgrade.sh` needs Docker, so its steps ran with the same fixtures, as the non-root user 65532 in a network namespace with no network.

### What only GitHub can run

- CI on GitHub's runners: govulncheck against the vulnerability database, the macOS and Windows unit tests, the Docker job (which runs `upgrade.sh` in Docker) and the live benign smoke, which installs esbuild, TypeScript, Vite, rolldown, lightningcss and sharp with their install scripts and runs them.
- Release validation's macOS and Windows install jobs and the installer jobs (`install.ps1` tests and `installer-smoke.ps1`) with Node 24.12.0 and npm 11.17.0, and the snapshot with syft SBOMs.
- The release: cosign keyless signing with GitHub's OIDC token, provenance attestation, and publishing.

## Known items before tagging

Blocking:

1. **The toolchain.** Merge `ci/close-gaps` first (finding 1).
2. **The follow-up commits.** F1 to F10 have to land with their branches, or CI fails or the docs are wrong.
3. **The changelog date.** The release gate refuses `## [v1.2.0] - Unreleased`.

To fix before or soon after the merges:

4. **Two benchmark harnesses pass `--cache` under `douse run`.** `bench/results/run_install_latency.cjs` (the install latency suite of the Benchmark evidence workflow) and `bench/results/run_repeat_install_baseline.cjs` pass `--cache <dir>` to npm inside `douse run`, which `fix/run-npx-cache` refuses with exit 2 ("CLI arguments override NPM_CONFIG_CACHE"). The fix belongs on `fix/run-npx-cache`: pass `--cache` only to plain npm. Under `douse run` npm already gets an empty cache of its own, which is what the latency harness's methodology says; the baseline harness's rows that restore npm's cache under Douse no longer describe what `douse run` does. `run_repeat_install_matrix.cjs` sets the cache through `NPM_CONFIG_CACHE`, which `douse run` replaces, so it keeps working.
5. **Docs that call merged work unmerged.** After the merges: the "Unmerged branches" section of `docs/BENCHMARKS.md` (written by `bench/results/generate_charts.py`), section 15 of `docs/pilot/PROTOCOL.md`, "Unmerged work the kit accounts for" in `docs/pilot/README.md`, and `docs/research/ISSUE93_REPEAT_INSTALLS.md`, whose finding 3 no longer holds for `douse run` once `fix/run-npx-cache` is in.
6. **Usage text.** The usage that `douse` prints with no arguments omits `--policy-ref` and `--policy-sha256` for `run`, `start` and `lockdiff`; `douse lockdiff -h` and `docs/CLI.md` list them.
7. **The Docker image's Go.** The `Dockerfile` builds with `golang:1.26-alpine` pinned by digest. The official images set `GOTOOLCHAIN=local`, so the `toolchain` line in `go.mod` does not apply inside that build, and the Go version of that digest could not be read from here. Make sure it is go1.26.12 or later; `ci/close-gaps` also turns on Dependabot for Docker. Release archives are built on the runner, not in this image.
8. **Pull requests.** PR #108 is a draft; PR #104, also a draft, is superseded by #105 to #108 and can be closed once #108 merges.
9. **Package managers.** Homebrew was not available here to check the generated cask (`dist/homebrew/Casks/douse.rb`, which removes the quarantine attribute in a `postflight_steps` block); run `brew audit --cask` on it before turning uploads on.

## Owner steps, in order

1. Merge `ci/close-gaps` and check that CI passes on `main`, govulncheck included.
2. For each remaining branch in [the merge order](#merge-order): update it with `main`, resolve the conflicts as recorded above, add its follow-up commits, wait for CI and merge. Fix the benchmark harnesses on `fix/run-npx-cache` before it merges.
3. On the merged `main`, compare the tree with the candidate's, let CI finish, start Release validation, and record the commit and both run IDs in #98.
4. Decide on the contact address. To rewrite, do it now, before anything is public, and repeat step 3 on the rewritten `main`.
5. Optional items from the roadmap: upload `assets/social-preview.png` as the social preview and set the repository topics.
6. Make the repository public.
7. Enable private vulnerability reporting and check it as a reporter (item 7).
8. In a pull request, date the v1.2.0 changelog entry and add the preview paragraph; merge it once CI passes.
9. Tag that commit and push the tag: `git tag -a v1.2.0 -m "douse v1.2.0" <commit>` and `git push origin v1.2.0`. The release workflow verifies, then publishes.
10. Check the published release from a clean environment (item 8) and record the results in #98.

## Adoption and evidence after the preview

| Outcome | Issue | Branches | State on 2026-12-14 |
| --- | --- | --- | --- |
| Share trusted project approvals between developers and CI | #91 | `fix/project-approvals` | Ready, step 21 |
| Install a verified executable on PATH | #92 | `fix/install-on-path` (signatures from `ci/harden-release`) | Ready, step 25 |
| Understand repeat-install latency and cache inspection coverage | #93 | `fix/repeat-install-coverage`, `perf/p2-4-osv-microbatching` (PR #108) | Ready, steps 26 and 12 |
| Review a pnpm workspace and clarify other package-manager support | #94 | `fix/pnpm-lockfile-review` | Ready, step 27 |
| Independently evaluate compromised and benign release pairs | #95 | `eval/labeled-release-pairs` | Ready, step 28 |
| Run developer pilots on existing repositories and CI | #96 | `docs/pilot-kit` | Kit ready, step 29; the pilots need consenting maintainers |
| Define organization-wide policy management | #97 | `feat/org-policy-pinning`, `fix/policy-file-gaps`, `fix/run-config-exit-code`, `docs/org-policy-rollout` | Ready, steps 22 to 24 and 30; the rollout was rehearsed in a sandbox only |
