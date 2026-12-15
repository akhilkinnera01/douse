# Organization Rollout Rehearsal (#97)

This is a rehearsal of the organization rollout in [ORGANIZATION_ROLLOUT.md](../ORGANIZATION_ROLLOUT.md) and [ADR-007](../adr/ADR-007-organization-policy.md): one central policy repository and two enrolled npm repositories, all local git repositories with bare remotes, and the organization job run the way a GitHub Actions job would run it. It ran on 2026-12-14 in one sandbox. It is **not a pilot**: no team, maintainer or GitHub organization took part. It shows that the procedures and scripts do what the documents say. It does not show that teams can adopt them, so Douse does not claim organizational support on the strength of it.

The transcript, verbatim except that the temporary directory reads `$WORK`, is [ORG_ROLLOUT_REHEARSAL.txt](ORG_ROLLOUT_REHEARSAL.txt). Commit hashes in it belong to the throwaway local repositories.

---

## What ran, and where

- **Machine:** one Linux x86_64 sandbox (kernel 6.18, 4 vCPUs, Intel Xeon at 2.10 GHz, 15 GiB of memory) with Go 1.26.0, Node.js 22.23.5, npm 10.9.9, git 2.43.0, jq 1.7, GNU bash 5.2.21 and GNU tar 1.35.
- **Network:** the sandbox reached the public npm registry, which served every package. It could not reach `api.osv.dev`, so every job ran with OSV lookups off (`DOUSE_ORG_OSV=false`). The malware-advisory floor was therefore not exercised.
- **Command**, from a checkout of this branch, with the two builds below:

  ```bash
  DOUSE_NEW_VERSION=1.2.0+59d168b DOUSE_OLD_VERSION=1.2.0+7775faf \
    bash scripts/org-rollout/rehearse.sh <build of 59d168b> <build of 7775faf>
  ```

- **Result:** exit status 0. 41 jobs (14 for pull requests, 24 for pushes to `main`, 3 scheduled) and 16 runs of the policy repository's own check, in 182 seconds including a two-minute wait for an approval to expire. Every job ended as the script expected: 29 passed, 8 failed with exit 1 (findings) and 4 with exit 2 (the job could not check the change).

### Douse builds

Douse has no release with the features the procedures need, so the rehearsal used local builds, both made with Go 1.26.0. `douse version` prints `douse v1.2.0` for each; the names below are the release mirror's labels for them.

| Label | Built from | SHA-256 of the binary |
| --- | --- | --- |
| `1.2.0+59d168b` | Local merge commit `59d168b2ee47c1596bb123897922521d42c0889f`, not pushed, of `origin/main` (`6dbdcf88f073`) with `feat/org-policy-pinning` (`40b4c4413e49`, which contains `fix/project-approvals` at `7775faf6d40d`), `fix/policy-file-gaps` (`03bb6470b1ad`) and `fix/run-config-exit-code` (`b5ebe75b4ce5`) | `d40e3b250f9c1dc5394e5d739ef105c59f1cc019b7c57e98dd6e6494760bee78` |
| `1.2.0+7775faf` | `fix/project-approvals` at `7775faf6d40d07296a21ad22d7bac48fd519c780`: project approvals, but no `--policy-ref` | `0157ad1af5ce9c1b191858b603edbd2b8ed4d0b30a28ca88979c534abb7ec75a` |

On the merge commit, `go vet ./...` (for Linux and Windows) was clean and `go test -race -count=1 ./...` passed 1,817 tests in 16 packages.

### What was simulated

- **GitHub.** A pull request is a branch pushed to a local bare remote, and a merge is a merge commit pushed by the person named. Organization rulesets, required workflows, branch and tag protection and code owners files are written where they belong but nothing enforces them; the scenarios assume they work, and S7 shows what the job itself catches when they do not.
- **People.** Each person is a git identity (`Policy Owner`, `Maintainer A`, `Approver A`, `Maintainer B`, `Approver B`, `Outside Contributor`); git configuration from the machine is ignored.
- **Jobs.** Each job is a fresh clone of the enrolled repository at the event's revision, a fresh clone of the policy repository at the tip of its `main`, and an empty scratch directory standing in for `RUNNER_TEMP`, with its own empty npm cache. The job script is `ci/org-ci.sh` from the policy repository, a copy of [`scripts/org-rollout/org-ci.sh`](../../scripts/org-rollout/org-ci.sh).
- **Releases.** The release mirror holds `douse_<version>_linux_amd64.tar.gz` and `checksums.txt` for each build, named as the release workflow names them, but no cosign signature, so the signature check was off (`DOUSE_ORG_VERIFY_SIGNATURE=false`). The archive and `checksums.txt` checks ran in every job.

---

## The setup

The policy repository `org-policy` holds `npm/douse-policy.json`, `rollout.json`, `ci/org-ci.sh`, `ci/check-policy.sh` and a `CODEOWNERS` file naming the policy owners for every path. Policy v1 keeps Douse's balanced profile, blocklists `event-stream@3.3.6` and `ua-parser-js@0.7.29`, and denies `ENV_ACCESS`; the last rule is there only so that a small benign package needs an exception. Both repositories start in the audit stage pinned to policy v1 and to build `1.2.0+59d168b`.

| Repository | Dependencies over the rehearsal | Delegated approver (`CODEOWNERS` for `/douse-approvals.json`) |
| --- | --- | --- |
| `example/app-a` | `is-number@7.0.0`, `kind-of@6.0.2` then `6.0.3`, `supports-color@7.2.0` (with `has-flag@4.0.0`) | Approver A |
| `example/app-b` | `is-odd@3.0.1` (with `is-number@6.0.0`), `esutils@2.0.3`, `supports-color@7.2.0` for a while | Approver B |

---

## Scenarios and results

Each row lists the jobs in the order they ran. Every outcome was the expected one.

| Scenario | What happened | Jobs |
| --- | --- | --- |
| **S1.** Initial rollout, audit stage | Both repositories pass. app-a adds `supports-color@7.2.0`, whose `ENV_ACCESS` the policy denies: lockdiff quarantines it, the audit stage only records that, and the install with the `audit-only` profile reports `[audit-only] would quarantine`. app-b adds `esutils@2.0.3`, which lockdiff allows and the install records as a would-be quarantine (finding 1). | 01 to 05 pass |
| **S2.** Enforce too early, and back | Moving app-a to `enforce` before its exception fails the install on `main` (06). Back in `warn`, the job passes with `::warning::supports-color@7.2.0 would be quarantined in the enforce stage` (07). Approver A approves the reviewed tarball's SHA-512 in a pull request of its own, which passes with the approval reported as pending (08); once it is merged, `enforce` passes with `ALLOW_APPROVED` (09). | 06 fail 1, 07 to 09 pass |
| **S3.** Delegated exceptions and expiry | Approver B approves `esutils@2.0.3` (10) before app-b moves to `enforce` (11). Approver B approves `supports-color@7.2.0` for two minutes (12); the scheduled job warns 117 seconds before it expires (13). The pull request that adds the dependency passes (14), then fails once the approval has expired, with a reason that names the expiry (15). The renewal goes through its own pull request (16); after it merges, the dependency's pull request passes (17) and merges (18). | 15 fail 1, the rest pass |
| **S4.** A tightening that propagates | Policy v2 blocklists `kind-of@6.0.2`. The policy repository's check previews it: app-a has 1 of 4 locked packages blocked, app-b none of 5. One commit pins v2 in both repositories. app-a's next push job and scheduled job fail although no pull request touched `kind-of` (19, 20), app-b is unaffected (21), and app-a's upgrade to 6.0.3 passes (22) and clears `main` (23, 24). | 19, 20 fail 1, the rest pass |
| **S5.** Revocation | Approver B's pull request that revokes the `supports-color` approval passes, because checks honor the approvals on `main`, where it still stands (25). Once merged, the next job on `main` quarantines `supports-color` (26). Removing the dependency clears it (27, 28). | 26 fail 1, the rest pass |
| **S6.** A bad change and a rollback | A policy with a misspelt field (`blocked_package`) fails the check, which names the unknown field, and is not merged. Policy v3 adds the pattern `is-*`, meant for one release of `is-odd`: it loads, and the preview shows it would block `is-number@7.0.0` in app-a and `is-number@6.0.0` and `is-odd@3.0.1` in app-b. Pinned first in app-b as a canary, it fails app-b (29) while app-a stays on v2 (30); one commit rolls app-b back to v2 (31), and v3 is reverted on `main`. | 29 fail 1, 30, 31 pass |
| **S7.** Attempts to loosen the policy or approve oneself | (a) A pull request that adds `supports-color` and approves it in Approver B's name fails: the approval is pending until it is on `main` (32). (b) A pull request that adds its own looser `douse-policy.json` files fails: the job reads only the pinned policy (33). (c) Outside the rollout, a repository that keeps its policy file in its own tree passes a pull request that loosens it when the file is read from the working tree (exit 0), and fails it with `--policy-ref origin/main` (exit 1). (d) A rollout pin to an unreviewed commit on a branch of the policy repository fails the policy check, and the job refuses it (34); it is rolled back. (e) A pin by tag passes (35); after the tag is moved to policy v1, Douse refuses the file because its SHA-256 is not the pinned one (36) and the policy check reports the moved tag; a pin by commit restores it (37). (f) A release archive changed after `checksums.txt` was made is refused (38), and the restored one passes (39). | 32, 33 fail 1; 34, 36, 38 fail 2; 35, 37, 39 pass |
| **S8.** An older Douse release | Pinning build `1.2.0+7775faf` in app-b fails the policy check (`flag provided but not defined: -policy-ref`), and the job stops before the install (40). Reverting the pin restores it (41). | 40 fail 2, 41 pass |

The audit trail at the end of the transcript is the policy repository's history (18 commits by the policy owner: stages, pins, policy releases, reverts) and each repository's `douse-approvals.json` history (who approved, renewed and revoked what), next to the approvals in force on each `main`.

---

## Findings

1. **The pull request gate and the install can disagree on a package new to the project.** On an empty data directory, `douse lockdiff` compared `esutils@2.0.3` with 2.0.2 (`baseline_source: registry_aged_predecessor`) and let it through the zero-delta fast lane, while the install through `douse run` compared it with 1.1.6 (`baseline_source: standalone_clean`), saw `DYNAMIC_REFLECTION` added and quarantined it. A separate check with the same build on the same day reproduced both verdicts. The pilot kit's rehearsal (#96) saw the same quarantine of `esutils@2.0.3` in a public application. Until the two paths choose the same baseline, a repository's audit-stage findings from the install, not only from lockdiff, must be resolved before it moves to `enforce`. Suggested follow-up issue.
2. **An approval cannot pass the gate it unblocks in `enforce`.** An approval is honored only once it is on the base branch, and the approval's own pull request is checked against the base, so when a tightening quarantines a dependency an enforced repository already has, its `main` stays red until the approval merges. In S2 the repository was moved back to `warn` for the approval and then to `enforce` again. The procedure is written down; a later change could let an approval's own pull request report what it would unblock.
3. **lockdiff judges only the packages a change touches.** A tightening reaches unchanged dependencies through the install on `main` and the scheduled job (S4), not through pull requests. With `fix/policy-file-gaps`, the scheduled job's offline check also applies the blocklist; capability rules need the tarballs, so only the install applies them to unchanged packages. The rehearsal's tightening was a blocklist entry; a tightened capability rule was not exercised.
4. **An older pinned release cannot run the job** (S8), and the policy parser rejects fields it does not know, so a policy that uses a new field cannot be pinned where an older release is pinned. Upgrade the release in `rollout.json` before the policy uses the field; the policy check enforces the order.
5. **Pull requests opened before a renewal report the renewed approval as pending.** In job 17 the branch carried the expired copy of the approval, which differs from the renewed one on `main`, so the report listed one pending approval that would never be honored. The verdict was right; the line is noise.
6. **A pull request that removes an approval does not say so.** In job 25 the report lists approvals that a change adds or changes as pending, but not one it removes, so reviewers learn of the revocation only from the diff. Reporting removals is a small follow-up.
7. **What the job's records do not carry.** `audit.jsonl` names the approval behind a verdict but not the policy file or its SHA-256, which only the lockdiff report and the run summary name; the job keeps all three as artifacts. Douse reads one policy file, so a repository cannot add stricter rules of its own on top of the organization's policy.
8. **Tags are labels, not pins.** The moved tag in S7e changed what `policy-v2` named without any change to `rollout.json`; the SHA-256 pin caught it. Pin by full commit hash, and protect tags in the policy repository.
9. **The shadow stages under-report for a strict policy.** The rehearsal's policy used the `balanced` profile, so no job showed this. The job installs with `--profile audit-only` until `enforce`, and an explicit `--profile` replaces the policy file's profile and resets the three switches a `strict` profile turns on, keeping the blocklist and `deny_capabilities`. A separate check with the merge build on the same day, online against the public registry with OSV off, comparing lockfiles that upgrade `glob` from 7.2.3 to 10.3.10, shows the effect on `minimatch@9.0.9`:

   | Policy | Verdict |
   | --- | --- |
   | A file with `"profile": "strict"` | `QUARANTINE`: strict policy: newly added capability (ENV_ACCESS) requires SHA-512 approval |
   | The same file with `--profile audit-only` | `ALLOW_WARN`: non-coupled capability addition (ENV_ACCESS); allowed with warning |
   | A file with `"profile": "audit-only"` and the three switches set | `ALLOW_WARN`: [audit-only] would quarantine: strict policy: newly added capability (ENV_ACCESS) requires SHA-512 approval |

   The pull request's lockdiff applies the policy as written, so it still reports such a finding for the packages a change touches. The install builds its policy the same way, and it is what checks unchanged packages: in the `audit` and `warn` stages it gives such a release at most an ordinary warning, which the warn stage does not flag as a would-be quarantine, and the release blocks first in `enforce`. An audit-only mode that keeps the policy file's switches is the suggested follow-up.

---

## What this does not show

- That teams can adopt the procedures. That needs real pilots in real organizations (#96), which have not happened.
- That the GitHub side works: organization rulesets and required workflows, code owners on `douse-approvals.json`, tag protection, the token the job uses to read the policy repository, and the fleet's scheduled workflow. Nothing here ran on GitHub.
- OSV: every job ran with lookups off, so malware advisories and OSV outages were not exercised.
- Release signatures: the mirror held unsigned local builds. Cosign signing of `checksums.txt` is on the `ci/harden-release` branch, and no signed release exists yet.
- Scale: two repositories with a handful of dependencies each. Time and cost for real dependency trees and many repositories were not measured.
- A `strict` policy in a job (finding 9 comes from a separate check), a tightened capability rule, or a data directory cached between jobs: every job started from an empty one.
- Workspaces, private registries and package managers other than npm.

---

## Rerunning it

The rehearsal needs bash, git, jq, GNU tar and coreutils, Node.js with npm, the public npm registry, and two Douse builds: one with project approvals, `--policy-ref` and `--policy-sha256` (a merge of `feat/org-policy-pinning`, ideally with `fix/policy-file-gaps`), and optionally one without `--policy-ref` for S8. It writes only under a new temporary directory, removed after a run that passes unless `KEEP_WORK` is set, and stops at the first outcome that differs from the expected one. Without network access, `go test ./scripts/org-rollout` checks the job and the policy check against a stand-in Douse instead.
