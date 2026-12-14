# Rolling Out One Douse Policy Across an Organization

This guide is for teams that want Douse as a required check in many repositories: who owns the policy, how each repository inherits it, what a repository may change, how exceptions and revocations work, what is recorded for an audit, and how the policy and the Douse release are rolled out in stages, pinned and rolled back. The design and the reasons for it are in [ADR-007](adr/ADR-007-organization-policy.md).

> **Status: proposed, rehearsed in a sandbox, not piloted.** The procedures need project approvals (#91, branch `fix/project-approvals`) and `--policy-ref` / `--policy-sha256` (branch `feat/org-policy-pinning`, built on #91), which are not merged into `main` yet. The only evidence is a [multi-repository rehearsal](research/ORG_ROLLOUT_REHEARSAL.md) with local git repositories in one sandbox; no team, maintainer or GitHub organization has run it, and nothing here has run on GitHub. Douse does not claim organizational support until real pilots report.

## What Ships, What Is on Branches, What Is Proposed

| Piece | Status |
|---|---|
| `--policy` JSON file, the `balanced`, `strict` and `audit-only` profiles, `blocked_packages`, `deny_capabilities`; `douse lockdiff --base`, `douse run`, `--osv`, `--data-dir` | On `main` (v1.2.0, not yet released). See [CONFIGURATION.md](CONFIGURATION.md) and [CLI.md](CLI.md) |
| Project approvals: `douse-approvals.json`, `douse approvals add\|list\|revoke`, `--approvals-ref`, lockdiff honoring the approvals of its `--base` revision | Not merged: `fix/project-approvals` (#91), with its own ADR-006 |
| `--policy-ref` (read the policy file from a git revision), `--policy-sha256` (refuse any other bytes), the policy's path, commit and SHA-256 in lockdiff reports and the `douse run` summary | Not merged: `feat/org-policy-pinning` |
| lockdiff and the run summary use and report the policy file's own profile; the blocklist applies where lockdiff inspects no tarball (`--offline`); `--compare-profile` keeps the policy file | Not merged: `fix/policy-file-gaps`. The scheduled job's offline blocklist check needs it |
| `douse run` exits `2` when it stops before the wrapped command starts | Not merged: `fix/run-config-exit-code`. The organization job does not depend on it |
| Keyless cosign signature on each release's `checksums.txt` (`checksums.txt.sigstore.json`) | Not merged: `ci/harden-release`. No signed release exists yet |
| The organization job ([`org-ci.sh`](../scripts/org-rollout/org-ci.sh)), the policy repository's check ([`check-policy.sh`](../scripts/org-rollout/check-policy.sh)) and the rehearsal ([`rehearse.sh`](../scripts/org-rollout/rehearse.sh)) | Reference scripts in `scripts/org-rollout/`, tested offline (`go test ./scripts/org-rollout`) and in the rehearsal. Copy them into your policy repository |
| `rollout.json`, the rollout manifest | A convention of those scripts. Douse does not read it |
| Organization-wide approvals; a repository policy layered on the organization's that can only tighten it; a maximum approval lifetime set by the policy; the policy's identity in `audit.jsonl`; an audit-only mode that keeps a strict policy's switches; reports that list approvals a change removes; a check of `.npmrc` scope routes in the job | **Proposed, not implemented** |

---

## 1. Roles

| Role | Owns | Their changes go through |
|---|---|---|
| **Policy owner** (a small team, `@example/douse-policy-owners` below) | The central policy repository: the policy file, `rollout.json` and the job scripts. Decides each repository's stage and pins. | Pull requests to the central repository, checked by `check-policy.sh` and reviewed by another policy owner (the repository's code owners) |
| **Security reviewer** | Reviews policy releases that loosen the policy, audits exceptions across repositories, and answers a malicious release with a blocklist entry | Reviews in the central repository. Code owners files accept a review from any one listed owner, so a review that must come from both teams needs a branch rule your GitHub plan offers |
| **Organization admin** | The ruleset that requires the organization's workflow and the repositories it targets, branch and tag protection in the central repository, the token the job reads the central repository with | GitHub settings, recorded in the organization's audit log |
| **Repository maintainer** | The enrolled repository's dependencies and lockfile, and its code owners file | Pull requests in the repository, checked by the organization job |
| **Delegated approver** (named in the repository's code owners file for `/douse-approvals.json`) | Reviews a quarantined tarball and records, renews or revokes its approval | A pull request that changes only `douse-approvals.json`, reviewed as that file's code owner |
| **Contributor** | Proposes dependency changes | Checked against the pinned policy and the approvals on the base branch, so a contributor cannot approve their own change |

---

## 2. The Central Policy Repository

```text
example/org-policy
  npm/douse-policy.json    the policy, in Douse's JSON policy schema
  rollout.json             enrolled repositories, their stages and their pins
  ci/org-ci.sh             the organization job (a copy of scripts/org-rollout/org-ci.sh)
  ci/check-policy.sh       the check for changes to this repository
  CODEOWNERS               *  @example/douse-policy-owners
  .github/workflows/       the required workflow, this repository's check, the scheduled fleet run
```

Protect `main`: pull requests only, code owner review, the policy check required, no force pushes and no deletion. Protect tags too, but do not rely on them: a tag may label a policy release, and the pins always name a full commit hash.

`rollout.json` decides, for each repository, which policy and which Douse release check it and how findings count:

```json
{
  "schema": 1,
  "policy_path": "npm/douse-policy.json",
  "repos": {
    "example/app-a": {
      "stage": "enforce",
      "policy": {"ref": "<full commit hash on main>", "sha256": "<SHA-256 of npm/douse-policy.json at that commit>"},
      "douse": {"version": "1.2.0", "checksums_sha256": "<SHA-256 of that release's checksums.txt>"}
    },
    "example/app-b": {
      "stage": "audit",
      "policy": {"ref": "<full commit hash on main>", "sha256": "<SHA-256>"},
      "douse": {"version": "1.2.0", "checksums_sha256": "<SHA-256>"}
    }
  }
}
```

| Field | Meaning |
|---|---|
| `policy_path` | Where the policy file sits in the central repository |
| `repos` | Enrolled repositories, by the name GitHub gives them (`github.repository`). The job refuses to run (exit `2`) for a repository that is not listed |
| `stage` | `audit`, `warn` or `enforce` (section 7) |
| `policy.ref` | The policy release: a commit on the central repository's `main`. A tag or branch name resolves too, but pin full commit hashes |
| `policy.sha256` | The SHA-256 of the policy file at that commit: `git show <commit>:npm/douse-policy.json \| sha256sum` |
| `douse.version` | The Douse release, without the leading `v` |
| `douse.checksums_sha256` | The SHA-256 of that release's `checksums.txt` (section 8) |

A **policy release** takes two reviewed changes: one that changes the policy file, whose check previews its effect on every enrolled repository, and, once that is merged, one that pins the new commit and its SHA-256 in `rollout.json`. The check refuses a pin to a commit that is not on `main`, so the two cannot be combined.

---

## 3. How Repositories Inherit the Policy

The organization's required workflow checks out the enrolled repository and the central repository side by side, and runs `ci/org-ci.sh` from the central repository. The script reads the repository's entry in `rollout.json`, verifies the Douse release (section 8) and that the pinned policy commit is on the central `main`, and then runs Douse like this:

```bash
# Pull requests (and merge groups): the change's lockfile against its base branch.
douse lockdiff --base origin/main \
  --policy org-policy/npm/douse-policy.json --policy-ref "$POLICY_COMMIT" --policy-sha256 "$POLICY_SHA256" \
  --osv=true --json

# Every event: the install, through Douse, with an empty data directory and an empty npm cache.
# --profile audit-only only in the audit and warn stages.
npm_config_cache="$RUNNER_TEMP/npm-cache" douse run --approvals-ref origin/main \
  --policy org-policy/npm/douse-policy.json --policy-ref "$POLICY_COMMIT" --policy-sha256 "$POLICY_SHA256" \
  --profile audit-only --osv=true --data-dir "$RUNNER_TEMP/douse" --log-format json \
  -- npm ci --ignore-scripts --no-audit --no-fund
```

Scheduled runs add an offline check of every locked package (`douse lockdiff --offline` from an empty lockfile, which applies the blocklist with `fix/policy-file-gaps`) and a list of the approvals on the base branch that expire within 14 days.

This is the **trusted revision rule**: everything that decides a verdict comes from a revision that was reviewed before the change under check.

- **The policy** is read from the pinned commit's tree, not from any working tree. Douse refuses a file whose SHA-256 is not the pinned one before parsing it, and names the path, revision, commit and SHA-256 in the lockdiff report and the `douse run` summary.
- **The approvals** come from `douse-approvals.json` as the base branch holds it. A copy in the change under review is reported as pending and not honored.
- **The job and the manifest** come from the tip of the central repository's `main`.
- **The Douse binary** is the pinned release, checked against the pinned `checksums.txt` digest.
- From the change itself, the install reads its lockfile, `package.json` and `.npmrc` (see section 11). `npm ci --ignore-scripts` runs no package scripts, so no code from the change runs in the job.

### Precedence

For each release, in this order:

1. **Blocklist.** A release that matches `blocked_packages` in the pinned policy is quarantined in every stage and under every profile. No approval lifts it.
2. **Malware advisory.** A release with an OSV `MAL-*` advisory is quarantined the same way, when OSV lookups are on (the job's default). The rehearsal ran with OSV off, so this floor is untested here.
3. **An approval of the exact tarball.** A local approval in the data directory comes first; the job's data directory starts empty, so it has none. Then a project approval from the base branch's `douse-approvals.json`, honored only for the SHA-512 it names and only until it expires. It lifts `deny_capabilities` and capability findings on that tarball. In lockdiff it never lifts an integrity mutation, a missing integrity hash or a non-registry source.
4. **The pinned policy's rules:** `deny_capabilities`, the profile and its switches, the egress host rules and Douse's built-in rules.
5. **The stage** decides how findings count (section 7). In the `audit` and `warn` stages the install runs with `--profile audit-only`, which turns the quarantines of 4 into `[audit-only] would quarantine` warnings and keeps those of 1 and 2, so a blocklisted or malware release fails the install in every stage.

**Caution for strict policies.** An explicit `--profile` replaces the policy file's profile and resets the switches a `strict` profile turns on (`quarantine_on_any_added_capability`, `quarantine_brand_new_with_any_cap`, `quarantine_platform_binary_recompile`), while keeping the blocklist and `deny_capabilities`. The pull request's lockdiff applies the pinned policy as written, but the install in the `audit` and `warn` stages does not: a release that only those switches would quarantine shows there at most as an ordinary warning, not as a would-be quarantine, and blocks first in `enforce` (rehearsal finding 9). An audit-only mode that keeps the policy file's switches is proposed.

### What a Repository May Change

- **May:** its dependencies and lockfile, and its project approvals, through a review by its delegated approver.
- **May not:** the policy, the profile, the stage, the Douse release or the job's flags. None of them is read from the repository's tree, so a `douse-policy.json` that a pull request adds is ignored (rehearsal S7b).
- **Cannot yet:** add stricter rules of its own. Douse reads one policy file and merges nothing, so a tighten-only repository policy is proposed. Until then, ask the policy owner, or run an extra Douse check in the repository's own workflows, which the organization does not control.

---

## 4. Delegated Exceptions

An exception is a project approval in the enrolled repository's `douse-approvals.json`: one exact release, bound to the SHA-512 of the reviewed tarball, with a reason, who approved it, a reference and an expiry.

1. The job reports a quarantine (before `enforce`, a would-be quarantine) with the package and version. The SHA-512 is `next_sha512` in a pull request's `lockdiff.json`, or the lockfile's `integrity`, which `--sha512` also accepts.
2. The delegated approver reviews that tarball (for example by installing it through Douse locally and reading `douse explain`) and records the approval in a clone of the base branch:

   ```bash
   douse approvals add supports-color@7.2.0 \
     --sha512 "$SHA512" \
     --reason "Reads FORCE_COLOR and terminal variables only; reviewed in SEC-101" \
     --by "Approver A" --reference "https://tracker.example/SEC-101" --ttl 30d
   git add douse-approvals.json
   git commit -m "Approve supports-color 7.2.0 (SEC-101)"
   ```

3. The approval goes in a pull request of its own. Its job reports the approval as pending, because checks honor approvals only once they are on the base branch. A code owner of `/douse-approvals.json` reviews it.
4. Once it is merged, the next job honors it (`ALLOW_APPROVED`, naming the approver, the file and the revision), until it expires. Merge the dependency change after the approval.

**In `enforce`, an approval cannot pass the gate it is meant to unblock.** When a tightening or an expiry quarantines a dependency that the base branch already has, every pull request fails, the approval's own included, because its install still reads the approvals on the base branch. The policy owner moves the repository back to `warn` (one commit), the approval is merged, and the repository returns to `enforce` (rehearsal S2). An administrator's merge bypass is the other way out.

**Expiry and renewal.** Approvals last 90 days unless `--ttl` or `--expires` says otherwise. The scheduled job warns 14 days before one expires (`DOUSE_ORG_EXPIRY_WARN`). To renew, run `douse approvals add` again for the same release and digest, in a pull request of its own. An expired approval is named in the verdict's reason and the release is judged without it (S3).

**What is not enforced.** `approved_by` is text; the code owners review is the control on who approves. Nothing caps an approval's lifetime: a policy-set maximum is proposed, and until then the security reviewer can read every repository's approvals in the scheduled runs' `approvals.json` artifacts. There are no organization-wide exceptions: a release that many repositories need is approved in each.

---

## 5. Revocation

| To revoke | Do this | It takes effect |
|---|---|---|
| One repository's exception | `douse approvals revoke supports-color@7.2.0` in a pull request reviewed by the file's code owner | When the change is merged: the next job on the base branch quarantines the release (S5). The revoking pull request itself still passes, because its checks read the base branch, and its report does not list the removal |
| A release, everywhere | Add it to `blocked_packages` in a policy release and pin that release in every repository in one commit, skipping the canary if it is urgent | At each repository's next job; the scheduled run reaches repositories that see no pull requests. No approval lifts it (S4) |
| A Douse release | Pin another release (section 8) | At each repository's next job |
| A policy release | Pin another commit (section 9) | At each repository's next job |

`douse start` on developers' machines reads the policy file and the approvals once at startup; restart it to pick up a change.

---

## 6. Audit Expectations

| Question | Where the answer is | Kept for |
|---|---|---|
| Who changed the policy, a stage or a pin, and who reviewed it? | The central repository's history and pull request reviews | As long as the history is (protect `main` from force pushes) |
| Which policy and Douse release did a repository use on a date? | `rollout.json`'s history, and each job's log line naming the release, the `checksums.txt` digest, the signature check, the policy path, commit and pinned SHA-256 | History; logs per the retention setting |
| Who approved, renewed or revoked an exception, and why? | `douse-approvals.json`'s history in the repository (package, version, SHA-512, reason, approver, reference, expiry) and the pull request reviews | History |
| Which policy and which approvals produced a verdict? | Job artifacts: `lockdiff.json` (`policy` with path, revision, commit and SHA-256; `project_approvals`; each item's reason and approval source), the `run_summary` in `install.stderr` (exit codes, profile, policy SHA-256), `audit.jsonl` (each decision and the approval behind it), and in scheduled runs `full-check.json` and `approvals.json` | Artifact retention; GitHub's default is 90 days. Export them if an audit needs longer |

`audit.jsonl` does not name the policy file or its SHA-256; only the lockdiff report and the run summary do, which is why the job keeps all three. Naming the policy in each audit event is proposed.

**Reviewing a change to the policy.** Every change to the central repository goes through a pull request in which `check-policy.sh` loads the candidate policy with every Douse release that `rollout.json` pins (so a typo, or a field an older release does not know, fails), verifies every pin, and, when the policy file changed, previews offline how the new policy judges each enrolled repository's locked packages. The preview covers the blocklist and lockfile-level rules only; capability rules need the tarballs. A change that loosens the policy (a removed blocklist entry, a dropped `deny_capabilities` entry, a weaker profile) should also have the security reviewer's review; the check does not tell a loosening from a tightening.

**Reproducing a verdict.** A job is identified by the enrolled repository's commit and its base branch's commit, which the run's metadata records, and by the policy commit and SHA-256 and the Douse release and its `checksums.txt` digest, which the job's log names. Two runs with the same inputs can still differ where the result depends on the registry or OSV at the time, such as a release published since.

---

## 7. Staged Adoption

| Stage | lockdiff findings in pull requests | Install findings (rule quarantines) | Scheduled offline findings |
|---|---|---|---|
| `audit` | Recorded in the log | Recorded as `[audit-only] would quarantine` | Recorded |
| `warn` | `::warning::` annotations | `::warning:: <package> would be quarantined in the enforce stage` | `::warning::` annotations |
| `enforce` | Fail the job (exit `1`; a lockdiff error exits `2`) | Fail the job (exit `1`) | Fail the job |

In every stage the job fails when the install fails (a blocklisted or malware release stayed quarantined, or npm itself failed) and when it cannot verify or run what it was asked to: an unknown repository or stage, a policy commit that is not on `main`, a release whose digests or signature do not match, or a Douse that stops before or during the install with an error (exit `2`).

**Enrolling a repository.** The policy owner adds it to `rollout.json` in the `audit` stage with the current pins; then the organization admin adds it to the ruleset's targets. In that order, because the job refuses a repository that is not enrolled, and the ruleset would block its pull requests. The maintainers add a code owners line for `/douse-approvals.json` naming their approvers, and require code owner review on the base branch. To leave, reverse the order.

**From `audit` to `warn`:** once the job runs on pull requests and on the base branch without exit `2`, and the maintainers have seen what it records.

**From `warn` to `enforce`:** once the latest base-branch run and the latest scheduled run show no `would be quarantined` warnings, every finding having been resolved by changing the dependency or by an approval merged on the base branch. Count the install's findings, not only lockdiff's: on an empty data directory the two can compare a new package with different releases and disagree (rehearsal finding 1). Under a strict policy, expect findings that the earlier stages did not flag as would-be quarantines (section 3). If `main` goes red after the move, moving back to `warn` is one commit.

**Rolling out a policy release:** merge the policy change after reviewing its preview; pin it in one canary repository, preferably one in `warn` or `enforce`; watch that repository's jobs and its next scheduled run; then pin it in the rest in one commit. If the canary breaks, pin it back (rehearsal S6).

---

## 8. Version Pinning

**The Douse release.** Pin the version and the SHA-256 of its `checksums.txt`. Each job checks that digest, verifies the cosign signature on `checksums.txt` (once signed releases exist; set `DOUSE_ORG_VERIFY_SIGNATURE=false` until then), and checks the archive against `checksums.txt`. To pin a release, verify it once and record the digest:

```bash
VERSION=1.2.0
gh release download "v$VERSION" --repo akhilkinnera01/douse \
  --pattern checksums.txt --pattern checksums.txt.sigstore.json
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum checksums.txt   # douse.checksums_sha256 in rollout.json
```

Cosign signing is on the unmerged `ci/harden-release` branch. Until a signed release exists, the digest pin is what holds the release still. `main`'s release workflow also attests build provenance while the repository is public, which `gh attestation verify <archive> --repo akhilkinnera01/douse` can check; the job does not do that today.

**Upgrade order.** Douse rejects policy fields it does not know, and a release without `--policy-ref` cannot run the job at all (rehearsal S8). Upgrade the pinned release first and give the policy a new field afterwards; `check-policy.sh` fails a policy that any pinned release cannot load.

**The policy.** Pin a full commit hash and the SHA-256 of the file at that commit. The job refuses a commit that is not on the central `main`, and Douse refuses other bytes. A moved tag changes what its name points to without any change to `rollout.json`; in the rehearsal (S7e) the SHA-256 pin caught it.

**The job itself.** `ci/org-ci.sh` and `rollout.json` are read at the tip of the central `main`, so a change to the job reaches every repository at its next run, with no canary. The ruleset can pin the workflow file itself to a commit. Test a changed script with `go test ./scripts/org-rollout` in the Douse repository before copying it.

---

## 9. Rollback

Every rollback is one reviewed commit in the central repository, and none needs a change in the enrolled repositories. It takes effect at each repository's next job.

| What went wrong | Roll back by |
|---|---|
| A policy release blocks too much | Pinning the previous policy commit and SHA-256 for the affected repositories, then reverting the policy change on `main` (S6) |
| A Douse release misbehaves | Pinning the previous version and its `checksums.txt` digest; the check confirms that it loads the policy in force |
| A repository moved to `enforce` too early | Setting its stage back to `warn` |
| A bad pin (a commit not on `main`, a wrong digest, a moved tag) | Fixing the pin; the job refuses the bad one with exit `2` until then (S7d, S7e) |
| A change to `ci/org-ci.sh` | Reverting it on `main`; it reaches every repository at once |

An exception approved by mistake is revoked in its repository (section 5).

---

## 10. Running It on GitHub Actions

> These workflows are sketches. They have **not run on GitHub**; they show where the rehearsal's local steps go. The pinned action commits are the ones Douse's own workflows use. Replace `example/org-policy` and the secret names with yours.

The organization admin adds an organization ruleset for the enrolled repositories' default branches with **Require workflows to pass before merging**, naming `.github/workflows/douse.yml` in the central repository and pinning it to a commit. Ruleset workflows run only for `pull_request`, `pull_request_target` and `merge_group` events. A workflow in a private central repository runs only in private repositories, one in an internal repository in internal and private ones, and either must allow access to its workflows from outside the repository; a public one runs in any repository. Where your plan offers it, a new ruleset can start in *Evaluate* mode, which reports without blocking.

```yaml
# example/org-policy: .github/workflows/douse.yml, required by the ruleset.
name: douse
on:
  pull_request:
  merge_group:
permissions:
  contents: read
jobs:
  douse:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - name: Check out the change
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          path: repo
          fetch-depth: 0
          persist-credentials: false
      - name: Check out the policy repository at the tip of main
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          repository: example/org-policy
          ref: main
          path: org-policy
          fetch-depth: 0
          persist-credentials: false
          # A token that can read the policy repository, such as one from a GitHub App
          # installed on it with contents: read, stored as an Actions secret and as a
          # Dependabot secret. Pull requests from forks get neither.
          token: ${{ secrets.DOUSE_POLICY_READ_TOKEN }}
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
        with:
          node-version: 22 # the version the repository builds with
      - uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
        with:
          cosign-release: v3.1.5
      - name: Download the pinned Douse release
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          version=$(jq -r --arg r "$GITHUB_REPOSITORY" '.repos[$r].douse.version // empty' org-policy/rollout.json)
          if [ -n "$version" ]; then
            gh release download "v$version" --repo akhilkinnera01/douse --dir "$RUNNER_TEMP/releases/$version" \
              --pattern checksums.txt --pattern checksums.txt.sigstore.json \
              --pattern "douse_${version}_linux_amd64.tar.gz"
          fi
      - name: Run the organization job
        working-directory: repo
        env:
          DOUSE_ORG_POLICY_REPO: ${{ github.workspace }}/org-policy
          DOUSE_ORG_REPO: ${{ github.repository }}
          DOUSE_ORG_EVENT: pull_request
          DOUSE_ORG_RELEASES: ${{ runner.temp }}/releases
          DOUSE_ORG_ARTIFACTS: ${{ runner.temp }}/artifacts
          MERGE_GROUP_BASE_REF: ${{ github.event.merge_group.base_ref }}
        run: |
          base_branch=${GITHUB_BASE_REF:-${MERGE_GROUP_BASE_REF#refs/heads/}}
          DOUSE_ORG_BASE="origin/$base_branch" bash "$DOUSE_ORG_POLICY_REPO/ci/org-ci.sh"
      - name: Keep the reports
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: douse-reports
          path: ${{ runner.temp }}/artifacts
          retention-days: 90
```

A merge group is checked like a pull request, against its base branch. Ruleset workflows do not run on pushes or on a schedule, so the base branch of each repository is re-checked by a scheduled workflow in the central repository, which reaches repositories that see no pull requests. The rehearsal's push jobs have no organization-controlled equivalent: a repository can run the same script on pushes from its own workflows, which it controls.

```yaml
# example/org-policy: .github/workflows/douse-fleet.yml
name: douse fleet
on:
  schedule:
    - cron: "17 5 * * *"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  list:
    runs-on: ubuntu-latest
    outputs:
      repos: ${{ steps.list.outputs.repos }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - id: list
        run: echo "repos=$(jq -c '.repos | keys' rollout.json)" >>"$GITHUB_OUTPUT"
  check:
    needs: list
    runs-on: ubuntu-latest
    timeout-minutes: 30
    strategy:
      fail-fast: false
      matrix:
        repo: ${{ fromJSON(needs.list.outputs.repos) }}
    steps:
      - name: Check out the enrolled repository
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          repository: ${{ matrix.repo }}
          ref: main
          path: repo
          fetch-depth: 0
          persist-credentials: false
          token: ${{ secrets.DOUSE_FLEET_READ_TOKEN }} # read access to every enrolled repository
      - name: Check out this repository
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          path: org-policy
          fetch-depth: 0
          persist-credentials: false
      # setup-node, cosign-installer and the release download as in douse.yml,
      # with DOUSE_ORG_REPO in place of GITHUB_REPOSITORY.
      - name: Run the organization job
        working-directory: repo
        env:
          DOUSE_ORG_POLICY_REPO: ${{ github.workspace }}/org-policy
          DOUSE_ORG_REPO: ${{ matrix.repo }}
          DOUSE_ORG_EVENT: schedule
          DOUSE_ORG_BASE: origin/main
          DOUSE_ORG_RELEASES: ${{ runner.temp }}/releases
          DOUSE_ORG_ARTIFACTS: ${{ runner.temp }}/artifacts
        run: bash "$DOUSE_ORG_POLICY_REPO/ci/org-ci.sh"
      - name: Keep the reports
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: douse-fleet-${{ strategy.job-index }}
          path: ${{ runner.temp }}/artifacts
          retention-days: 90
```

The central repository's own pull requests run `ci/check-policy.sh` from a full-history checkout (`fetch-depth: 0`), after downloading every release that `rollout.json` pins into `$DOUSE_ORG_RELEASES/<version>/` as above and installing cosign. For the preview, set `DOUSE_ORG_FLEET` to `name=clone-url` pairs of the enrolled repositories and give git a token that can read them. That check runs the scripts of the pull request under review, so the central repository's code owners review changes to `ci/` like changes to the policy.

---

## 11. Known Limitations

- **Unmerged dependencies:** project approvals (#91) and `feat/org-policy-pinning` are needed for any of this; `fix/policy-file-gaps` for the scheduled offline blocklist check.
- **Evidence:** one sandbox rehearsal with two small repositories. No pilot, no GitHub run, OSV off, no signed release, and no measurement of time or cost at scale. With an empty data directory every job downloads and inspects every tarball; the pilot kit's rehearsal (#96) measured such installs at 1.7 to 2.7 times as long as plain `npm ci` with a cold npm cache. Caching the data directory would change verdicts as well as speed, and was not rehearsed for this job.
- **lockdiff judges only the packages a change touches.** A tightened rule reaches unchanged dependencies through the install on the base branch and the scheduled run, not through pull requests. The rehearsal's tightening was a blocklist entry; a tightened capability rule was not exercised.
- **The pull request's lockdiff and the install can disagree** about a package new to the project, because on an empty data directory they can compare it with different earlier releases (rehearsal finding 1). Resolve the install's findings before `enforce`.
- **Strict policies in the shadow stages** lose their strict switches (section 3).
- **Approvals:** an approval cannot pass its own gate in `enforce` (section 4); a pull request branched before a renewal reports the renewed approval as pending; a pull request that removes an approval does not say so; `approved_by` is not authenticated; no maximum lifetime; no organization-wide exceptions.
- **No layering:** a repository cannot add stricter rules to the organization's policy.
- **The change's `.npmrc` is used by the install.** A scoped registry route there sends those packages around Douse's proxy ([CONFIGURATION.md](CONFIGURATION.md), section 6). The pull request's lockdiff still quarantines a lockfile entry resolved from a host other than the registry, so in `enforce` such a change fails, but the job does not check `.npmrc` itself. Not rehearsed.
- **Not rehearsed:** npm workspaces, private registries, and package managers other than npm (the job runs `npm ci`).
- **GitHub:** nothing here enforces the ruleset, branch and tag protection, or code owners; Douse cannot check that they are in place. Pull requests from forks get no secrets, so a private policy repository cannot be read in their checks, and pull requests that Dependabot opens get Dependabot secrets only, so the read token must be stored there too.

---

## Evidence

- [ORG_ROLLOUT_REHEARSAL.md](research/ORG_ROLLOUT_REHEARSAL.md): the rehearsal, what was simulated, scenarios S1 to S8 with their jobs, and findings; [ORG_ROLLOUT_REHEARSAL.txt](research/ORG_ROLLOUT_REHEARSAL.txt) is its transcript.
- `go test ./scripts/org-rollout`: offline tests of `org-ci.sh` and `check-policy.sh` against a stand-in Douse and cosign: refusals, stages, the exact Douse commands, scheduled runs, signature checks and the policy check.
- [ADR-007](adr/ADR-007-organization-policy.md): the decision and the alternatives considered.
