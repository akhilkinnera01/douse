# ADR-007: Organization-Wide Policy Owned by a Central Repository and Pinned by Commit and Digest

- **Status:** Proposed
- **Date:** 2026-12-14
- **Component:** `cmd/douse` (`--policy`, `--policy-ref`, `--policy-sha256`, `--approvals-ref`), `internal/policy`, `internal/approvals`, `scripts/org-rollout`

---

## Context

Teams that evaluate Douse as a mandatory CI gate across many repositories ask who owns the policy, how repositories inherit it, what a repository may change, how exceptions and revocations work, and how a change to the policy is reviewed and audited (#97). Douse was built around one project: a `--policy` file that the command line names, read from the working tree, and approvals that a workstation records in its own ledger.

Three things make that unsafe or unworkable for an organization:

- **The checked change controls the check.** A policy file read from the working tree is whatever the pull request under review puts there, so the change can loosen or delete the policy it is checked with, and nothing in a report says which policy was applied.
- **No shared exceptions.** Before ADR-006 (project approvals, #91, on the unmerged `fix/project-approvals` branch), an exception reached only the workstation or data directory that recorded it, so every runner and contributor had to approve the same release again.
- **No rollout or rollback story.** Nothing described how a policy reaches many repositories in stages, how the Douse binary and the policy are pinned, or how a bad change is undone everywhere.

The only pilot evidence so far is a sandbox rehearsal of the pilot kit (#96, `docs/pilot-kit` branch): no maintainer team has run Douse in its own workflow yet. That rehearsal found that a first install with an empty data directory quarantines packages a project has used for a long time (`esutils@2.0.3` in a public application), that shadow mode (`audit-only`) removes those blocks, and that an approval handoff between contributors needs #91. This ADR was validated against a multi-repository CI rehearsal in the same kind of sandbox ([ORG_ROLLOUT_REHEARSAL.md](../research/ORG_ROLLOUT_REHEARSAL.md)), not against real teams, so it stays **Proposed** and Douse does not claim organizational support until real pilots report. The procedures that follow from it are in [ORGANIZATION_ROLLOUT.md](../ORGANIZATION_ROLLOUT.md).

---

## Decision

1. **A central policy repository owns the policy.** The organization keeps its policy file (Douse's existing JSON schema, for example `npm/douse-policy.json`), a rollout manifest (`rollout.json`) and the organization job (`ci/org-ci.sh`, with `ci/check-policy.sh` for changes to the repository itself) in one repository whose `main` branch is protected and whose every path has policy owners as code owners. A policy release is a reviewed commit on `main`; a tag may label it but never identifies it.

2. **Repositories inherit a pinned revision, read from git.** Every enrolled repository is checked against the policy file at a full commit hash of the central repository, passed as `--policy <path in the central checkout> --policy-ref <commit> --policy-sha256 <digest>`. Douse reads the file from that commit's tree, refuses a file whose SHA-256 is not the pinned one before parsing it, and names the path, revision, commit and SHA-256 in lockdiff reports and the `douse run` summary. The organization job also requires the pinned commit to be on the central repository's `main`, so that an unreviewed branch or a fork's commit cannot become the policy in force, and the SHA-256 pin catches a tag moved to another commit. Nothing in the enrolled repository's tree is read as policy.

3. **The rollout manifest decides each repository's stage and pins.** `rollout.json`, read at the tip of the central repository's `main`, lists each enrolled repository with its stage (`audit`, `warn` or `enforce`), its policy pin (commit and SHA-256) and its Douse pin (release version and the SHA-256 of that release's `checksums.txt`). The manifest is a convention of the organization job, not a file Douse reads. Changing a stage or a pin is one reviewed commit to the central repository.

4. **The organization runs the job; repositories supply only exceptions.** The job's script comes from the central repository and runs in a checkout of the enrolled repository, made required for pull requests by an organization ruleset where the GitHub plan offers one. Otherwise each repository runs it from a workflow file of its own that the policy owners own as code owners; a pull request can still change that file for its own check, so their review is the control. The enrolled repository controls neither the command line nor the policy: its inputs are its lockfile and its project approvals, which Douse reads from the base branch (`--approvals-ref`), never from the change under review. The job installs with `npm ci --ignore-scripts`, so no code from the change runs in it.

5. **Precedence is the engine's order, and the stage only softens rule findings.** For a release, in order: a policy blocklist match or an OSV `MAL-*` advisory quarantines it whatever the stage, profile or approval; then a covering approval allows it (a local ledger approval first, which an organization job with an empty data directory never has, then a project approval from the trusted revision, bound to the exact SHA-512 and unexpired); then the policy's rules decide. In the `audit` and `warn` stages the job installs with `--profile audit-only`, which turns rule quarantines into warnings and keeps the blocklist and malware floors (an explicit profile also resets the switches a `strict` policy turns on; see the trade-offs); in `enforce` it uses the pinned policy as written. An enrolled repository cannot override any of this. A repository policy layered on the organization's, which could only tighten it, is proposed and not implemented.

6. **Exceptions are delegated per repository, with a name, a reason and an expiry.** An exception is a project approval in the enrolled repository's `douse-approvals.json`, added by `douse approvals add` with a reason, `--by`, a reference to the review and an expiry (90 days by default), and merged in a change of its own that a code owner of that file reviews. The approver is whoever the repository's code owners file names for `/douse-approvals.json`; `approved_by` is text, and the review is the control. Approvals never lift a blocklist match or a malware advisory, so the organization's floors hold in every repository. An organization-wide exception list is not provided: Douse reads approvals only from the checked repository's own history.

7. **Revocation goes through the same review and takes effect on the next job.** Removing a project approval (`douse approvals revoke`) is honored once merged to the base branch; the next job on that branch quarantines the release again. Revoking a release for the whole organization is a blocklist entry in a new policy release, pinned in every repository at once when urgent. A scheduled job re-checks every enrolled repository, so a revocation or tightening reaches repositories that see no pull requests.

8. **Adoption is staged per repository.** A repository enters in `audit` (findings recorded, nothing blocks except the floors and errors the job cannot check past), moves to `warn` (findings shown as warnings, including releases that would be quarantined) and then to `enforce` (any finding fails the job) only after its findings are resolved or approved on its base branch. A new policy release is pinned in one canary repository first, then in the rest.

9. **Both the binary and the policy are pinned, and rollback is a re-pin.** The job downloads the pinned Douse release, checks the SHA-256 of `checksums.txt` against the pin and, once releases are signed (`ci/harden-release`), the cosign signature on `checksums.txt` against the release workflow's identity, then checks the archive against `checksums.txt`. Rolling back the policy, the Douse release or a stage is one reviewed commit to `rollout.json` (or a revert of the change that introduced the problem), and it takes effect in the next job without any change in the enrolled repositories.

10. **Changes to the central repository are checked before they merge.** `ci/check-policy.sh` loads the candidate policy with every Douse release that the manifest pins, verifies every pin (on `main`, SHA-256 of the file at that commit, release verifies and loads it) and, for a policy change, previews its effect on each enrolled repository's locked packages offline. A typo, a field an older pinned release does not know, a pin to an unmerged commit or a moved tag fails the check.

11. **The audit trail is git plus the job's reports.** Who changed the policy, a stage or a pin is in the central repository's history and pull request reviews; who approved, renewed or revoked an exception is in the enrolled repository's `douse-approvals.json` history; which policy a verdict used is in the job's lockdiff JSON report and the `douse run` summary, and which approval in those and in `audit.jsonl`, all kept as job artifacts. Naming the policy in each audit event is proposed.

---

## Consequences

### Positive
- **The change under review cannot weaken its own check:** the policy, the job and the release come from pinned revisions outside the enrolled repository, and its approvals from its base branch. The rehearsal showed a pull request that adds its own approval, one that adds a looser policy file, a pin to an unmerged commit, a moved tag and a tampered release archive all failing.
- **One reviewed commit changes the organization:** a tightening, a stage change or a rollback reaches every pinned repository at its next job, and the scheduled job reaches repositories that are otherwise quiet.
- **Every verdict names its policy:** reports and run summaries carry the policy file's path, commit and SHA-256, so an auditor can match a verdict to a reviewed policy release.
- **Ownership is explicit:** policy owners own the central repository, repository maintainers and their delegated approvers own exceptions, and each role's changes go through a different review.

### Negative / Trade-offs
- **Rehearsed locally, not piloted:** the required primitives (project approvals, `--policy-ref` / `--policy-sha256`, and offline blocklist handling) are on `main` for v1.2.0, but the multi-repository rollout procedures have only been rehearsed in a local sandbox and not yet piloted with a real GitHub organization.
- **Organization-wide enforcement relies on GitHub configuration:** an organization ruleset that requires the workflow, protected branches and tags in the central repository, and code owners. Douse cannot check that any of it is in place, and the rehearsal simulated it with local repositories.
- **No organization-wide exceptions and no layering:** a release that many repositories need must be approved in each, and a repository cannot add stricter rules of its own on top of the organization's.
- **An approval cannot pass the gate it is meant to unblock in `enforce`:** an approval is honored only once it is on the base branch, and the approval's own pull request is checked against the base. When a tightening quarantines a dependency that an enforced repository already has, its maintainers either change the dependency or the policy owner moves the repository back to `warn` until the approval merges.
- **`douse lockdiff` judges only the changed packages:** a tightened capability rule reaches unchanged dependencies through the job's install step and the scheduled job, not through the pull request's lockdiff, and the scheduled offline check covers only the blocklist and lockfile-level rules.
- **The pull request gate and the install can disagree on an empty data directory:** the rehearsal found `esutils@2.0.3` allowed by lockdiff (compared with 2.0.2) and quarantined by the install (compared with 1.1.6); repositories need their shadow-stage findings resolved before `enforce`.
- **Policy fields gate Douse upgrades:** the policy parser rejects unknown fields, so a policy that uses a newer field cannot be pinned in a repository whose pinned Douse release predates it; upgrade the release first.
- **The shadow stages under-report for a strict policy:** an explicit `--profile audit-only` replaces the policy file's profile and resets `quarantine_on_any_added_capability`, `quarantine_brand_new_with_any_cap` and `quarantine_platform_binary_recompile`, keeping the blocklist and `deny_capabilities`. The pull request's lockdiff applies the policy as written, but the install in the `audit` and `warn` stages does not, so a release that only those switches would quarantine is at most an ordinary warning there and first blocks in `enforce`. The rehearsal used a `balanced` policy; a separate check reproduced the effect (rehearsal finding 9). An audit-only mode that keeps the policy file's switches is proposed.
- **Every job starts from an empty data directory:** verdicts are first-use verdicts with no local history, and every tarball is downloaded and inspected in every job. That keeps jobs independent of each other, but costs time, which the rehearsal did not measure at scale; caching the data directory would change verdicts as well as speed and was not rehearsed.
- **The job and the manifest are read at the tip of the central `main`:** a change to the job script reaches every enrolled repository at once, with no canary, so it is tested before it merges.
- **The install reads the change's `.npmrc`:** a scoped registry route there bypasses Douse's proxy for that scope. The pull request's lockdiff still quarantines a lockfile entry resolved from another host, but the job does not check `.npmrc` itself.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| --- | --- |
| **Copy the organization policy into every repository** | Copies drift, and a policy file in the checked repository is controlled by the change under review unless every repository reads it from its base branch; one change to the organization's policy becomes a pull request per repository. |
| **Fetch the policy from a URL at run time** | Douse has no network policy source, a URL's content can change without review, and the job would still need a digest pin; git gives the review trail and the pin for free. |
| **Bake the policy into a custom Douse build or container image** | Couples policy releases to binary releases, so a policy rollback means a rebuild, and the image digest says nothing readable about the policy inside it. |
| **Let each repository pass its own `--policy` next to the organization's today** | Douse reads one policy file and merges nothing, so a repository file would replace the organization's policy. Layering needs tighten-only merge rules, left as a proposal. |
| **Keep organization-wide approvals in the central repository now** | Douse reads `douse-approvals.json` only from the checked repository's git history; honoring another repository's approvals needs its own trusted-revision and expiry rules. Proposed for a later change. |
| **Let each repository choose its stage with `--profile` in its own workflow** | The repository, and so the change under review, would decide how strictly it is checked, and a move to `enforce` would not be reviewed by the policy owners. The stage lives in the central manifest instead, and the job derives the profile from it. |
