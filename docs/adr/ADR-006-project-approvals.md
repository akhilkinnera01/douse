# ADR-006: Project Approvals Honored Only from a Trusted Git Revision (`douse-approvals.json`)

- **Status:** Accepted
- **Date:** 2026-12-14
- **Component:** `internal/approvals`, `internal/policy`, `internal/proxy`, `internal/lockdiff`, `cmd/douse`

---

## Context

`douse approve` records a SHA-512 approval in the workstation's own ledger (`approvals.json` in the data directory). That approval lets one workstation install the exact tarball that was reviewed, and nothing carries it further: another developer, a fresh CI runner and `douse lockdiff` in a pull request, which reads no ledger at all, quarantine the same tarball again. Teams end up approving the same release over and over, or turning guardrails down.

Sharing approvals raises a trust problem that the local ledger never had. If Douse honored an approvals file from the working tree, any dependency pull request could add the approval for the very release it introduces, and the check meant to stop it would pass. A shared approval must also stay bound to the exact bytes that were reviewed, expire, be revocable through the same review, and leave alone the decisions that do not depend on a review: the policy blocklist, OSV malware advisories and lockfile integrity findings.

---

## Decision

1. **A checked-in, reviewable file.** Project approvals live in `douse-approvals.json` at the repository root (`schema_version` 1). Each entry names a package, an exact version, the lowercase hex SHA-512 of the reviewed tarball, a reason, who approved it, when, a required expiry and an optional reference. `douse approvals add|list|revoke` validates the file and writes it sorted by package and version with fixed formatting, so that the same approvals always give the same bytes and a diff shows exactly what changed. Parsing is strict (exact keys given once, no `\u` escapes, no control or format characters, no duplicate releases, at most 4 MiB), so what a reviewer reads is what Douse applies, and a malformed file in the trusted revision stops the check instead of being ignored.
2. **Honored only from a trusted git revision.** Douse reads the file from a revision's git tree (`git ls-tree` and `git cat-file`), never from the working tree. `douse lockdiff --base <ref>` trusts the base ref unless `--approvals-ref` names another revision; `douse run` and `douse start` trust only the revision that `--approvals-ref` names, read once at startup. The copy in the working tree or at `--head` is read too, but only to report its entries that the trusted revision does not hold field for field: they appear in decision reasons, terminal summaries and the pull request comment as not honored until they are on the trusted revision. A change therefore cannot approve its own dependencies, nor extend or renew an approval.
3. **One resolver for the proxy and lockdiff.** `internal/approvals` decides which approval covers a release, for both paths: a local ledger approval that covers the tarball first, exactly as before, then a project approval. An approval covers a release only for the same package, version and SHA-512, before it expires.
4. **Advisory and integrity decisions stay independent.** The policy engine refuses a blocklist match or an OSV `MAL-*` advisory before it looks at any approval, so no approval lifts them. An approval of another digest never matches and an expired one is not honored; the policy then decides as if there were no approval, and a warned or quarantined release names the approval and why it does not apply. In lockdiff an approval lifts the install script that the approved tarball adds, but never an integrity mutation, a missing integrity hash or a non-registry source, which are findings about the lockfile rather than the reviewed tarball. A quarantine that a covering project approval does not lift says so.
5. **The source is always visible.** A release that a project approval allows carries `approval_source` (as `douse-approvals.json at origin/main (<commit>)`) in its reason, audit event, durable decision, `douse explain` output and lockdiff JSON, so reviewers can tell project approvals from local ones and find the commit that approved the release.
6. **Revocation goes through the same review.** `douse approvals revoke` removes the entry, and checks stop honoring it once the change is on the trusted revision. `douse revoke` still edits only the local ledger, and says so when a project approval keeps allowing the release.

---

## Consequences

### Positive
- **One review for the whole team:** A release reviewed once is allowed on every workstation and CI job that reads the trusted revision, including a clean workstation with an empty data directory.
- **No self-approval:** A dependency pull request that also edits the approvals file gains nothing until the approval is merged on its own, and reviewers see the pending approval in the lockfile review comment.
- **Same decision everywhere:** The proxy and lockdiff resolve approvals through the same code and reach the same decision and reason for the same tarball, which end-to-end tests check through `douse run` and `douse lockdiff`.
- **Local workflow unchanged:** `douse approve`, `douse revoke` and the local ledger behave as before, and no project approval is read unless a check names a trusted revision (lockdiff's `--base` by default).

### Negative / Trade-offs
- **Review is the control:** Douse cannot tell a careful review from a rubber stamp, and `approved_by` is self-asserted text. Teams should require code-owner review of `douse-approvals.json` and of their CI workflows, since a `pull_request` workflow runs the workflow file of the pull request itself.
- **Two steps:** Approving a release takes a change of its own, merged before the dependency change passes, or a re-run of the dependency check once the approval lands.
- **Startup snapshot:** `douse start` and `douse run` read approvals once at startup, so a long-running proxy needs a restart to pick up an approval or a revocation.
- **No signatures:** Entries are not signed. Trust comes from the git revision and the review around it.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| --- | --- |
| **Read the approvals file from the working tree** | Any pull request could approve the dependencies it introduces, defeating the check it is meant to pass. |
| **Share the local ledger by copying `approvals.json`** | No review, no required reason or expiry, and nothing ties a copied ledger to a reviewed revision. |
| **Let an approval lift malware advisories or lockfile integrity findings** | An advisory or a changed lockfile is new information that the review could not have seen; an approval covers only the reviewed tarball. |
| **Signed approvals (SSH signatures, Sigstore)** | Verifying SSH signatures needs `golang.org/x/crypto`, against Douse's zero-dependency rule, Sigstore needs external services, and the list of trusted signers would itself need the protection the approvals file already has from git review. Left as future work. |
| **Approvals without expiry** | Stale approvals pile up unseen; a required `expires_at` (90 days by default) brings every approval back for review. |
