# Douse pilot: triage and approval handoff log

One file per project. Add one row each time Douse blocks (exit `1`), refuses (exit `2`) or warns during the pilot, on a workstation or in CI. Time with a clock, not from memory, and keep machine time (how long a command ran) apart from decision time (how long a person spent reading and deciding). Section 9 of [PROTOCOL.md](../PROTOCOL.md) explains the handoff exercise.

Write public packages by name and version. Write a private package as `@<scope-N>/<package-N>`, with the same number for the same scope throughout the pilot, and never paste output that contains a token or a private registry address.

- **Project label:** __________
- **Douse version (`douse version`):** __________
- **Approval sharing:** `main` (`douse approve` per data directory) / `fix/project-approvals` (#91, `douse-approvals.json`)
- **Profile:** `balanced` / `audit-only` / `strict`

## Events

| # | Date | Who (A, B, CI) | Exit and kind (block, refusal, warn) | Package and version | Review ID | What Douse reported (added capabilities, baseline version) | Machine time of the failing command | Decision time | Decision | Evidence read | Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | | | | | | | | | | | |

**Decision** is one of: approve the exact version; upgrade or downgrade to another version; replace or remove the dependency; leave it blocked; accept a warning; report a false positive (also fill a [defect issue](defect-issue.md)).

**Evidence read** lists what the decision rested on: `douse explain` output, the package's diff or changelog, its source, an advisory, a colleague.

Record each failing command with the measurement script when you can, so that machine time and request counts are measured the same way for everyone:

```bash
node scripts/pilot/pilot.mjs step --label a-first-attempt --out a-first-attempt.json -- douse run -- npm ci
```

## Handoff exercise

Run once per project, with the first real block (or, if nothing blocks in week 1, with the first warning). Contributor B starts from a fresh clone and an empty Douse data directory (`--data-dir` pointing at a new directory).

| Step | Contributor | What happened | Machine time | Person time |
|---|---|---|---|---|
| First attempt blocked | A | | | |
| Read `douse explain --last` and decided | A | | | |
| Recorded the decision (`douse approve`, or `douse approvals add` and a pull request with #91) | A | | | |
| Decision reviewed and merged (#91 only) | reviewer | | | |
| First attempt from a fresh clone | B | | | |
| Anything B had to do before a usable install (for example a second `douse approve`) | B | | | |
| Usable install | B | | | |

- **Total time from A's first blocked install to B's usable install:** __________
- **What B had to ask A that the repository, Douse's output and the approval record did not say:** __________
- **Did the handoff succeed (B reached a usable install without help from outside the repository and Douse's output)?** yes / no

## Rehearsal reference

The rehearsal ran this exercise on a public project with `douse approve` on `main` and with `douse approvals add` on the #91 branch; the machine times are in [REHEARSAL.md](../REHEARSAL.md). It had no people in it, so it has no decision or person times.
