# Douse pilot kit

This kit is for piloting Douse on existing npm projects and their GitHub Actions workflows with consenting maintainers, and for measuring whether a team can introduce and remove Douse without disrupting the install, review and CI work it already does ([#96](https://github.com/akhilkinnera01/douse/issues/96)).

**Status:** no pilot with outside maintainers has run yet. The kit was rehearsed in a sandbox on two public projects and a local stub registry; the results are in [REHEARSAL.md](REHEARSAL.md). A rehearsal is not a pilot: no team, real workflow or real credential was involved.

## Contents

| File | What it is for |
|---|---|
| [RUN_SHEET.md](RUN_SHEET.md) | Step-by-step `v1.2.2` operator run sheet: candidate shortlist criteria, apples-to-apples `npm` vs. Douse commands, `#161` first-use quarantine accounting, and approval handoff |
| [PROTOCOL.md](PROTOCOL.md) | How to run a pilot: project selection, consent, the npm baseline, introducing and removing Douse, triage and approval handoff, CI, what counts as disruption, reporting |
| [CI_CHECKLIST.md](CI_CHECKLIST.md) | GitHub Actions checklist (setup, caching the data directory, approvals, credential routing for scoped registries) and an example workflow |
| [templates/participant-information.md](templates/participant-information.md) | Information and consent sheet for maintainers |
| [templates/triage-log.md](templates/triage-log.md) | Triage and approval handoff log for two contributors |
| [templates/outcome.md](templates/outcome.md) | Anonymized outcome for one project |
| [templates/defect-issue.md](templates/defect-issue.md) | Issue text for a defect found in a pilot |
| [REHEARSAL.md](REHEARSAL.md) | What the sandbox rehearsal measured, with every number's source |
| [`scripts/pilot/pilot.mjs`](../../scripts/pilot/pilot.mjs) | Measurement script: npm baseline and Douse installs, lockfile and residue checks, redacted JSON records |
| [`scripts/pilot/stub-registry.mjs`](../../scripts/pilot/stub-registry.mjs) | A one-scope registry that requires a bearer token, for rehearsals and for reproducing defects without real credentials |
| [`bench/results/pilot_rehearsal/`](../../bench/results/pilot_rehearsal/) | The rehearsal's redacted records |

## Quick start

The script needs Node.js 20 or later (tested with Node.js 22), git, npm (or pnpm) and a Douse binary. It has no dependencies and runs none of the measured project's code.

```bash
node scripts/pilot/pilot.mjs help
node scripts/pilot/pilot.mjs measure --repo ~/src/project --label app-a --repeat 3 \
  --add "npm install --save-exact <a dependency the team would really add>" --out app-a.json
node scripts/pilot/pilot.mjs check app-a.json
```

`measure` writes one JSON record: per phase, the install time, whether the result is usable, npm's requests by origin, Douse's decisions, lockfile and working tree changes, and what is left behind (section 7 of the protocol). `step` times one command, such as a contributor's first blocked install, with the same redaction. `residue` scans a project, an npm cache or a data directory for loopback URLs left by Douse. `compare-lockfiles` counts the per-entry differences between two lockfiles. `redact` filters text, such as a CI log, through the same redaction, and `check` refuses a record that still holds a secret.

The script exits `0` on success, `2` on a usage or measurement error, and `3` when it refuses to write a record because a secret, token-shaped string, credential or home directory path survived redaction.

## Rehearsing with the stub registry

```bash
PILOT_STUB_TOKEN=pilot-fake-token-1234567890 node scripts/pilot/stub-registry.mjs --port 47901
```

It prints its URL and serves `@pilot-fixture/greeting` in three versions (1.0.0, 1.0.1 with a changed string, 1.1.0 with an added install script) to requests that carry `Authorization: Bearer <token>`. The token is fake; the measurement must not let it reach a record, which is what `--secret-env PILOT_STUB_TOKEN` checks.

## Tests

`go test ./scripts/pilot` checks the redaction (including the refusal to write a record with a surviving secret), the lockfile comparison, the residue scan, the stub registry, option validation, and complete measurements through `douse run` and `douse start` with the stub registry. The measurements build Douse from the checkout and need node, npm and git; `go test -short` skips them.

## `v1.2.2` capabilities the kit accounts for

The kit targets **`v1.2.2` (Analyzer 26)** and accounts for all capabilities shipped since `v1.2.0`: project approvals (`#91`, `douse-approvals.json`), verified install/uninstall scripts (`#92`) and npm distribution (`@akhilkinnera/douse@1.2.2` with SLSA provenance), repeat-install coverage reporting (`#93`, `--require-full-coverage`), pnpm lockfile review (`#94`), per-run empty npm caches, `npm-shrinkwrap.json` precedence, fail-closed OSV options (`--osv-fail-mode closed`), private/unknown OSV origin filtering (`--osv-include-private=false`), custom `--data-dir` approval hints (`#163`), and `douse seed` baseline clarification (`#162`). See section 15 of [PROTOCOL.md](PROTOCOL.md) and [RUN_SHEET.md](RUN_SHEET.md).
