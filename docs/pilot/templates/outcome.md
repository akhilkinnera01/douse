# Douse pilot outcome: `<label>`

One outcome per project, written by the coordinator from the participant's records, triage log, CI checklist and exit interview, and read by the project's maintainers before it is published. Use the label, never the project's name, unless the maintainers asked to be named. Give numbers as medians with the range in brackets, and say how many trials or runs each comes from.

## Project

| | |
|---|---|
| Kind | single-package application / workspace (`<n>` workspaces) / other |
| Size | `<n>` packages in the lockfile |
| Package manager | npm `<version>` / pnpm `<version>`, Node.js `<version>` |
| Registries | public only / public plus `<n>` private scopes (`<host-1>`) / private default registry |
| CI | GitHub Actions, `<n>` jobs install dependencies / none |
| Douse | `<version>` (e.g. `v1.2.2`, Analyzer 26), binary SHA-256 `<first 12 hex digits>` |
| How Douse was introduced | shadow mode first / evaluate and triage / with seeded baselines (section 8 of the protocol) |
| Pilot period | weeks `<n>` to `<n>` of `<year>` |

## Results

| Measure | npm baseline | Douse | Notes |
|---|---|---|---|
| Time to first usable install, machine time (`douse-cold`) | | | |
| Time to first usable install, including triage | n/a | | from the triage log |
| Warm-cache install (`*-warm`) | | | Douse requests on the warm run: |
| CI-shaped install (`douse-ci`, data directory only) | | | |
| Adding a dependency (`*-add`) | | | |
| Lockfile difference, Douse add versus npm add | n/a | | for example "1 entry without `resolved`" |
| Later plain install changes the lockfile again (`add-churn`) | n/a | yes / no | |
| Fresh clone without Douse installs the change (`add-ci`) | n/a | yes / no | |
| Clean working tree after each install | yes / no | yes / no | |
| Triage events | n/a | `<n>` blocks, `<n>` refusals, `<n>` warnings | |
| First-use quarantines on long-used packages (#161) | n/a | `<n>` / `<total lockfile packages>` (`<pct>%`) | breakdown below |
| Median decision time per event | n/a | | |
| Approval handoff to contributor B | n/a | succeeded / failed, total `<time>` | how the decision reached B |
| CI job duration (install step) | | | `<n>` runs each |
| Residue after removal | n/a | lockfile `<n>`, `.npmrc` `<n>`, npm cache entries `<n>` | |
| Plain install from a fresh clone after removal | n/a | succeeded / failed | |

## Disruption

| Code | Observed | Severity (blocking, costly, cosmetic) | What happened | Defect |
|---|---|---|---|---|
| D1 Install failure for a reason other than a security decision | yes / no | | | |
| D2 Benign dependency blocked, costly to resolve | yes / no | | | |
| D3 Lockfile changes plain npm would not make, or churn | yes / no | | | |
| D4 Fresh clone fails or leaves a dirty tree | yes / no | | | |
| D5 Warm install over the threshold | yes / no | | | |
| D6 CI changes beyond the recipe, or a secret handled in a new place | yes / no | | | |
| D7 Residue after removal that affects installs | yes / no | | | |
| D8 Contributor B needed help outside the repository and Douse's output | yes / no | | | |

## First-use quarantines on long-used packages (#161)

Summarize every cold first-use block (`balanced`, empty data directory) on packages the project had already been using before the pilot:

| Package and version | Predecessor baseline | Rule and `file:line` | Resolution (`project-approval`, `false-positive`, `upgrade`, `real-finding`) | Decision time | Defect issue |
|---|---|---|---|---|---|
| | | | | | |

- **First-use quarantine rate:** `<n>` / `<total packages>` (`<pct>%`)
- **Confirmed false positives on first use:** `<n>`
- **Median time to resolve one first-use block:** `<minutes>`

## CI and credentials

Summarize the [CI checklist](../CI_CHECKLIST.md): what changed in the workflows, how long it took, and every item that needed more than the checklist said. Name secrets by role ("the registry read token"), never by value or full variable name if that identifies the project.

## What the team said

Three to five sentences from the exit interview, paraphrased, without names.

## Decision after the pilot

Did the team keep Douse, and in which form (workstations only, CI in shadow mode, CI enforcing)? Why?

## Defects

| Issue | Title | Severity | Status |
|---|---|---|---|
| | | | |

## Before publishing

- [ ] Every record passed `node scripts/pilot/pilot.mjs check`.
- [ ] Nothing above names the project, a person, a private scope, a private host or a secret.
- [ ] The maintainers read this text and agreed to publish it on `<date>`.
