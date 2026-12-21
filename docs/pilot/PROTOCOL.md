# Pilot protocol: introducing and removing Douse on existing projects

This protocol describes how to pilot Douse with the maintainers of existing npm projects and their GitHub Actions workflows, and how to decide whether Douse disrupted the install, review and CI work those teams already do. It was written for issue #96.

**Status:** no pilot with outside maintainers has run yet. The kit was rehearsed in a sandbox on public projects and a local stub registry; see [REHEARSAL.md](REHEARSAL.md). A rehearsal is not a pilot: nobody's real workflow was involved.

## 1. Questions the pilot answers

1. How long does it take a team to reach its first usable install through Douse, including the time spent on anything Douse blocks?
2. Does Douse change lockfiles, clean checkouts, or warm-cache installs in ways that plain npm would not?
3. How long does triage take, and can a second contributor reuse the first contributor's decision?
4. What does a GitHub Actions workflow need to change, and does credential routing for an authenticated scoped registry work without exposing secrets?
5. Can the team remove Douse and get back exactly the workflow it had, with nothing left behind?

Every number is compared with an ordinary npm baseline measured on the same machine, from the same commit, in the same session.

## 2. Project selection

Aim for three to five projects, with at least one of each:

| Kind | Why | Notes |
|---|---|---|
| Single-package application with a committed `package-lock.json` or `npm-shrinkwrap.json` | The common case | |
| Workspace (npm workspaces, or pnpm workspaces with `pnpm-lock.yaml` v9) | Hoisting, workspace links, several importers | `v1.2.2` reviews `npm-shrinkwrap.json`, `package-lock.json`, and `pnpm-lock.yaml` (`lockfileVersion: '9.0'`) |
| Project that installs at least one scope from an authenticated registry (GitHub Packages, Artifactory, Verdaccio or similar) | Credential routing | Only where the team already has one; never create accounts for the pilot |
| Project whose GitHub Actions workflows install dependencies | CI introduction and caching | Can overlap with the rows above |

A project qualifies when:

- its maintainers consent in writing (see [templates/participant-information.md](templates/participant-information.md)) and at least two contributors will take part;
- it commits a lockfile and installs with `npm ci` (or `pnpm install --frozen-lockfile`) today;
- it had commits in the last 90 days, so dependency changes are likely during the pilot;
- its install does not depend on running lifecycle scripts for the pilot's measurements, or the team accepts measuring with scripts disabled (Douse disables them by default and the kit measures both sides with scripts off).

Exclude a project, or the affected part of it, when:

- an install would build a git dependency (npm can install a git dependency's development dependencies and run its `prepare` script to build it), because the kit must not run third-party code;
- installs need credentials the participants cannot route through their own machines without sharing them;
- the maintainers would have to change branch protection, organization settings or secrets management just for the pilot.

Record for each project only what the outcome template asks: size (packages, workspaces), package manager, registry setup, whether CI installs dependencies. Never record the project's name in published material unless the maintainers ask for it.

## 3. Consent and what is shared

Before any measurement, a maintainer with authority over the project signs the participant information sheet. It states, and the pilot keeps to, the following:

- **Collected:** redacted records written by `scripts/pilot/pilot.mjs` (timings, request counts, exit codes, lockfile change counts, Douse decisions on public packages, residue counts), the triage log, the CI checklist, and short answers in the exit interview.
- **Never collected:** tokens, passwords, `.npmrc` contents, registry URLs of private registries, private package or scope names, source code, user names, home directories, host names, IP addresses, or raw logs.
- **How redaction works:** the script replaces the values of environment variables whose names suggest a secret (names containing `TOKEN`, `SECRET`, `PASSW`, `_AUTH`, `AUTH_`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `CREDENTIAL`, `COOKIE` or `SESSION`, plus any `--secret-env` you name), every credential value in the project and user `.npmrc` files, token-shaped strings (npm, GitHub, GitLab, Slack, AWS access keys and JWTs), bearer, basic and token authorization values, URL user information, query strings, the home directory and other user directories, temporary and work paths, the user and host name, private registry hosts (as `<host-N>`; loopback addresses and well-known hosts such as `npm.pkg.github.com` are kept) and private scopes (as `@<scope-N>`). It refuses to write a record (exit status 3) that still contains a known secret, a token-shaped string, an authorization value, URL credentials, an npm auth setting, a home or user directory path, or the user or host name.
- **Participant review:** the participant runs `node scripts/pilot/pilot.mjs check <record>` and reads each record before sending it. Nothing is sent automatically.
- **Publication:** outcomes are published anonymized, per project, with a neutral label (for example `workspace-b`). Participants see the text before it is published and may withdraw a project until then.
- **Retention:** raw records stay with the participant. The coordinator keeps only the records the participant sent, and deletes them when the outcome is published, unless the participant agrees to publish them.

## 4. Roles

- **Coordinator:** the Douse side. Prepares the kit, answers questions, receives redacted records, writes outcomes, files defects. The coordinator never runs commands on participants' machines or CI and never asks for credentials.
- **Contributor A and contributor B:** two people on the participating team who install dependencies, triage what Douse blocks and change CI. Their names are not recorded.

## 5. Timeline

| Week | Step |
|---|---|
| 0 | Consent, project selection, kit check (section 6), baseline and first-use measurements (sections 7 and 8) |
| 1 to 2 | Daily use through Douse; every block goes into the triage log (section 9) |
| 2 | CI introduction on a branch, then on the default branch if the team agrees (section 10) |
| 3 | Removal and residue check (section 11), exit interview, outcome draft |

A team may stop at any point; a stop is an outcome, not a failure of the pilot.

## 6. Preparing the machine

1. Install a pinned Douse release (`v1.2.2` recommended; see [RUN_SHEET.md](RUN_SHEET.md#2-pinned-v122-machine-setup-contributors-a-and-b) and [INSTALL.md](../INSTALL.md) for the verified `install.sh` / `install.ps1` scripts or `@akhilkinnera/douse@1.2.2` on npm). Record `douse version`; every record also stores the SHA-256 of the binary it measured.
2. Run `douse doctor` and keep its output to yourself; the pilot only needs to know whether it reported a problem.
3. Have Node.js 20 or later (the kit was tested with Node.js 22), git, and the package manager version the project uses. The kit needs nothing else.
4. Check that the kit works: `node scripts/pilot/pilot.mjs help`.

## 7. The measurement

`scripts/pilot/pilot.mjs measure` runs the npm baseline and the Douse installs from fresh clones of one commit, alternating within each trial so that network and machine conditions are shared. It writes one JSON record. Run it from a checkout of the Douse repository (or a copy of `scripts/pilot/`), pointing `--repo` at the project:

```bash
node scripts/pilot/pilot.mjs measure \
  --repo ~/src/project --label app-a --repeat 3 \
  --add "npm install --save-exact <a dependency the team would really add>" \
  --out app-a-first-use.json
```

Use `--douse-arg=<flag>` to pass flags to `douse run` (for example `--douse-arg=--profile=audit-only`, or `--douse-arg=--approvals-ref=origin/main`), `--data-dir` to measure with an existing Douse data directory, and `--seed` to seed the measured lockfile first (section 8). `--douse-mode start` measures a persistent `douse start` endpoint instead of `douse run`, and `--start-scope` with `--start-upstream` and `--start-auth-env` routes one authenticated scope through `douse start` (section 10.2). Install scripts are off for both sides unless you pass `--scripts run`; npm's audit and fund requests are off for both sides unless you pass `--npm-defaults`. Do not pass `--record-commit` for a pilot unless the maintainers agree to be named: a commit hash identifies the project.

Each trial runs these phases, each from a fresh clone unless noted:

| Phase | npm cache | Douse data directory | Command |
|---|---|---|---|
| `baseline-cold` | empty | none | install (`npm ci` by default) |
| `baseline-warm` | from `baseline-cold` | none | install |
| `douse-cold` | empty | empty, or `--data-dir` | install through Douse |
| `douse-warm` | from `douse-cold` | from `douse-cold` | install through Douse |
| `douse-ci` | empty | kept (a CI job that restores only the Douse data directory) | install through Douse |
| `baseline-add` | baseline cache | none | `--add` command |
| `douse-add` | Douse cache | kept | `--add` command through Douse |
| `add-churn` | baseline cache | none, Douse stopped | plain install in the `douse-add` clone |
| `add-ci` | empty | none, Douse stopped | fresh clone with the `douse-add` change committed, then a plain install: what a teammate or a CI job without Douse gets |
| `remove` | Douse cache | none, Douse stopped | plain install in the `douse-warm` clone, then a residue scan |

What each record holds, per phase:

- **Time:** `install_ms`, the wall-clock time of the install command. Under Douse it includes Douse's startup, configuration probe, lockfile normalization and coverage audit.
- **Usable:** `usable.ok` is true when the install exited 0, `npm ls` (or `pnpm ls`) exited 0, every direct dependency is present, and the optional `--check` command passed. No project code runs unless you pass `--check`.
- **Requests:** npm's own request log, counted by origin (`public` for the public registry, `douse` for Douse's loopback address, `other` for any other host, such as a private registry), status and cache use, including tarballs npm took from its cache; Douse's request, decision and quarantine counts.
- **Lockfile:** whether the lockfile changed, a per-entry count of what changed (added, removed, version, integrity, `resolved`), where changed entries resolve from (`public`, `other`, `loopback` for a loopback address that is not a configured registry, or `none` for an entry without `resolved`), the difference between the Douse and baseline add, and whether a later plain install changed it again (`churn_after_douse_add`). `add-ci` is compared with the lockfile `douse-add` wrote.
- **Seed:** with `--seed`, the first Douse phase of each trial records `douse seed`'s exit status, time and counts (`seed`).
- **Scope endpoint:** in run mode with `--start-scope`, the requests that reached the scope-only `douse start` (`douse_scope_requests`) and what it decided (`douse_audit`).
- **Clean checkout:** whether the working tree is clean after the install (`worktree`).
- **Residue:** loopback URLs left in `package-lock.json`, `node_modules/.package-lock.json` and `.npmrc`, and npm cache index entries keyed to a loopback URL.

The summary gives medians per phase, Douse-to-baseline ratios over successful installs only (a blocked install stops early and says nothing about speed), the median `douse seed` time when seeding, the first Douse phase that produced a usable install in each trial, and every package version Douse quarantined. The record also stores the Douse version and the SHA-256 of its binary, the Node.js and npm versions, the operating system, the CPU model and count, and the memory size.

Use `node scripts/pilot/pilot.mjs step --label <name> --out <file> -- <command>` to time a single command, such as a contributor's first attempt or an approval, with the same redaction.

## 8. Introducing Douse locally

Measure first (section 7), then introduce Douse for daily use. Three ways to start are in scope. A pilot records which one the team chose, and why:

**A. Shadow mode first (`--profile audit-only`).** Douse evaluates every package but turns its capability quarantines into warnings, so installs keep working while the team sees what the default `balanced` profile would block. Blocklist matches and OSV malware advisories still block. Measure it with `--douse-arg=--profile=audit-only`.

```bash
douse run --profile audit-only -- npm ci
```

**B. Evaluate and triage (`balanced`, the default).** Douse evaluates each package the first time it sees it, against an earlier release of the same package, and anything it quarantines must be triaged (section 9) before the install succeeds. This happens on the first install even for packages the project has used for a long time: the rehearsal hit one quarantine in a 172-package application and four in a 384-package workspace. Record every such first-use quarantine on a long-used package (selected predecessor baseline, rule + `file:line`, decision time, and resolution) in [templates/triage-log.md](templates/triage-log.md) so the first-use false-positive rate is measured for [#161](https://github.com/akhilkinnera01/douse/issues/161).

```bash
douse run -- npm ci
```

**C. Seed reviewed baselines (`douse seed`), together with A or B.** `douse seed` records each version in a lockfile you trust as a trusted baseline (trust on first use). When Douse later evaluates a newer version of one of those packages, a seeded version can serve as its baseline, so an upgrade is compared with what the team already runs rather than with an older release. Seeding does **not** admit the seeded versions themselves: the first install still evaluates them. In the rehearsal, seeding 169 lockfile entries left the first install's result unchanged. Seed only from a lockfile that was already reviewed, such as the default branch's:

```bash
git fetch origin
git show origin/main:package-lock.json > "${TMPDIR:-/tmp}/base-package-lock.json"
douse seed --lockfile "${TMPDIR:-/tmp}/base-package-lock.json"
```

`douse seed` never overrides a quarantined or revoked record or a known malware advisory. It reads `package-lock.json` and `npm-shrinkwrap.json`, not `pnpm-lock.yaml`. Measure it with `pilot.mjs measure --seed`.

What introduction changes on a machine with `douse run`: Douse's data directory (`~/.douse` by default: content-addressed tarballs, decisions, approvals and the audit log). Nothing in the repository changes unless a dependency is added through Douse: entries that Douse resolved lose their `resolved` field (see [CLI.md](../CLI.md#douse-run)), and npm installs them from the default registry without Douse (the `add-ci` phase checks this). Each `douse run` gives npm and npx an empty temporary cache under `<data-dir>/npm-cache/` that is deleted on exit, so user `~/.npm` cache entries are neither read nor polluted.

What introduction changes with `douse start` as the registry: the npm configuration that points at it (an `.npmrc` line or `NPM_CONFIG_REGISTRY`), and the lockfile entries added or updated while it is in use. By default those entries record Douse's own address. A loopback address in a committed lockfile breaks installs for anyone without the same endpoint (in the rehearsal, a fresh clone without Douse could not install a dependency added through `douse start`). With the public registry as the upstream, start Douse with `--public-base-url https://registry.npmjs.org`: entries then keep the public registry's URLs, and npm still fetches through Douse because its default `replace-registry-host=npmjs` sends registry.npmjs.org URLs to the configured registry. Check that `npm config get replace-registry-host` prints `npmjs`. The rehearsal measured this setup (see [REHEARSAL.md](REHEARSAL.md)); it is not yet described in the Douse documentation, so the maintainer of Douse should confirm it before a pilot relies on it. A scope-only endpoint has no such option (section 10.2).

## 9. Triage and approval handoff

Every time Douse blocks, warns or refuses during the pilot, the contributor fills one row of [templates/triage-log.md](templates/triage-log.md). Time with a clock, not from memory, and record decision time separately from machine time.

The handoff exercise, once per project with a real block or, if none happens in week 1, with the first warning:

1. Contributor A hits the block (record it: `pilot.mjs step --label a-first-attempt -- douse run -- npm ci`), reads `douse explain --last` (passing `--data-dir` if a custom store was used; `v1.2.2` includes the store flag in approval hints automatically), decides, and records the decision.
2. **Project approvals (recommended, shipped in `v1.2.0`+):** A runs `douse approvals add <package>@<version> --sha512 <digest> --reason "..." --ttl 90d` on a branch, opens a pull request for `douse-approvals.json`, and it is reviewed and merged like code. B installs with `douse run --approvals-ref origin/main -- npm ci` and an empty data directory.
3. **Local-only fallback (when the team prefers not to add `douse-approvals.json` yet):** A runs `douse approve <package>@<version> --sha512 <digest> --reason "..."`, passes the review ID and SHA-512 to B, and B runs the same `douse approve` after reading the evidence.
4. Contributor B records, from a fresh clone and an empty Douse data directory, the time until a usable install and whether anything had to be explained outside the repository.

The handoff succeeds when B reaches a usable install without asking A anything that the repository, the Douse output and the approval record did not already say.

## 10. Introducing Douse in GitHub Actions

Change CI on a branch first, and follow [CI_CHECKLIST.md](CI_CHECKLIST.md). Record every item, the minutes it took and anything that needed a secret to be handled differently. The checklist covers installing a pinned Douse, wrapping installs, caching the data directory, where approvals come from, and routing an authenticated scope.

### 10.1 The first CI runs

A CI job starts with an empty Douse data directory unless it restores one, so its first install evaluates every package, and with the default `balanced` profile it stops at the same first-use quarantines the contributors met locally. A job honors only the approvals it can read:

- **Project approvals (recommended):** approvals merged into `douse-approvals.json`, read from the trusted base branch with `--approvals-ref "origin/${GITHUB_BASE_REF:-main}"` (requires `fetch-depth: 0`).
- **Workflow-inline fallback:** `douse approve <package>@<version> --sha512 <digest> --reason "..." --data-dir "$RUNNER_TEMP/douse"` in a workflow step before the install so the approval is reviewed with the workflow file. A local `douse approve` on a contributor's machine does not reach CI.

Until the team has triaged what Douse reports, run CI in shadow mode (`--profile audit-only`) and switch to `balanced` in a reviewed change once the approvals the job needs are in place. Record how many runs and days shadow mode lasted.

Caching the data directory is what keeps CI fast: in the rehearsal, an install with the data directory restored and npm's cache empty (`douse-ci`) took as long as plain `npm ci` with a cold cache, while an install with an empty data directory (`douse-cold`) took 2.7 times as long in the application and 1.7 times as long in the workspace (see [REHEARSAL.md](REHEARSAL.md)). A data directory saved during shadow mode does not carry its warnings into `balanced`: Douse never records a warning as a trusted baseline. Save the cache only from pushes to the default branch, so that a pull request never writes decisions that the default branch then reads.

### 10.2 Authenticated scoped registries

A project that installs one scope from its own registry can use Douse in three ways. Record which one the team uses and what Douse inspected:

| Setup | Public packages | Private scope on `npm ci` | Private scope when a version is added or updated | `resolved` of an added private version |
|---|---|---|---|---|
| `douse run` only | inspected | fetched directly, not inspected | fetched directly, not inspected | the private registry's URL, as with plain npm |
| `douse run`, plus a scope-only `douse start` in front of the private registry, with `@scope:registry` pointing at it | inspected | fetched directly from the lockfile's URL, not inspected | inspected, with the token forwarded upstream | Douse's loopback address |
| `douse start` as the default registry, in front of a registry that serves both public and private packages | inspected | not rehearsed | inspected | Douse's address, unless `--public-base-url` is set; not rehearsed |

npm's `replace-registry-host` rewrites lockfile URLs to the default registry only, never to a scope's registry (the rehearsal confirmed this for `always`: npm asked the public registry for the private tarball and failed). So with a scope-only endpoint, Douse inspects private versions when they enter the lockfile, not on every `npm ci`, and the entries it adds record its loopback address. Anyone without the same endpoint, including a CI job, then fails to install them: in the rehearsal, `npm ci` in a fresh clone gave up after 70 seconds of connection retries. Until Douse keeps those entries portable, remove the `resolved` field from every entry that points at a loopback address before committing; npm then fetches those versions from the scope's configured registry, as it does for the public entries `douse run` leaves without `resolved`. Count each time this was needed as disruption D3. `pilot.mjs residue --project .` finds such entries.

Do not point `--public-base-url` at the private registry to avoid the rewrite: the lockfile then keeps the private registry's URL, but npm downloads the tarball from that URL directly, so Douse sees only the metadata. In the rehearsal, a release that added an install script was added that way without a quarantine, while the same release through the endpoint without that option was quarantined.

Measure the second setup with:

```bash
node scripts/pilot/pilot.mjs measure --repo ~/src/project --label scoped-a \
  --start-scope @your-scope --start-upstream https://registry.example.test/ \
  --start-auth-env NODE_AUTH_TOKEN --start-arg=--allow-private-upstream \
  --secret-env NODE_AUTH_TOKEN --add "npm install @your-scope/package@<new version>" \
  --repeat 3 --out scoped-a.json
```

`--allow-private-upstream` is needed only when the registry is on a private network address. The script never reads the token: it tells npm to send `${NODE_AUTH_TOKEN}` to the Douse endpoint, and `douse start` forwards it upstream. The record holds the scope as `@<scope-1>` and the host as `<host-1>`.

## 11. Removing Douse

Removal must give the team back exactly the workflow it had. Do it on one machine and in CI, and record each step's result in the outcome:

1. Stop wrapping installs: remove `douse run --` from scripts, aliases and workflows; stop `douse start` and remove the registry, scope and token lines that point at it from `.npmrc` files and environment variables.
2. Remove project files Douse added, if any: `douse-approvals.json` and its CODEOWNERS line, workflow steps, and cache steps.
3. Check the lockfile: `node scripts/pilot/pilot.mjs residue --project .` must report no loopback URLs. Entries without `resolved` (added through `douse run`) are valid lockfile entries for npm and need no change.
4. Check the npm cache: `node scripts/pilot/pilot.mjs residue --npm-cache "$(npm config get cache)"` counts index entries keyed to a loopback URL. They are harmless to npm, which never asks for those keys again, and `npm cache clean --force` removes them; record the count.
5. Install from a fresh clone with plain npm and a cold cache: `npm ci` must succeed and leave the working tree clean.
6. Uninstall the binary (`install.sh --uninstall`, `install.ps1 -Uninstall`, or `npm uninstall -g @akhilkinnera/douse`) and decide whether to keep the data directory. It holds the audit log the team may want to keep; delete it with `rm -rf ~/.douse` only when nobody needs that record. In CI, delete the cache entries (`gh cache delete <key>`) or let them expire.

The `remove` phase of `pilot.mjs measure` performs steps 3 and 4 automatically after a plain install in the clone and npm cache that Douse used, with Douse stopped; the `baseline-cold` phase is step 5.

## 12. What counts as disruption

A pilot reports each of these, with its severity (blocking: the team could not do its work; costly: it could, with real effort; cosmetic):

| Code | Disruption |
|---|---|
| D1 | An install that works with plain npm fails under Douse for a reason other than a security decision (crash, timeout, configuration refusal, registry error) |
| D2 | Douse blocks a dependency the team judges benign, and resolving it takes a contributor more than 30 minutes or needs help from Douse maintainers |
| D3 | The lockfile changes in a way plain npm would not make (other than the documented omission of `resolved`), or a later plain install changes it again |
| D4 | A fresh clone with cold caches fails to install, or leaves the working tree dirty |
| D5 | With a warm Douse data directory, an install takes more than twice the npm baseline median, or more than 30 seconds longer |
| D6 | CI needs changes beyond the documented recipe, or a secret had to be printed, copied or handled in a new place |
| D7 | Removal leaves residue that affects installs: loopback URLs in a lockfile or `.npmrc`, or configuration that still routes to Douse |
| D8 | Contributor B cannot reuse contributor A's decision without help outside the repository and Douse's output |

The thresholds in D2 and D5 are the defaults this protocol proposes; the maintainer of Douse may change them before the first pilot starts, but not after.

## 13. Stopping rules

Stop the pilot for a project, and tell the coordinator, when:

- a secret appears in any record, log or output that was about to be shared (also file a defect, without the secret);
- an install script runs when the team expected scripts to be blocked;
- the default branch's CI is broken by the pilot for more than one working day;
- the team asks to stop.

## 14. Reporting

- Each project gets one anonymized outcome written with [templates/outcome.md](templates/outcome.md), reviewed by its maintainers before publication.
- Each observed defect gets one issue written with [templates/defect-issue.md](templates/defect-issue.md), reproduced with public packages or the stub registry in `scripts/pilot/stub-registry.mjs`, never with the participant's private packages. The outcome links to each issue.
- Aggregated numbers are reported as medians and ranges over projects, never as a single averaged score.

## 15. Capabilities active in `v1.2.2`

The protocol targets **`v1.2.2` (Analyzer 26)**, which includes all foundational pilot capabilities and post-`v1.2.0` hardening:

| Capability | Active behavior in `v1.2.2` |
|---|---|
| Project approvals (#91) | Approval handoff through `douse-approvals.json` (`douse approvals add/list/revoke`, `--approvals-ref`) instead of per-machine `douse approve` |
| Verified install & npm distribution (#92) | `install.sh` / `install.ps1` with checksum verification (`docs/INSTALL.md`) plus `@akhilkinnera/douse@1.2.2` on npm with SLSA provenance |
| Repeat-install coverage (#93) | Coverage standings for `installed_npm_fulfilled`, `installed_other_registry`, and `--require-full-coverage` in the run summary |
| Lockfile selection & pnpm support (#94) | `npm-shrinkwrap.json` > `package-lock.json` > `pnpm-lock.yaml` v9 precedence across `lockdiff`, `scan`, and `explain` |
| Per-run empty npm cache | Each `douse run` uses an empty temporary `<data-dir>/npm-cache/`, so Douse checks every tarball on warm runs and leaves no loopback entries in `~/.npm` |
| OSV fail-closed & privacy boundary | `--osv-fail-mode closed` across `run`, `start`, `lockdiff`, and `scan`; `--osv-include-private=false` default keeps private/unknown package names out of public `api.osv.dev` |
| Triage & seed clarity (#162, #163) | `douse explain` includes `file:line` evidence and custom `--data-dir` approve hints; `douse seed` clarifies that seeded entries are baselines for future upgrades, not first-use admissions |
| Analyzer 26 false-positive fixes | Eliminates documented false positives on `tr46`, `postgres-bytea`, `whatwg-mimetype`, `enhanced-resolve`, `busboy`, `streamsearch`, `content-disposition`, and duplicate `./` tar paths (`agent-base`, `https-proxy-agent`, etc.) |
