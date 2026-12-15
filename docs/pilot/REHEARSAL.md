# Pilot kit rehearsal (sandbox, December 2026)

**This is a rehearsal, not a pilot.** It ran the [pilot kit](README.md) in a sandbox on two public open-source projects, cloned read-only, and on a small fixture project that installs one scope from a local stub registry. No maintainers took part, no team's real workflow was involved, and no GitHub Actions workflow ran. It shows that the kit works end to end and what a real pilot is likely to run into; it says nothing about how a team experiences Douse. Issue #96 stays open until real pilots have run.

The redacted records are in [`bench/results/pilot_rehearsal/`](../../bench/results/pilot_rehearsal/). Every record passed `node scripts/pilot/pilot.mjs check --secret-env PILOT_STUB_TOKEN`.

## What ran, and where

- **Machine:** a Linux x64 sandbox with 4 vCPUs (Intel Xeon at 2.10 GHz) and 15.7 GiB of memory, on 14 December 2026. The public npm registry was reached through the sandbox's HTTPS proxy, so absolute times include that proxy; compare Douse with the baseline from the same record, not across machines.
- **Tools:** Node.js 22.23.5, npm 10.9.9, git.
- **Douse:** built from `main` at 6dbdcf8 (`douse v1.2.0`, binary SHA-256 `2136f669b9df...`). Two records used builds of unmerged branches: `fix/project-approvals` (#91) at 7775faf, and `fix/run-npx-cache` at 65cd638. Each record stores the SHA-256 of the binary it measured.
- **OSV off:** every Douse run used `--osv=false`, because api.osv.dev was not reachable from the sandbox. The blocklist and the capability analysis were on.
- **No third-party code ran:** install scripts were off on both sides (Douse's default, and `ignore-scripts` for the baseline), no `--check` command was given, and projects with git dependencies (whose `prepare` scripts npm would run) were not used.
- **Projects:**

| Label | Project | Commit | Lockfile entries | Tarballs installed |
|---|---|---|---|---|
| `public-app` | mdn/todo-vue, a single-package Vue application | ef84aa1 | 172 | 147 |
| `npm-workspace` | modelcontextprotocol/servers, npm workspaces (4) | 172e0d5 | 384 | 355 |
| `private-scope-app` | a fixture with `@pilot-fixture/greeting@1.0.0` from the stub registry and `is-number@7.0.0` from the public registry | fixture | 2 | 2 |

The stub registry (`scripts/pilot/stub-registry.mjs`) served `@pilot-fixture/greeting` only to requests carrying `Authorization: Bearer <token>`, with a fake token in `PILOT_STUB_TOKEN`. It offered 1.0.0, a patch release 1.0.1 that changes a string, and 1.1.0, which adds a `postinstall` script. The fixture's `.npmrc` maps the scope to the stub and reads the token from the variable.

The dependency added in the `*-add` phases was `is-number@7.0.0` (`--save-exact`, and `--save-dev` in the workspace), and `@pilot-fixture/greeting@1.1.0` or `@1.0.1` in the fixture. Most records ran 3 trials; times are medians in seconds, with the range in brackets.

## Findings at a glance

1. **The first install of each public project was blocked** under the default `balanced` profile, by packages the projects had used for a long time: `esutils@2.0.3` in the application, and four releases in the workspace. Each was compared with a much older release (for `esutils`, 1.1.6). Time to the first usable install was therefore a failed install, a triage decision and a retry.
2. **Shadow mode removed the blocks without slowing installs:** with `--profile audit-only`, every install was usable and the first install took as long as under `balanced`.
3. **Douse's cost is the first evaluation.** With an empty data directory, the application's install took 7.0 seconds against 2.6 for plain `npm ci`. With the data directory kept and npm's cache empty, which is what a CI job with a cached data directory does, it took as long as plain `npm ci`.
4. **On `main`, a warm npm cache hides tarballs from Douse:** warm installs sent 0 or 1 of 147 tarballs through Douse. With `fix/run-npx-cache`, all 147 went through Douse, at 2.8 seconds against 1.7 for a warm plain install.
5. **`douse run` left lockfiles as plain npm did,** except that the entry it added had no `resolved` field. A later plain install did not change the lockfile again, and a fresh clone without Douse installed the change.
6. **`douse start` wrote its loopback address into the lockfile,** and a fresh clone without Douse then failed to install. With `--public-base-url https://registry.npmjs.org`, the lockfile matched plain npm's exactly and Douse still saw every tarball.
7. **The authenticated scope worked through a scope-only `douse start`** with the token forwarded, and the fake token appeared in no record, log or data directory. But `npm ci` took locked private tarballs straight from the private registry, the endpoint inspected private versions only when they were added, and the entries it added carried its loopback address.
8. **The approval handoff on `main` needed every contributor to approve on their own machine.** With #91, contributor B's first install with an empty data directory succeeded from the approval merged into `douse-approvals.json`.
9. **Removal left nothing that affects installs:** no loopback URLs in lockfiles or `.npmrc` after `douse run`. npm's cache kept index entries keyed to Douse's loopback addresses (148 or 149 of 149 on `main`, none with `fix/run-npx-cache`), which npm never reads again.

## Single-package application (`public-app`)

| Record (trials) | `baseline-cold` | `douse-cold` | `baseline-warm` | `douse-warm` | `douse-ci` | `baseline-add` | `douse-add` | `add-ci` |
|---|---|---|---|---|---|---|---|---|
| First use, `balanced` (3) | 2.6 (2.5 to 2.7) | 7.1 (6.7 to 7.4), blocked | 1.6 (1.6 to 1.6) | 2.1 (1.8 to 2.1), blocked | 2.8 (2.7 to 2.8), blocked | 2.1 (1.7 to 2.3) | 2.0 (2.0 to 2.2), blocked | not run |
| First use, `audit-only` (3) | 2.6 (2.4 to 2.8) | 7.0 (7.0 to 7.0) | 1.8 (1.5 to 1.8) | 1.8 (1.7 to 1.9) | 2.6 (2.3 to 2.7) | 1.8 (1.6 to 1.9) | 2.0 (1.9 to 2.1) | 2.7 (2.7 to 2.9) |
| First use, seeded from the lockfile (3) | 2.9 (2.6 to 2.9) | 6.8 (6.7 to 7.7), blocked | 1.7 (1.6 to 1.7) | 2.0 (2.0 to 2.0), blocked | 2.8 (2.8 to 2.8), blocked | 1.8 (1.7 to 2.0) | 2.1 (1.9 to 2.4), blocked | not run |
| Data directory with a local approval (3) | 2.7 (2.7 to 3.1) | 3.0 (2.6 to 3.2) | 1.6 (1.5 to 1.6) | 1.7 (1.7 to 1.8) | 2.7 (2.5 to 2.9) | 1.8 (1.8 to 1.9) | 2.1 (1.9 to 2.2) | 2.9 (2.7 to 3.2) |
| Project approvals, #91 build, empty data directory (3) | 2.8 (2.8 to 4.5) | 6.8 (6.3 to 7.8) | 1.6 (1.5 to 1.7) | 1.9 (1.8 to 1.9) | 2.8 (2.7 to 3.0) | 1.7 (1.6 to 1.7) | 1.9 (1.9 to 2.0) | 2.9 (2.8 to 3.0) |
| `fix/run-npx-cache` build, data directory with a local approval (3) | 2.5 (2.4 to 2.8) | 2.9 (2.8 to 3.0) | 1.7 (1.5 to 1.7) | 2.8 (2.6 to 2.8) | 2.8 (2.4 to 2.8) | 1.9 (1.8 to 2.0) | 2.8 (2.7 to 3.0) | 2.9 (2.8 to 3.1) |
| `douse start`, data directory with a local approval (1) | 2.8 | 2.5 | 1.7 | 1.7 | 2.3 | 1.8 | 2.1 | 71.2, failed |
| `douse start --public-base-url https://registry.npmjs.org`, same data directory (3) | 2.7 (2.6 to 2.7) | 2.6 (2.5 to 2.8) | 1.7 (1.7 to 1.8) | 1.9 (1.9 to 2.1) | 2.9 (2.8 to 3.0) | 2.0 (1.8 to 2.0) | 2.0 (1.8 to 2.1) | 3.0 (2.9 to 3.0) |

"Blocked" means `douse run` exited 1 because a release stayed quarantined; a blocked install stops early, so its time says nothing about speed. "Not run" means the phase was skipped because `douse-add` did not succeed. In the `douse start` rows, `douse-cold` is not a first use: the data directory was a copy of contributor A's, which had already evaluated every package.

**First-use decisions.** Under `balanced`, Douse allowed 143 tarballs on the fast lane, warned on three (`eslint-scope@9.1.0`, `@humanfs/core@0.19.2` and `@humanfs/node@0.16.8`: new registry dependencies without a static import), and quarantined `esutils@2.0.3` (`DYNAMIC_REFLECTION` added, compared with 1.1.6, its baseline after Douse's walk back through earlier releases). Under `audit-only`, the quarantine became a fourth warning.

**Seeding.** `douse seed` recorded all 169 lockfile entries with a SHA-512 in 130 to 172 milliseconds, and the first install's result did not change: `douse seed` makes the seeded versions trusted baselines for later upgrades, but Douse still evaluates the seeded versions themselves.

**Warm installs.** On `main`, `douse-warm` sent 1 tarball through Douse under `balanced` (the quarantined one, which npm had not cached) and 0 otherwise; npm took the other 143 or 144 from its own cache by integrity. With the `fix/run-npx-cache` build, each run used an empty npm cache of its own, all 147 tarballs went through Douse (from its content-addressed store), and the warm install took 2.8 seconds against 1.7 for plain npm.

**Adding a dependency.** Plain npm's add wrote the new entry and changed fields other than the version, integrity and `resolved` in 11 existing entries. Through `douse run`, the lockfile changed in exactly the same way, except that the new entry had no `resolved` field (`versus_other_add`: one `resolved` difference, nothing else). `add-churn`, a plain `npm install` afterwards, changed nothing, and `add-ci`, a fresh clone of the committed change installed with plain `npm ci` and empty caches, succeeded every time: npm fetched the metadata of the entry without `resolved` from the public registry, one more request than for plain npm's lockfile. Both lockfiles made `npm ci` fetch 150 tarballs, not 148; that comes from npm's own changes to the existing entries.

**`douse start`.** By default the added entry recorded Douse's loopback address. A clone without Douse could not reach it: `npm ci` failed with `ECONNREFUSED` after 71 seconds of retries. With `--public-base-url https://registry.npmjs.org`, the lockfile was identical to plain npm's, `add-ci` succeeded, and npm still fetched every tarball through Douse, because npm's default `replace-registry-host=npmjs` sends registry.npmjs.org URLs to the configured registry. This use of `--public-base-url` is not described in the Douse documentation.

## Workspace (`npm-workspace`)

| Record (trials) | `baseline-cold` | `douse-cold` | `baseline-warm` | `douse-warm` | `douse-ci` | `baseline-add` | `douse-add` | `add-ci` |
|---|---|---|---|---|---|---|---|---|
| First use, `balanced` (3) | 12.4 (10.3 to 13.4) | 14.6 (14.4 to 14.8), blocked | 10.7 (10.2 to 10.8) | 4.8 (3.8 to 4.8), blocked | 6.4 (5.8 to 7.0), blocked | 9.6 (9.5 to 11.3) | 4.2 (4.0 to 4.9), blocked | not run |
| First use, `audit-only` (3) | 12.2 (12.0 to 12.3) | 21.2 (20.6 to 21.4) | 10.5 (10.0 to 10.8) | 10.8 (9.8 to 10.9) | 12.2 (11.8 to 14.4) | 11.1 (10.2 to 12.1) | 10.7 (10.3 to 12.6) | 12.8 (12.4 to 14.6) |
| First use, seeded from the lockfile (3) | 12.7 (12.4 to 13.1) | 14.5 (14.3 to 15.3), blocked | 10.2 (9.9 to 10.8) | 4.5 (4.2 to 5.0), blocked | 6.1 (5.8 to 6.8), blocked | 10.5 (10.5 to 10.9) | 4.8 (4.7 to 5.1), blocked | not run |

A plain install of the workspace took 10 to 12 seconds, even with a warm npm cache. Under `balanced`, the first install stopped at four quarantines (listed under "Triage and approval handoff" below) after Douse had allowed 345 tarballs and warned on six: four new registry dependencies without a static import, one capability added without coupling (`SECRET_PATHS` in `@changesets/changelog-github@1.0.1`), and one newly coupled file. Under `audit-only`, every install was usable: the first took 21.2 seconds against 12.2 for plain `npm ci` (1.7 times), and with the data directory kept, the CI-shaped install took exactly as long as plain `npm ci` (12.2 seconds each). Warm installs and the add phase took as long as plain npm, because npm took 353 of 355 tarballs from its own cache. The add changed the lockfile exactly as plain npm's did, apart from the new entry's missing `resolved`; a later plain install changed nothing, and a fresh clone without Douse installed the change. Seeding recorded 378 entries in 269 to 318 milliseconds and changed nothing about the first install. The data directory held 46 MB after a `balanced` first install and 48 MB after an `audit-only` one.

## Authenticated scoped registry (`private-scope-app`)

| Record (trials) | Setup | `douse-cold` | `douse-add` | Lockfile entry for the added version | `add-ci` |
|---|---|---|---|---|---|
| `scoped-run` (3) | `douse run` only | 0.75; private tarball fetched directly | 1.1.0 added without inspection (install script not run) | private registry's URL | succeeded |
| `scoped-start` (3) | scope-only `douse start`, no `douse run` | 0.43; Douse saw no request | 1.1.0 quarantined (`INSTALL_HOOK`) | none (blocked) | not run |
| `scoped-start-patch` (1) | as above, adding the patch release | 0.45 | 1.0.1 allowed | loopback address | failed after 70 seconds |
| `scoped-run-scope-endpoint` (3) | `douse run` plus a scope-only `douse start` | 0.61; the endpoint saw no request | 1.1.0 quarantined by the endpoint | none (blocked) | not run |
| `scoped-run-scope-endpoint-patch` (1) | as above, adding the patch release | 0.67 | 1.0.1 allowed | loopback address | failed after 70 seconds |
| `scoped-run-scope-endpoint-public-base-url` (1) | as above, with `--public-base-url` set to the stub | 0.70 | 1.1.0 added; the endpoint saw only the metadata | private registry's URL | succeeded |

Plain npm took 0.4 seconds for a cold install of the fixture. What the records show:

- The token reached the stub through `douse start`: the stub refuses requests without it, and every request through the endpoint succeeded. The script never read the token; npm sent `${PILOT_STUB_TOKEN}` to the endpoint, which forwarded it.
- On `npm ci`, npm took the locked private tarball from the URL in the lockfile, so the endpoint saw nothing. It inspected private versions only when they were added, and then it worked as intended: the release that added an install script was quarantined.
- An allowed addition recorded the endpoint's loopback address in the lockfile, and a clone without the endpoint could not install it.
- With `--public-base-url` pointing at the private registry, the lockfile kept the private registry's URL, but npm downloaded the tarball from that URL directly, so Douse never saw it and the release with the install script was added without a quarantine.
- With `replace-registry-host=always` (a check outside the records, below), npm asked the public registry, its default registry, for the private tarball and got a 404. npm never rewrites lockfile URLs to a scope's registry.

Section 10.2 of the [protocol](PROTOCOL.md) turns this into guidance and a workaround.

## Triage and approval handoff

Two contributors were simulated with separate clones, npm caches and data directories, on the application. Times are machine time from `pilot.mjs step`; the triage decision itself (reading `douse explain`, comparing `esutils` 1.1.6 and 2.0.3, and writing a reason) was made once by the person running the rehearsal and is not a measurement of anyone's decision time.

| Step | On `main` (per-machine approvals) | With #91 (project approvals) |
|---|---|---|
| A's first install, empty data directory | blocked, 6.9 s | blocked, 6.8 s |
| A reads the evidence | `douse explain --last`, 0.01 s | same |
| A records the decision | `douse approve ds-0783b2413b3e --reason ...`, 0.01 s | `douse approvals add ds-0783b2413b3e --reason ...`, 0.02 s; committed and merged into `douse-approvals.json` |
| A's retry | usable, 1.9 s | usable, 1.8 s |
| B's first install, empty data directory | blocked, 6.4 s | **usable, 6.6 s**, approval read from `origin/main` |
| B records the decision | `douse approve ds-0783b2413b3e`, 0.01 s, after A passed on the review ID | not needed (`douse approvals list --ref origin/main` showed it) |
| B's retry | usable, 2.1 s | not needed |

On `main`, B could approve by review ID only after B's own blocked install had recorded the decision locally; the alternative is `douse approve esutils@2.0.3 --sha512 <digest>` with the digest A passes on. Both explain outputs print the approve command without `--data-dir`, so with a non-default data directory, as in CI, the printed command approves in the wrong place.

The workspace's first install was blocked by four releases (`shell-quote@1.11.0`, `launch-editor@2.14.2`, `esutils@2.0.3` and `@modelcontextprotocol/server@2.5.0`), each with `OBFUSCATION` or `DYNAMIC_REFLECTION` added against its baseline. The rehearsal did not triage them; a pilot team would.

## Checks outside the records

Four one-off checks, run with plain shell commands after the measurements, back statements in the protocol and the CI checklist:

1. **A data directory from shadow mode does not carry its allowances into `balanced`.** After an `audit-only` install of the application into an empty data directory, a `balanced` install with the same data directory (and an empty npm cache) was blocked by `esutils@2.0.3` again, exit 1. Douse records warnings as warned, never as trusted baselines.
2. **An approval step in a workflow works on an empty data directory.** `douse approve esutils@2.0.3 --sha512 <digest> --data-dir <empty directory>` followed by `douse run --data-dir <same directory> -- npm ci` gave a usable install, exit 0.
3. **A private-scope entry without `resolved` installs.** In the fixture, after plain npm added `@pilot-fixture/greeting@1.0.1` and the entry's `resolved` field was removed and committed, `npm ci` in a fresh clone with an empty cache fetched the scope's metadata and tarball from the scope's registry, with the token, and installed 1.0.1.
4. **`replace-registry-host=always` does not route a scope.** `npm ci --replace-registry-host=always` in the fixture asked `registry.npmjs.org` for the private tarball and failed with a 404.

## Removal and residue

After `douse run`, no record found a loopback URL in `package-lock.json`, `node_modules/.package-lock.json` or `.npmrc`, and the `remove` phase (a plain install in the clone and npm cache Douse had used, with Douse stopped) succeeded in every record. npm's cache held index entries keyed to Douse's temporary loopback addresses: 148 or 149 of 149 entries for the application and 351 or 352 for the workspace on `main`, and none with `fix/run-npx-cache`. npm never asks for those keys again, and `npm cache clean --force` removes them. With `douse start`, an added dependency left loopback URLs in both lockfiles, as described above.

## Redaction

The fake token was set in the environment of every measurement and named with `--secret-env`. It appeared in no record, in no raw log the script wrote, in no Douse data directory, and in no npm cache or npm debug log (checked with `grep -r` over each after the run). Paths under the home directory appear as `<home>` or `/home/<user>`, and the scope as `@<scope-1>`. The stub's loopback address is kept, as the script keeps loopback addresses and well-known public hosts such as `npm.pkg.github.com`; a registry on any other host would appear as `<host-1>`. The rehearsal records keep project commit hashes (`--record-commit`) because the projects are public; a pilot should not.

## Friction and defects

Suggested follow-up issues, none filed from the sandbox:

1. **`douse start` writes its own address into lockfiles.** Entries added or updated through a `douse start` endpoint record its loopback address, which breaks installs for anyone without the same endpoint. For the public registry, `--public-base-url https://registry.npmjs.org` avoids it (relying on npm's `replace-registry-host=npmjs`) but is undocumented; for a scope-only endpoint there is no setting that keeps the lockfile portable and the tarball inspected.
2. **First-use quarantines of long-used packages.** On an empty data directory, `balanced` blocked one release in the application and four in the workspace, each compared with a baseline several releases older. Pilots should report how often teams judge these benign (disruption D2).
3. **`douse seed` is easy to misread.** [CLI.md](../CLI.md) says seeding is useful when onboarding an existing repository, but it does not admit the seeded versions; the rehearsal seeded 169 entries and the first install was blocked exactly as without seeding.
4. **Approve commands omit `--data-dir`.** `douse explain` and the quarantine message print `douse approve ...` without the data directory they were read from, so the printed command approves in the default directory when another one is in use.
5. **A warm npm cache hides tarballs from `douse run` on `main`.** Fixed by `fix/run-npx-cache` when it merges.
6. **No reviewed way to give CI an approval on `main`** other than `douse approve` lines in the workflow. Fixed by #91 when it merges.

## What the rehearsal cannot tell

- How long people take to triage, and whether they accept what Douse blocks.
- Anything about GitHub Actions itself: the example workflow in the [CI checklist](CI_CHECKLIST.md) has not run.
- Real authenticated registries (GitHub Packages, Artifactory, Verdaccio), whose URL layouts and authentication differ from the stub's.
- pnpm projects (they need #94), Windows and macOS, and Douse with OSV lookups on.

## Reproducing

The rehearsal used the commands in the [protocol](PROTOCOL.md) section 7, for example:

```bash
node scripts/pilot/pilot.mjs measure --rehearsal --record-commit \
  --repo ~/src/todo-vue --label public-app --douse ./douse --douse-arg=--osv=false \
  --add "npm install --save-exact is-number@7.0.0" --repeat 3 --out app-first-use.json
```

with `--douse-arg=--profile=audit-only`, `--seed`, `--data-dir <copy of a data directory>`, `--douse-mode start` and `--douse-arg=--public-base-url=https://registry.npmjs.org` for the other application records, and, for the fixture, the stub registry started with `PILOT_STUB_TOKEN=<fake token> node scripts/pilot/stub-registry.mjs --port 47901` and `--start-scope @pilot-fixture --start-upstream http://127.0.0.1:47901 --start-auth-env PILOT_STUB_TOKEN --start-arg=--allow-private-upstream --secret-env PILOT_STUB_TOKEN`. The triage steps used `pilot.mjs step --rehearsal --label <step> --out <file> -- <command>`.
