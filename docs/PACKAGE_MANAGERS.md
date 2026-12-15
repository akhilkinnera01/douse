# Package manager support

Douse protects a package manager in two separate ways, and they are tested
separately:

- **Routing:** the package manager sends its registry requests to Douse
  (`douse run`, or `douse start` plus registry configuration), so Douse can
  inspect each tarball before the package manager installs it.
- **Native lockfile review:** `douse lockdiff`, `douse scan` and
  `douse explain` read the package manager's own lockfile, so a pull request
  that changes it is reviewed without an install.

A package manager that is routed through Douse is not automatically covered by
lockfile review, and the reverse.

## Support matrix

Each cell names the test or run behind it. "Untested" means that no test or
run in this repository backs the cell, whatever the package manager's
documentation says.

| Package manager | Install through Douse, tested | Routing through Douse | Native lockfile review |
|---|---|---|---|
| npm | Yes: npm 11 on Node 24 in CI (`.github/workflows/ci.yml`, `douse run -- npm install`), plus the integration tests in `cmd/douse` that run the npm on `PATH` | `douse run` sets `NPM_CONFIG_REGISTRY` and checks npm's effective configuration first ([CLI.md](CLI.md#douse-run)); `douse start` with `registry=` | Yes: `package-lock.json` v1, v2 and v3 (`internal/lockdiff` tests); `npm-shrinkwrap.json` is read with the same parser |
| npx | Untested as an install (npx runs the package it fetches) | `douse run` checks npx's configuration like npm's (`TestValidateEffectiveNPMRunConfigRealNPM`) | Not applicable (no lockfile) |
| pnpm 10 | Yes: pnpm 10.28.0, workspace monorepo, run in a development sandbox (see [pnpm workspace run](#pnpm-workspace-run)) | `douse run` sets `NPM_CONFIG_REGISTRY` and `PNPM_CONFIG_REGISTRY` and checks pnpm's registry first (`cmd/douse/pnpm_config_test.go`, including a test against the pnpm on `PATH`) | Yes: `pnpm-lock.yaml` with `lockfileVersion: '9.0'`; fixtures written by pnpm 10.28.0 (`internal/lockdiff/testdata/pnpm`) |
| pnpm 9 | Untested | Untested (pnpm 9 reads `npm_config_*` like pnpm 10) | Same `'9.0'` format as pnpm 10; no lockfile written by pnpm 9 is in the tests |
| pnpm 11 and 12 | Untested | Untested. pnpm 11 and later read `pnpm_config_*` instead of `npm_config_*`, so `douse run` also sets `PNPM_CONFIG_REGISTRY`; if pnpm still does not take the registry from the environment, the pre-run check refuses the run | `'9.0'` lockfiles are read, including the configuration document pnpm 11 can write before the main document (hand-written test fixture). Refused: pnpm 12 `settings.integrityTarget` other than `tgz` and registry `revision` fields |
| pnpm 13 | Untested | Untested | Refused: the JSON-style lockfile format pnpm 13 writes by default |
| pnpm 8 and older | Untested | Untested | Refused: `lockfileVersion` `'6.x'` and `5.x`, with a message to regenerate the lockfile with pnpm 9 or later |
| Yarn classic (1.x) | Yes: Yarn 1.22.22, one package with 7 dependencies, run in a development sandbox: 14 of 14 requests went through Douse | `douse run` sets `NPM_CONFIG_REGISTRY`, which Yarn 1.22.22 used. No pre-run check. `yarn.lock` records the `http://127.0.0.1:<port>/` address of the run's proxy, which no later install can reach | No: `yarn.lock` is refused with an error |
| Yarn 2 and later (Berry) | Untested | Untested. Yarn 2 and later do not read `NPM_CONFIG_REGISTRY`, so `douse run` does not route them; set `npmRegistryServer` to a `douse start` proxy instead | No: refused with an error |
| Bun | Yes: Bun 1.4.4, one package with 7 dependencies, run in a development sandbox: 14 of 14 requests went through Douse | `douse run` sets `NPM_CONFIG_REGISTRY`, which Bun 1.4.4 used. No pre-run check. `bun.lock` records the `http://127.0.0.1:<port>/` address of the run's proxy | No: `bun.lock` and `bun.lockb` are refused with an error |

`douse lockdiff`, `douse scan` and `douse explain` pick the parser by file
name. When no lockfile is named, they use `package-lock.json`, or
`pnpm-lock.yaml` when the project has no `package-lock.json`.

## pnpm

### What `douse run` checks

Before Douse binds its proxy, `douse run -- pnpm ...` (and `pnpx`) exits `2`
without running pnpm if:

- `--upstream` is not the public npm registry,
- an argument before `--` sets pnpm's registry. pnpm 10.28.0 sends its
  requests to the registry named by `--registry`, `--registry <url>`,
  abbreviations from `--reg`, `-registry`, `---registry` and
  `--config.registry`, so all of these are refused,
- pnpm does not report the registry Douse sets when `NPM_CONFIG_REGISTRY` and
  `PNPM_CONFIG_REGISTRY` hold a test value (`pnpm config get registry`), or
- the project's default registry is not the public npm registry, whether it
  comes from `.npmrc`, the environment or `pnpm-workspace.yaml`. Douse would
  otherwise replace a private registry with the public one.

The check runs pnpm three times in parallel in the project directory (`-C` and
`--dir` are honoured) and added between 0.46 and 0.58 seconds to the runs below.

### Lockfile review

Douse reads `pnpm-lock.yaml` into the same model as `package-lock.json`, so
equal changes get equal decisions (`TestPnpmAndNpmLockfilesGiveTheSameReview`,
`TestPnpmOnlineReviewMatchesNpm`). It covers:

- every importer of a workspace, with dependency paths such as
  `packages/cli -> chalk@4.1.2 -> supports-color@7.2.0`;
- transitive packages, aliases (`my-ms: npm:ms@2.1.3`), peer and patch
  suffixes, injected workspace packages, and dev and optional flags derived
  from the importers;
- registry resolutions (checked against the registry's tarball URL, so moving
  a package to another tarball URL is an integrity mutation), `tarball`, `git`
  and other resolutions (reviewed as non-registry dependencies), and `file:`,
  `link:` and directory dependencies;
- integrity: tarballs are verified against the lockfile's SHA-512.

pnpm lockfiles do not record whether a package has install scripts. In online
mode Douse reads that from the tarballs; offline it cannot, so an offline
pnpm review does not flag an added install script.

Not reviewed: the contents of `patchedDependencies` patch files, and packages
from named registries (`name@alias:version`) or `@jsr`, which are treated as
non-registry dependencies.

### pnpm workspace run

Run on 2026-12-14 in a Linux x86_64 development sandbox (Ubuntu 24.04), not a
GitHub runner, with Node 22.23.5, pnpm 10.28.0 and Douse built from this
change. Each run used an empty pnpm store and cache, `--osv=false` (the
sandbox cannot reach `api.osv.dev`), and a logging HTTP proxy between pnpm and
the network, which recorded every request pnpm made. The workspace has three
packages linked with `workspace:` (one injected), an npm alias, an optional
dependency, a dev dependency, a patched dependency, and `file:` and `link:`
dependencies: 21 registry packages in all.

| Run | Requests pnpm made | Requests Douse served | Direct to `registry.npmjs.org` | Result |
|---|---|---|---|---|
| Fresh install, workspace with a direct tarball URL dependency | 42 | 42 | 3 connections | Exit 0, 21 packages allowed. The direct URL (`https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz`) is fetched by pnpm itself |
| Fresh install, same workspace without the direct URL | 42 | 42 | 0 | Exit 0, 21 allowed; `pnpm-lock.yaml` has no loopback address |
| `--frozen-lockfile` install of that lockfile | 22 | 22 | 0 | Exit 0, 21 allowed |
| `--frozen-lockfile` with a policy blocking `ms` | 18 | 18 | 0 | Exit 1: Douse answered `403` for `ms-2.1.3.tgz`, pnpm stopped, the audit log records the quarantine |
| `--frozen-lockfile --reg https://registry.npmjs.org/` | 0 | 0 | 0 | Exit 2 before pnpm ran (before this change: exit 0, 22 direct connections, 0 requests through Douse) |
| `registry:` set to a private URL in `pnpm-workspace.yaml` | 0 | 0 | 0 | Exit 2 before pnpm ran (before this change: exit 0, the private registry silently replaced by the public one) |

`douse lockdiff` on the two committed workspace revisions gave the same online
result for the pnpm and npm lockfiles: 3 changes (`debug` and `supports-color`
upgraded, `picocolors` added), all allowed, with the same tarball SHA-512.

pnpm records the run's proxy address in `node_modules/.modules.yaml`. A
second `douse run -- pnpm install` on another port reused the installed
packages without errors or registry requests.

## Known ways around a registry proxy

These apply to every package manager in the matrix:

- dependencies given as a URL (`https://...tgz`, `git+...`) are fetched
  directly, as the first pnpm run above shows; `douse lockdiff` reports them
  as non-registry dependencies;
- scoped registries (`@scope:registry=` in `.npmrc`, and pnpm's built-in
  `@jsr` scope) send that scope's requests elsewhere;
- packages already in the package manager's cache or store are installed
  without a registry request.

## Prioritizing other integrations

Douse adds a package manager integration when users ask for it. Douse sends
no usage telemetry, so demand is counted from issues and discussions that ask
for a specific integration, and from failed lockfile parses reported by users.
No such counts have been collected yet. The open candidates are:

- Yarn classic: `yarn.lock` review, and keeping the loopback address out of
  `yarn.lock` after `douse run`;
- Yarn 2 and later: routing and `yarn.lock` review;
- Bun: `bun.lock` review, and keeping the loopback address out of `bun.lock`;
- pnpm 11 and 12: an install test, and pnpm 13's lockfile format.

When an integration is added, its cells in the matrix above change only with a
test or a recorded run behind them.
