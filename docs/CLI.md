# Douse CLI Reference

This document covers every `douse` subcommand, flag, default value, and exit code. For JSON policy files, guardrail profiles, memory limits, and environment variables, see [CONFIGURATION.md](CONFIGURATION.md).

---

## Global Conventions

### Exit Codes

**`douse lockdiff` and `douse scan`** use a strict three-state CI exit contract:

| Exit code | Meaning |
|---:|---|
| `0` | Clean: command completed with no blocking security findings |
| `1` | Security finding: one or more packages were quarantined, matched a malware advisory, or failed policy |
| `2` | Operational error: invalid flags, missing lockfile, Git failure, network/OSV outage under fail-closed mode, or corrupted store |

**`douse run`** wraps a child command (`npm`, `npx`, `pnpm`, `pnpx`, Yarn 1, or Bun; see [PACKAGE_MANAGERS.md](PACKAGE_MANAGERS.md) for what is tested with each):
- If the wrapped command exits non-zero, `douse run` propagates that child exit code (so an `npm` network/script/syntax failure returns whatever non-zero code `npm` returned).
- If the wrapped command exits `0` and `--fail-on-quarantine=true` (the default) with one or more still-unresolved quarantined packages, `douse run` exits `1` (for example, after `npm` skips a quarantined optional dependency).
- If the wrapped command exits `0` and one or more requested artifacts still have unresolved inspection refusals (such as HTTP `422` deterministic archive/manifest/limit refusals or persistent HTTP `502`/`503` upstream, OSV fail-closed, saturation, or delivery failures that did not recover on retry), `douse run` exits `2`.
- Otherwise, `douse run` exits `0`, or exits `2` on proxy startup/configuration errors: anything that stops it before the wrapped command starts, such as a flag or a `--policy` file that does not load, an unusable `--data-dir`, a missing wrapped command, or a proxy that fails to start. With `--log-format json` the reason is a `run_config_rejected` event on stderr.

### Default Data Directory

By default, Douse stores its content-addressed cache, trust ledger, approvals, and hash-chained audit log in `~/.douse` (owner-only `0700`/`0600` permissions). If `~/.douse` does not yet exist and a legacy `~/.capgate` directory is present, Douse transparently falls back to `~/.capgate`. If **both** `~/.douse` and `~/.capgate` exist, `~/.douse` takes precedence. Migrate `~/.capgate` or pass `--data-dir` explicitly (see [Upgrading from capgate](../CHANGELOG.md#upgrading-from-capgate)).

The `~/.capgate` fallback will be removed in v2.0.0.

### Review IDs

Quarantined and warned packages receive deterministic 12-hex Review IDs (`ds-<12hex>`). `douse explain` and `douse approve` accept `ds-...` Review IDs, legacy `cg-...` Review IDs until v2.0.0, and `<pkg>@<ver>`.

### Fail Modes

`douse run` and `douse start` have two separate settings for checks that cannot
complete.

`--osv-fail-mode` (default `open`) covers OSV lookups. With `open`, a failed
lookup lets evaluation continue without OSV and records `osv_status:
unavailable`; a version already marked for a malware advisory stays refused.
With `closed`, the request answers `503`. `douse scan` defaults to `closed`.

`--fail-mode` (default `closed`) covers the other checks. With `closed`, Douse
refuses the request, or refuses to start. With `open`, it carries on without
the failed check:

| Situation | `closed` | `open` |
|---|---|---|
| A predecessor or continuity anchor cannot be fetched | `503` | The version is evaluated without a baseline |
| A new dependency's release history cannot be fetched | `503` | Allowed with a warning (`dependency history unavailable`) |
| The archive's `package.json` name or version differs from the request | `422` | Served |
| The packument gives neither `dist.integrity` nor `dist.shasum` | Refused | Served without a digest check |
| An audit record cannot be written | `500` | Served; the error is logged |
| Durable decision records cannot be read after an OSV lookup failed | `500` | Evaluation continues without them |
| At startup, the audit hash chain is broken | Startup fails | Not checked |
| At startup, durable quarantine state cannot be loaded | Startup fails | Startup continues with what loaded |

A digest that is present but does not match is refused in both modes, and so
are baseline errors that come from an OSV refusal under
`--osv-fail-mode closed`. Some paths warn in every mode: a new dependency
whose releases have no publish dates is allowed with a warning, `douse run`
only reports packages that did not pass through the proxy (see
[Run summary and coverage](#douse-run)), and audit webhook delivery is best
effort (events dropped from a full queue stay in `audit.jsonl`).

---

## Developer Workflow Commands

### `douse run`

Runs a package-manager command (`npm`, `npx`, `pnpm`, `pnpx`, Yarn 1, or Bun; see [PACKAGE_MANAGERS.md](PACKAGE_MANAGERS.md) for what is tested with each) through an ephemeral loopback Douse proxy (`127.0.0.1:0`) without editing `~/.npmrc`. Injects `NPM_CONFIG_REGISTRY` (plus `PNPM_CONFIG_REGISTRY` for pnpm), an isolated empty `NPM_CONFIG_CACHE` for npm/npx (Yarn 1 and Bun use their own caches; see [PACKAGE_MANAGERS.md](PACKAGE_MANAGERS.md#known-ways-around-a-registry-proxy)), and (by default) `NPM_CONFIG_IGNORE_SCRIPTS=true` (`PNPM_CONFIG_IGNORE_SCRIPTS=true` for pnpm), emits a run summary on stderr (structured JSON when `--log-format json`), exits `1` if any package remains quarantined even when the package manager exits `0`, and exits `2` if any requested artifact has a still-unresolved inspection refusal (for example, an HTTP `422` deterministic archive/limit refusal or a persistent HTTP `502`/`503` on an optional dependency).

```bash
douse run [flags] -- <command> [args...]
```

**Package managers.** `douse run` routes npm, npx, Yarn 1, and Bun through
`NPM_CONFIG_*` environment variables, and pnpm/pnpx through both `NPM_CONFIG_*`
and `PNPM_CONFIG_*` (which pnpm 11 and later read). Douse validates effective
registry configuration before starting npm, npx, pnpm or pnpx (below) and strips
loopback proxy URLs from `package-lock.json` (`yarn.lock` and `bun.lock` keep
the ephemeral proxy URL under `douse run`, so prefer `douse start` if you commit
those lockfiles). Yarn 2 and later ignore `NPM_CONFIG_*` and `.npmrc`, so
`douse run` does not route their installs at all; point Yarn 2+ at `douse start`
with `npmRegistryServer` instead (see
[PACKAGE_MANAGERS.md](PACKAGE_MANAGERS.md) and
[CONFIGURATION.md](CONFIGURATION.md#6-private-registries-package-manager-routing-reverse-proxies-and-webhooks)).

**Public npm scope & pre-run validation (v1.2.0).** For wrapped `npm` and `npx`
commands (including Windows `cmd.exe /c npm|npx` batch shims), `douse run` is
scoped to the public npm registry (`https://registry.npmjs.org`). Before
starting npm, Douse delegates configuration resolution directly to npm itself
(`npm config list --json` and `npm prefix` with the wrapped command's arguments
before `--`, honoring `.npmrc`, environment variables such as
`NPM_CONFIG_REGISTRY`, `--userconfig`, `--globalconfig`, `--prefix`/`-C`,
`--local`/`--no-global`, and npm's CLI flag spellings) and exits `2` before npm
runs or modifies files if:
- `--upstream` is set to a non-public registry URL,
- npm's effective default `registry` is not `https://registry.npmjs.org`,
- npm's effective `replace-registry-host` is not `npmjs` (`always` can redirect
  private locked tarballs to Douse's public upstream, and `never` or custom
  hostnames can bypass Douse on canonical `registry.npmjs.org` lockfiles),
- any CLI argument before `--` overrides `NPM_CONFIG_REGISTRY` (for example
  `--registry`, `--reg`, `-reg`, `-registry`, or `---registry`; for `npx`,
  place executed-command flags after `--`), or
- any CLI argument before `--` overrides `NPM_CONFIG_CACHE` (for example
  `--cache`), which would give npm packages it cached outside the run (see
  **npm cache** below).

For custom or private default registries, run a persistent proxy with
`douse start --upstream ... --public-base-url ...` instead of `douse run`.

**npm cache.** `douse run` gives npm and npx an empty cache of their own in
`NPM_CONFIG_CACHE`, a new directory under `<data-dir>/npm-cache/` for each run,
so that every package the command installs or runs is downloaded through Douse
and checked on that run. With the user's cache, `npx` runs a package that it
installed earlier without asking the registry, and npm takes archives that it
already has by their integrity, whether or not they ever came through Douse.
The directory is removed when the command exits, and one that a killed
`douse run` left behind is removed by a later `douse run`. npm's debug logs,
which npm keeps in its cache by default, go to `<data-dir>/npm-logs/` instead,
unless npm's `logs-dir` setting is configured. Each run therefore
downloads its packages again, from Douse's own cache when Douse has them, and
`npx` installs its package again on every run: caching `~/.npm` does not speed
up `douse run`, so cache the Douse data directory instead. A `cache=` setting
in `.npmrc` files has no effect under `douse run`, because npm ranks the
environment above them.

**pnpm and Yarn.** For wrapped `pnpm` and `pnpx` commands, `douse run` also sets
`PNPM_CONFIG_REGISTRY` (and `PNPM_CONFIG_IGNORE_SCRIPTS=true` by default),
which pnpm 11 and later read instead of the `npm_config_*` variables. Before
starting pnpm it exits `2` if `--upstream` is not the public registry, if an
argument before `--` sets pnpm's registry (`--registry`, abbreviations from
`--reg`, `-registry`, `---registry`, or `--config.registry`), if
`pnpm config get registry` does not return the registry Douse sets in the
environment, or if the project's default registry (`.npmrc`, environment, or
`pnpm-workspace.yaml`) is not `https://registry.npmjs.org`. `-C` and `--dir`
select the directory pnpm's configuration is read from. `douse run` does not
empty the stores and caches of pnpm and Yarn, which take the packages they
already have from them without asking Douse. Yarn 2 and later read neither
`NPM_CONFIG_REGISTRY` nor `.npmrc`, so `douse run` does not route them through
Douse at all. When the command makes no registry request through Douse, the run
summary says that Douse checked no package on that run.

**npm lockfiles.** After npm exits, Douse checks `npm-shrinkwrap.json`,
`package-lock.json`, and `node_modules/.package-lock.json` in npm's resolved
project prefix (including `--prefix`, `-C`, `NPM_CONFIG_PREFIX`, and
subdirectories; skipped for `--global` installs). For the default public
registry, it removes a generated `resolved` field only when the exact listener
URL, package, version, and SHA-512 integrity match canonical anonymous
`https://registry.npmjs.org` metadata issued by that Douse process. npm resolves
that version through its effective registry on the next clean install. The
version, integrity, existing private registry pins, and other lockfile fields
are preserved. This does not by itself prove that Douse inspected the package
(npm does not download a package that is already installed in `node_modules`);
check Douse audit decisions for inspection evidence.

An explicit `@scope:registry` mapping sends npm directly to that endpoint.
For inspection of that scope, route it through a dedicated `douse start`
endpoint. Keep credentials scoped to the intended registry origin and path.

If a lockfile still contains an unverified current-listener URL (for example, a
tarball hosted on a separate CDN outside canonical `registry.npmjs.org` paths)
or cannot be safely updated, Douse retains the lockfile untouched and exits `2`.
Projects written outside npm's resolved prefix (for example by a shell wrapper
that changes directories) are outside the post-install check.

Douse cannot attest a dead listener from an earlier run. To recover an existing
legacy lockfile containing a dead `127.0.0.1:<port>` entry:
1. Verify each affected public entry's `version` and `integrity` (SHA-512 SRI)
   against trusted `registry.npmjs.org` metadata (or reviewed Git history).
2. Restore only the verified public entry: either restore its canonical
   `https://registry.npmjs.org/...` URL or remove only that entry's dead
   loopback `resolved` field, while keeping all private/scoped `resolved` URLs
   and `integrity` hashes intact.
3. Verify the recovered lockfile with clean fresh-cache ordinary `npm ci` and
   protected `douse run -- npm ci`.

Never bulk-strip `resolved` URLs from a mixed lockfile: that can discard the
only mapping that keeps a private package name on its intended registry.

**Run summary and inspection coverage.** After the wrapped command exits,
`douse run` prints a summary on stderr. The first line counts requests and
decisions, and the second names the version, profile, flow diff mode, OSV state
and fail mode.

The coverage lines compare the artifacts recorded in
`node_modules/.package-lock.json` in npm's resolved prefix with the tarball
requests this Douse process answered (global installs are skipped; without that
file, as with pnpm and Yarn, the line shows the proxy's own counts when
something was evaluated or quarantined; for `npx`, the audit currently reads
the project prefix, not npx's own cache directory):
- `evaluated_current_policy` counts the artifacts Douse judged in this run,
  under this run's policy, approvals and OSV answer: `fresh` (downloaded and
  inspected) or `warm_cas` (served from the data directory after its SHA-512
  was checked again; the cached fingerprint is reused unless an older analyzer
  revision produced it, and the policy, approvals, predecessor checks and OSV
  lookups run again).
- `prior_verdict_reused` is always `0`: Douse never serves an artifact on an
  earlier verdict.
- `unobserved` counts the rest, split into `npm_fulfilled` (no tarball request
  for the version reached Douse, for example because npm kept it in an existing
  `node_modules`; `douse run` gives npm an empty cache of its own),
  `other_registry` (the lockfile entry belongs to another registry) and
  `unattributed` (ambiguous provenance, or Douse saw a request for the version
  that it cannot tie to these bytes).

For `npm_fulfilled` artifacts, a second line says what Douse's records say
about the same bytes: `current` (let through under this run's settings and
analyzer, with an OSV answer when OSV is on, and refused by nothing on record
since — honoring both local and trusted project approvals), `stale` (let
through under other verdict settings, meaning the policy, `--fail-mode` or
`--require-publish-timestamps`, another analyzer or admission rules, without
an OSV answer, from a lockfile seed, on an approval that is gone, quarantined
under different or unrecorded settings, or refused and approved since),
`refused` (quarantined under this run's policy, revoked outside `audit-only`,
carrying a malware advisory on record, or on this run's blocklist) or `none`
(never judged). OSV is not asked about these artifacts again, so an advisory
published after the verdict is not seen; `douse scan` checks a lockfile
against OSV. A `refused` artifact prints a warning and exits `1` when
`--fail-on-quarantine` is enabled (the default); pass `--require-full-coverage`
to also exit `1` on `stale`, `none`, unattributed, or truncated coverage.

When no package tarball passed through the proxy and nothing was refused or
quarantined, the summary ends with one of four notices depending on the wrapped
command and whether any metadata requests reached Douse: for `npm` or `npx`
with no requests, `npm made no registry requests. Douse inspected no downloads
on this run.`; for another command with no requests, `The command made no
registry requests through Douse, so Douse checked no package on this run. Yarn
2 and later ignore NPM_CONFIG_REGISTRY, and package managers take the packages
they already have from their own caches.`; for `npm` or `npx` with metadata
requests only, `No package tarballs were downloaded through Douse on this run
(metadata requests only).`; and for another command with metadata requests only,
`No package tarballs were downloaded through Douse on this run (metadata
requests only; package-manager cache may have satisfied archives).`.
With `--log-format json`, `coverage` in the `run_summary` event carries these
counts, up to 10 artifacts whose verdict is not current in
`npm_fulfilled_not_current_sample`, and the digest of this run's verdict
settings in `policy_digest`, without the notice text. Measured coverage for
each cache and lockfile state is in
[ISSUE93_REPEAT_INSTALLS.md](research/ISSUE93_REPEAT_INSTALLS.md).

| Flag | Default | Description |
|---|---|---|
| `--upstream` | `https://registry.npmjs.org` | Upstream npm registry URL |
| `--data-dir` | `~/.douse` | Content-addressed store and audit directory |
| `--profile` | `balanced` | Policy guardrail profile (`balanced`, `strict`, `audit-only`). When `--profile audit-only` overlays a `--policy` file, the file's detection switches are preserved |
| `--audit-only` | `false` | Downgrade capability-delta quarantines to `ALLOW_WARN` without changing detection rules (blocklist and OSV malware advisories still quarantine) |
| `--policy` | `""` | Path to a JSON policy file (see [CONFIGURATION.md](CONFIGURATION.md)). Its path and SHA-256 are printed at startup and recorded in the JSON `run_summary` |
| `--policy-ref` | `""` (off) | Git revision to read the `--policy` file from instead of the working tree, such as a commit of a central policy repository, read once at startup. The path names the file in the repository that holds it; a revision without the file, or with a symlink or a file over 4 MiB in its place, stops the command. See [Pinning the policy file](CONFIGURATION.md#pinning-the-policy-file) |
| `--policy-sha256` | `""` (off) | SHA-256 the `--policy` file must have, as 64 hexadecimal digits. A file with another digest, read from disk or from `--policy-ref`, stops the command before it is parsed |
| `--allow-young-platform-binary` | `false` | Allow same-path binary recompiles in pure OS+CPU platform packages younger than 72h in `balanced` mode |
| `--ignore-scripts` | `true` | Inject `NPM_CONFIG_IGNORE_SCRIPTS=true` into the wrapped command and verify effective npm config does not override it via CLI flags |
| `--fail-on-quarantine` | `true` | Exit `1` if any package is quarantined during the run or if post-run coverage finds refused artifacts in `node_modules`, even if the wrapped command exits `0` |
| `--require-full-coverage` | `false` | Exit `1` if installed-tree coverage cannot be verified (`node_modules/.package-lock.json` missing or unreadable) or if any installed artifact lacks a current Douse verdict (including packages resolved from another registry via scoped `.npmrc` entries, `refused`, `stale`, `none`, unattributed, or truncated tracking) |
| `--osv` | `true` | Enable OSV advisory lookups (`MAL-*` malware quarantine and CVE context) |
| `--osv-url` | `https://api.osv.dev` | OSV API base URL (`http://` or `https://`, no embedded credentials) |
| `--osv-cache-ttl` | `0` | Opt-in persistent OSV advisory cache TTL stored under `<data-dir>/osv-cache/`, scoped by OSV endpoint, max `24h`. Default `0` disables cross-run disk persistence so every run queries OSV live (coalescing concurrent lookups via `/v1/querybatch`) and newly published malware advisories block immediately. Opting in trades cross-run freshness for fewer repeat OSV queries; versions with a recorded malware mark always query OSV live, and `douse scan` / `douse lockdiff` always query live OSV |
| `--osv-fail-mode` | `open` | Behavior on OSV lookup failure (`open` records `unavailable`; `closed` returns HTTP `503`) |
| `--packument-disk-ttl` | `30s` | Freshness window for reusing anonymous canonical public disk-cached packuments across runs without sending conditional `If-None-Match` requests (`0` always revalidates upstream; tarball requests missing from a fresh disk packument revalidate live before returning 404; live quarantine rewrites still run on every hit) |
| `--fail-mode` | `closed` | What to do when a check that a verdict depends on cannot complete: `closed` refuses the request, `open` carries on without the check (see **Fail mode** below) |
| `--require-publish-timestamps` | `true` | Require registry publish timestamps for aged continuity anchors and for dependencies an upgrade adds, where a dependency with no publish time counts as younger than 72h (set `false` for private registries lacking a `time` map; such a dependency then only warns) |
| `--max-cache-mb` | `1024` | CAS tarball disk quota in MiB (`<= 0` disables) |
| `--max-audit-mb` | `10` | `audit.jsonl` rotation threshold in MiB (`<= 0` disables) |
| `--audit-webhook` | `""` | Optional HTTP/HTTPS webhook URL for hash-chained audit events (quarantined and warned events include bounded `file:line` evidence snippets) |
| `--audit-webhook-secret-env` | `DOUSE_AUDIT_WEBHOOK_SECRET` | Env var holding optional HMAC-SHA256 signing secret |
| `--audit-webhook-token-env` | `DOUSE_AUDIT_WEBHOOK_TOKEN` | Env var holding optional Bearer token |
| `--audit-webhook-allow-private` | `false` | Allow private/RFC1918 webhook targets |
| `--max-concurrent-fetches` | `32` | Maximum concurrent upstream tarball inspections |
| `--max-inflight-mb` | `320` | Global in-flight archive memory budget in MiB |
| `--max-memory-mb` | `384` | Go runtime soft heap limit in MiB (`0` disables; `GOMEMLIMIT` is honored when unset). Soft GC target, not a hard OS RSS cap. |
| `--max-packument-mb` | `64` | Maximum upstream packument JSON payload size in MiB |
| `--max-tarball-mb` | `48` | Maximum compressed tarball size in MiB |
| `--max-uncompressed-mb` | `256` | Maximum decompressed tarball size in MiB |
| `--max-files` | `12000` | Maximum file entries allowed inside a tarball |
| `--max-file-mb` | `16` | Maximum single extracted file size in MiB |
| `--max-file-tokens` | `4000000` | Maximum lexer tokens in one source file |
| `--max-archive-tokens` | `32000000` | Maximum total lexer tokens across a tarball |
| `--allow-private-upstream` | `false` | Allow private/RFC1918 upstream registry targets |
| `--allowed-tarball-hosts` | `""` | Comma-separated extra allowed tarball CDN hostnames/wildcards |
| `--approvals-ref` | `""` (off) | Git revision whose project approvals file Douse honors, such as `origin/main`, read once at startup. See [`douse approvals`](#douse-approvals) |
| `--approvals` | `douse-approvals.json` at the repository root | Project approvals file, relative to the current directory and inside the repository; needs `--approvals-ref` |
| `--log-format` | `text` | Structured log format (`text` or `json`) |

**Fail mode.** `--fail-mode` decides what Douse does when a check that a verdict depends on cannot be completed, and `--osv-fail-mode` decides it for OSV lookups. `closed`, the default, refuses the request, or at startup refuses to start. `open` carries on without the check, so a package can be served that `closed` would have refused:

| Check that cannot be completed | `closed` | `open` |
|---|---|---|
| Fetch or inspection of a release that the baseline walk needs (the predecessor, or an older release that it is checked against) | The request fails with `503`, except that a young predecessor whose older release cannot be fetched is passed over | The walk passes over the release, and the version may be evaluated with no baseline (`baseline_source: none`) |
| The tarball's `package.json` names the requested package and version | `422` | The tarball is evaluated anyway |
| A predecessor's `package.json` names that predecessor | The predecessor is not used as a baseline | The predecessor can be the baseline |
| The packument gives `dist.integrity` or `dist.shasum` for the version | `502` | The tarball is accepted under the SHA-512 of the bytes received |
| Packument of a registry dependency that the version adds | `503` | The dependency is listed in `unverified_dependencies` |
| Write to `audit.jsonl` | `500` | Logged; the verdict stands |
| Write to `decisions.json` | `500`, after the audit event; a quarantine still holds in the process, and a restart rebuilds a malware mark from the audit log | Logged; the verdict stands |
| Read of `decisions.json` for the malware marks on record (tarball or packument) | `500` | Douse goes on with the marks that it holds |
| Hash chain of `audit.jsonl` at startup | Verified; Douse does not start if it is broken | Not verified |
| Decision state at startup | Douse does not start | Douse starts with what it could load |

---

### `douse start`

Starts a persistent local or CI registry proxy daemon exposing `/healthz` and `/metrics` (JSON or `?format=prometheus`).

```bash
douse start [flags]
```

Supports all proxy, policy, OSV, audit-webhook, and resource-limit flags from `douse run` (except `--ignore-scripts` and `--fail-on-quarantine`), with `--max-memory-mb` defaulting to **`512`** MiB, plus the following server flags:

| Flag | Default | Description |
|---|---|---|
| `--addr` | `127.0.0.1:4873` | TCP listen address |
| `--public-base-url` | `""` | Fixed public origin URL (e.g., `https://douse.internal`) used when rewriting packument tarball URLs |
| `--trust-proxy-headers` | `false` | Trust `X-Forwarded-Proto` from a reverse proxy |
| `--verify-warm-cache-auth` | `false` | Verify upstream archive entitlement on every warm CAS hit, including unauthenticated requests |

The daemon judges what npm asks it for and nothing else. An install that npm
serves from its own cache or from an existing `node_modules` sends the daemon
no request, and the daemon writes no per-install coverage summary, so nothing
reports what it did not see. `douse run` reports it (see **Run summary and
inspection coverage** under `douse run`), and `douse scan` checks a lockfile
against OSV.

Douse refuses requests that a web page could make. Package managers send neither `Origin` nor `Sec-Fetch-Site`, so a request with `Origin`, or with a `Sec-Fetch-Site` value other than `none` (an address typed into the browser), gets `403` whatever the listen address. On a loopback `--addr` (the default), douse also answers only requests whose `Host` is `localhost`, a loopback IP address such as `127.0.0.1` or `[::1]`, or the host of `--public-base-url`, so a page that rebinds its own DNS name to `127.0.0.1` gets `403` too. Point package managers at `http://127.0.0.1:4873/` or `http://localhost:4873/`, not `http://0.0.0.0:4873/`. On any other `--addr`, such as `0.0.0.0:4873` in the container image, douse cannot know the names its clients use and accepts any `Host`. Refused requests are counted in the `refused_requests` metric (`douse_refused_requests_total`) and logged at most once every 10 seconds. `douse run` applies the same checks to its loopback listener.

---

### `douse lockdiff`

Diffs two npm lockfiles (`npm-shrinkwrap.json` or `package-lock.json`, v1, v2, or v3) or `pnpm-lock.yaml` files (`lockfileVersion: '9.0'`, as written by pnpm 9 to 12), either directly by path or across Git refs (including switching lockfile types across revisions), to review every added, updated, or mutated transitive dependency in pull requests. The parser is chosen by file name (any other name is detected from its content); `yarn.lock`, `bun.lock`, and pnpm 8 or pnpm 13 lockfiles exit `2` with an error. pnpm lockfiles do not record install scripts, so an added install script is found only in online mode, from the tarball.

```bash
douse lockdiff <base-lockfile> <head-lockfile> [flags]
douse lockdiff --base <git-ref> [--head <git-ref>] [--lockfile npm-shrinkwrap.json|package-lock.json|pnpm-lock.yaml] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--base` | `""` | Git ref for the base lockfile (e.g., `origin/main` or `HEAD~1`) |
| `--head` | `""` | Optional Git ref for the head lockfile (defaults to working tree; requires `--base`) |
| `--lockfile` | auto (`npm-shrinkwrap.json` > `package-lock.json` > `pnpm-lock.yaml`) | Lockfile path when using `--base`. Passing `--lockfile package-lock.json` when `npm-shrinkwrap.json` exists in the same directory exits `2` so shadowed lockfiles are not silently reviewed |
| `--offline` | `false` | Inspect lockfile metadata only without downloading tarballs. The policy blocklist still applies, since it names releases by name and version |
| `--profile` | `balanced` | Guardrail profile (`balanced`, `strict`, `audit-only`) |
| `--audit-only` | `false` | Downgrade capability-delta quarantines to `ALLOW_WARN` without changing detection rules |
| `--compare-profile` | `""` | Optional second profile to dry-run for impact comparison (`balanced`, `strict`, `audit-only`) without extra downloads. The preview shows what the same check would decide with `--profile` set to that profile: the `--policy` file still applies |
| `--policy` | `""` | Optional JSON policy file path. The report names it with its SHA-256 (`policy` in JSON) |
| `--policy-ref` | `""` (off) | Git revision to read the `--policy` file from instead of the working tree, such as the `--base` ref or a commit of a central policy repository, so that the change under review cannot loosen the policy it is checked with. A revision without the file exits `2`. See [Pinning the policy file](CONFIGURATION.md#pinning-the-policy-file) |
| `--policy-sha256` | `""` (off) | SHA-256 the `--policy` file must have, as 64 hexadecimal digits. A file with another digest, read from disk or from `--policy-ref`, exits `2` before it is parsed |
| `--allow-young-platform-binary` | `false` | Allow same-path platform-binary recompiles younger than 72h in `balanced` mode |
| `--flow-diff` | `""` | Override flow-diff mode (`off`, `shadow`, `warn`, `enforce`) |
| `--registry` | `https://registry.npmjs.org` | Upstream registry URL for tarball fetches and host allowlist |
| `--allowed-tarball-hosts` | `""` | Comma-separated extra allowed tarball CDN hostnames/wildcards |
| `--allow-private-upstream` | `false` | Allow private/RFC1918 registry targets |
| `--osv` | `true` | Enable OSV advisory lookups in online mode |
| `--osv-url` | `https://api.osv.dev` | OSV API base URL (`http://` or `https://`, no embedded credentials), for example an internal mirror |
| `--osv-fail-mode` | `open` | `open` reports incomplete OSV coverage. `closed` exits `2` if a required target, prior-version, or baseline advisory lookup is unavailable, unless a blocking finding takes precedence (exit `1`). Privacy exclusions are reported separately. |
| `--osv-include-private` | `false` | Allow sending private or unknown-origin package names and versions to the public `api.osv.dev` service (custom `--osv-url` advisory endpoints always query all packages) |
| `--concurrency` | `8` | Maximum concurrent tarball inspections |
| `--fetch-timeout` | `60s` | Per-request timeout for packument and tarball downloads |
| `--max-inflight-mb` | `256` | Global in-flight archive inspection memory budget in MiB |
| `--max-memory-mb` | `384` | Go runtime soft heap limit in MiB (`0` disables; `GOMEMLIMIT` is honored when unset). Soft GC target, not a hard OS RSS cap. |
| `--approvals-ref` | the `--base` ref | Git revision whose project approvals file is honored. Without `--base`, approvals are read only when this names a revision; an empty value (`--approvals-ref=`) reads none |
| `--approvals` | `douse-approvals.json` at the repository root | Project approvals file, relative to the current directory and inside the repository that holds the lockfile |
| `--json` | `false` | Emit structured JSON report |
| `--sarif` | `false` | Emit OASIS SARIF 2.1.0 JSON |
| `--markdown` | `false` | Emit single-comment GitHub PR Markdown with `<!-- douse-lockdiff-comment -->` marker |

**Origin and lockfile selection.** The default public OSV query requires a known public npm artifact on the side of the comparison being queried. An omitted npm `resolved` URL or a version-only pnpm entry does not establish that origin: the effective registry can be configured at install time. pnpm entries explicitly bound to the named `npmjs` registry retain public origin. Pass `--osv-include-private` only if you intend to send non-public inventory to public OSV, or use an approved internal endpoint. With automatic detection, a first lockfile is compared against an empty base; a missing head lockfile is an error.

**Project approvals.** With `--base`, lockdiff honors the approvals in `douse-approvals.json` as the base revision holds it, so a change cannot approve its own dependencies. The copy at `--head`, or in the working tree, is read too: an approval that only it holds is listed in the report and named in the item's reason, but not honored until it is on the base revision, and a copy that is not valid fails the check with exit `2`. A project approval lifts the findings on the reviewed tarball, as an approval does in the proxy, and an install script that the lockfile shows it adds; it never lifts a blocklist match, an OSV `MAL-*` advisory, an integrity mutation, a missing integrity hash or a non-registry source. The JSON report names the approval behind an allowed item in `approval_source` and summarizes what was read in `project_approvals`; the Markdown report adds a **Project Approvals** section. See [`douse approvals`](#douse-approvals).

---

### `douse scan`

Monitors an existing `npm-shrinkwrap.json`, `package-lock.json`, or `pnpm-lock.yaml` against OSV batch advisories (`MAL-*` malware and optional CVEs), conflicting lockfile integrity digests, and local durable malware/quarantine records (labeling version-wide advisories/revocations separately from digest-specific local decisions). When targeting the public `api.osv.dev` service, private and unknown-origin packages are excluded by default unless `--osv-include-private` is passed or `--osv-url` points at an approved internal advisory endpoint. Designed for scheduled CI monitoring (see [CI_RECIPES.md](CI_RECIPES.md)).

```bash
douse scan [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--lockfile` | auto (`npm-shrinkwrap.json` > `package-lock.json` > `pnpm-lock.yaml`) | Path to `npm-shrinkwrap.json`, `package-lock.json`, or `pnpm-lock.yaml`; passing `--lockfile package-lock.json` while `npm-shrinkwrap.json` exists in the same directory exits `2` |
| `--osv` | `true` | Query OSV `/v1/querybatch` for newly disclosed malware (`MAL-*`) and vulnerabilities |
| `--osv-url` | `https://api.osv.dev` | OSV API base URL |
| `--osv-timeout` | `15s` | Per-request timeout for OSV batch and hydration queries |
| `--osv-fail-mode` | `closed` | `closed` exits `2` when an OSV lookup is unavailable unless a blocking finding takes precedence (exit `1`); `open` reports incomplete results. If all packages are excluded and no local store is checked, either mode exits `2` unless a blocking finding is already known. |
| `--osv-include-private` | `false` | Allow sending private or unknown-origin package names and versions to the public `api.osv.dev` service (custom `--osv-url` endpoints always query all packages) |
| `--fail-on-cve` | `false` | Exit `1` on CVE/GHSA vulnerabilities in addition to malware, integrity conflicts, and local quarantines |
| `--data-dir` | `~/.douse` | Optional Douse data directory to also check durable local malware marks and quarantines |
| `--json` | `false` | Emit structured JSON report |
| `--sarif` | `false` | Emit OASIS SARIF 2.1.0 JSON |
| `--markdown` | `false` | Emit GitHub issue-ready Markdown with `<!-- douse-lockfile-scan -->` marker |

---

### `douse explain`

Explains the forensic evidence, capability delta, dependency path (when a lockfile is present), and approval command for a quarantined or warned package. For a release that a project approval allowed, it names the approvals file and the revision it was read from (`approval_source` in JSON) and how to withdraw the approval.

```bash
douse explain --last [flags]
douse explain <pkg>@<ver> [flags]
douse explain <review-id> [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--last` | `false` | Explain the most recent quarantined or warned decision(s) |
| `--lockfile` | auto (`npm-shrinkwrap.json` > `package-lock.json` > `pnpm-lock.yaml`) | Optional `npm-shrinkwrap.json`, `package-lock.json`, or `pnpm-lock.yaml` for dependency-path and workspace attribution |
| `--data-dir` | `~/.douse` | CAS data directory |
| `--json` | `false` | Emit structured JSON |

---

### `douse diff`

Compares two local `.tgz` package archives offline and evaluates the capability delta under the selected policy.

```bash
douse diff <prev.tgz> <new.tgz> [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--profile` | `balanced` | Guardrail profile (`balanced`, `strict`, `audit-only`) |
| `--policy` | `""` | Optional JSON policy file path |
| `--allow-young-platform-binary` | `false` | Allow platform-binary recompiles younger than 72h in `balanced` mode |
| `--flow-diff` | `""` | Flow-diff mode (`off`, `shadow`, `warn`, `enforce`) |
| `--json` | `false` | Emit structured JSON |
| `--sarif` | `false` | Emit OASIS SARIF 2.1.0 JSON |

---

### `douse inspect`

Performs single-tarball static capability and MCP artifact inspection offline.

```bash
douse inspect <tarball.tgz> [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--max-file-tokens` | `4000000` | Maximum lexer tokens in one source file |
| `--max-archive-tokens` | `32000000` | Maximum total lexer tokens across the archive |
| `--json` | `false` | Emit structured JSON |
| `--sarif` | `false` | Emit OASIS SARIF 2.1.0 JSON |

---

### `douse doctor`

Verifies local developer configuration: active `NPM_CONFIG_REGISTRY` / `NPM_CONFIG_IGNORE_SCRIPTS`, `.npmrc` scoped registry routes (with secret redaction), Node/npm/pnpm toolchains on `PATH`, CAS store and SHA-256 audit chain integrity, local proxy `/healthz` and live loopback `200`/`403` enforcement, and `api.osv.dev` reachability.

```bash
douse doctor [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--data-dir` | `~/.douse` | CAS data directory to inspect |
| `--osv` | `true` | Check live reachability of `api.osv.dev` |
| `--json` | `false` | Emit structured JSON |

---

## Trust, Approval, and Audit Commands

### `douse seed`

Records eligible entries from a reviewed `package-lock.json` (v1/v2/v3) in the local store as trusted baselines for later upgrades. For example, if you seed `pkg@1.0.0`, Douse can compare `pkg@1.1.0` against it when the `1.0.0` tarball matches the recorded SHA-512 digest.

**Seeding is not approval.** Douse still evaluates `pkg@1.0.0` itself and can block the first install. Seeding does not clear existing quarantines.

```bash
douse seed --lockfile package-lock.json [--data-dir ~/.douse] [--json]
```

### `douse approve`

Records a human approval bound to the exact SHA-512 digest of a reviewed tarball. Approvals do not override policy `blocked_packages` or active OSV `MAL-*` malware advisories. They stay in the local data directory; to share an approval with other developers and CI, record it in the project approvals file with [`douse approvals add`](#douse-approvals). When both approve a release, the local approval is the one applied.

```bash
douse approve (<pkg>@<ver> | <review-id>) [--sha512 <hex>] [--ttl 24h] [--by user] [--reason "..."] [--data-dir ~/.douse]
```

| Flag | Default | Description |
|---|---|---|
| `--sha512` | `""` | Exact SHA-512 hex digest (optional if already recorded in the local store and not malware-marked) |
| `--ttl` | `0` (no expiry) | Optional expiration duration (e.g., `24h`, `72h`) |
| `--by` | current OS user | Reviewer identifier recorded in the approval and audit chain |
| `--reason` | `""` | Human justification for the approval |
| `--data-dir` | `~/.douse` | CAS data directory |

### `douse revoke`

Revokes an existing SHA-512 approval for `<pkg>@<ver>` and appends a revocation event to the audit chain.

```bash
douse revoke <pkg>@<ver> [--data-dir ~/.douse]
```

`douse revoke` edits the local data directory only. A project approval lives in the reviewed approvals file, so checks that read it keep honoring it until a change made with `douse approvals revoke` reaches the revision they trust; when the last decision for the release came from a project approval, `douse revoke` says so.

### `douse approvals`

Manages the project approvals file: a reviewed file checked into the repository (`douse-approvals.json` at its root by default) that carries SHA-512 approvals to every developer and CI job that checks the project. Each entry approves one exact release (package, version and the SHA-512 of the reviewed tarball) with a reason, who approved it, when, an expiry and an optional reference. See [CONFIGURATION.md](CONFIGURATION.md#8-project-approvals-douse-approvalsjson) for the file format.

```bash
douse approvals add (<pkg>@<ver> | <review-id>) --reason "..." [--sha512 <hex>] [--ttl 90d | --expires YYYY-MM-DD] [--by name] [--reference URL] [--replace] [--file douse-approvals.json] [--data-dir ~/.douse]
douse approvals list [--ref <git-ref>] [--file douse-approvals.json] [--json]
douse approvals revoke (<pkg>@<ver> | <review-id>) [--file douse-approvals.json]
```

`add` and `revoke` edit the file in the working tree and write it sorted, the same approvals always giving the same bytes, so that the change reads as a small diff. Nothing is honored until the change is committed and reaches the revision that checks trust: `douse lockdiff` reads the file from its `--base` revision (or `--approvals-ref`), and `douse run` and `douse start` read it from `--approvals-ref` only. A change that adds a dependency and approves it in one go therefore stays quarantined in its own check; merge the approval in a change of its own, reviewed by the people who own the file, then the dependency change. Approvals are never read from the working tree or from the change under review, whose copy is only reported.

`douse approvals add` flags:

| Flag | Default | Description |
|---|---|---|
| `--reason` | (required) | What was reviewed and why the release is safe |
| `--sha512` | the digest Douse recorded for the release | SHA-512 of the reviewed tarball, as hex or as an npm `sha512-...` integrity string. Without it, the digest is read from the local data directory, which refuses a release with a malware advisory on record |
| `--ttl` | `90d` | How long the approval lasts: whole days (`30d`) or a Go duration (`72h`) |
| `--expires` | `""` | When the approval expires, as a date (`2027-03-01`, at 00:00 UTC) or an RFC 3339 time, in place of `--ttl` |
| `--by` | `git config user.name`, else the current OS user | Who reviewed and approved the release |
| `--reference` | `""` | Ticket, review or pull request the approval comes from |
| `--replace` | `false` | Replace an approval of another SHA-512 for the same release. A version's tarball never changes on the registry, so a new digest for an approved version needs a look at where it comes from |
| `--file` | `douse-approvals.json` at the repository root | Approvals file to edit; relative to the current directory |
| `--data-dir` | `~/.douse` | Data directory to resolve a review ID or a recorded SHA-512 from |

Adding an approval of a release that the file already approves with the same digest renews it with the new reason and expiry.

`douse approvals list` prints the file in the working tree, or with `--ref` the file as that revision holds it, which is what checks honor, with each entry's review ID and whether it has expired. `--json` emits `source`, `found` and `approvals` (each entry's fields plus `review_id` and `expired`).

`douse approvals revoke` removes the approval of `<pkg>@<ver>`, or of the release a review ID names, from the file. Commit the change: checks stop honoring the approval once it reaches the revision they trust.

**Precedence.** A project approval is honored only while it has not expired and only for the exact SHA-512 it names; an expired approval or one of another digest is named in the decision's reason, and the release is judged without it. A local approval made with `douse approve` comes first when it covers the release. No approval lifts a policy blocklist match or an OSV `MAL-*` malware advisory, and lockdiff never lets one lift an integrity mutation, a missing integrity hash or a non-registry source.

### `douse clear-malware-mark`

Clears a durable local OSV `MAL-*` quarantine record after an operator has manually verified that the advisory was withdrawn or misapplied while OSV is unreachable. Writes a `MALWARE_MARK_CLEARED` audit event; restart any running `douse start` instance afterwards.

```bash
douse clear-malware-mark <pkg>@<ver> --reason "..." [--by user] [--data-dir ~/.douse]
```

### `douse allowlist`

Lists all active digest-bound approvals stored in `approvals.json`.

```bash
douse allowlist [--json] [--data-dir ~/.douse]
```

### `douse audit`

Displays recent events from `audit.jsonl` or cryptographically verifies the full SHA-256 hash chain (`prev_hash → entry_hash`) across active and rotated audit logs.

```bash
douse audit [--limit 20] [--verify] [--json] [--data-dir ~/.douse]
douse audit repair [--json] [--data-dir ~/.douse]
```

With `--verify`, it also reports what the retained log no longer holds: where the retained history starts and how many events rotation deleted and recorded (`AUDIT_HISTORY_DROPPED` events), a warning when older events were deleted without such a record, and how many events have text or lists cut to the line limit (`"truncated": true`). It exits with an error only when the chain of the retained events fails to verify, or when the log ends in an incomplete line (below). `--json` gives the same report as `history_dropped`, `dropped_events`, `unrecorded_drop`, `oldest_event` and `truncated_events`.

A crash or a full disk during a write can leave `audit.jsonl` ending in an incomplete line. `--verify` then fails with "audit log ends in an incomplete line" (not "integrity check failed"), and appends fail until the line is gone. `douse audit repair` moves that line to `audit.jsonl.torn-<time>-<random>` next to the log and records the repair, with the line's length and SHA-256, as an `AUDIT_TAIL_REPAIRED` event. It only does so when every complete line verifies, and refuses otherwise, so it never removes more than the incomplete line and cannot hide a changed event. `douse start` and `douse run` make the same repair when they start and log it at error level. A write that fails while the proxy runs is taken back right away, so the log only ends in an incomplete line after a crash or when taking it back fails.

---

## Verification & Benchmarking Commands

### `douse replay`

Runs synthetic incident reconstructions and benign controls through the local Douse proxy (no external network required).

```bash
douse replay [--profile balanced|strict] [--flow-diff off|shadow|warn|enforce] [--json]
```

### `douse bench`

Runs the offline fixture smoke and concurrent singleflight latency tier benchmark.

```bash
douse bench [--concurrency 50] [--json]
```

### `douse calibrate`

Fetches consecutive stable release pairs from a registry to measure fast-lane, warning, and quarantine distributions under real npm packages.

```bash
douse calibrate [--packages "lodash,axios"] [--packages-file bench/calibration/packages.txt] [--pairs 3] [--concurrency 8] [--profile balanced|strict] [--flow-diff shadow] [--registry https://registry.npmjs.org] [--json]
```

### `douse version`

Prints the binary version (`douse version`, `-v`, or `--version`).
