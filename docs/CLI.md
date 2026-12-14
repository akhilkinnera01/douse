# Douse CLI Reference

This document covers every `douse` subcommand, flag, default value, and exit code. For JSON policy files, guardrail profiles, memory limits, and environment variables, see [CONFIGURATION.md](CONFIGURATION.md).

---

## Global Conventions

### Exit Codes

**`douse lockdiff` and `douse scan`** use a strict three-state CI exit contract:

| Exit code | Meaning |
|---:|---|
| `0` | Clean — command completed with no blocking security findings |
| `1` | Security finding — one or more packages were quarantined, matched a malware advisory, or failed policy |
| `2` | Operational error — invalid flags, missing lockfile, Git failure, network/OSV outage under fail-closed mode, or corrupted store |

**`douse run`** wraps a child command (`npm`, `pnpm`, `yarn`, `npx`):
- If the wrapped command exits non-zero, `douse run` propagates that child exit code (so an `npm` network/script/syntax failure returns whatever non-zero code `npm` returned).
- If the wrapped command exits `0` and `--fail-on-quarantine=true` (the default) with one or more still-unresolved quarantined packages, `douse run` exits `1` (for example, after `npm` skips a quarantined optional dependency).
- If the wrapped command exits `0` and one or more requested artifacts still have unresolved inspection refusals (such as persistent HTTP `502`/`503` upstream, OSV fail-closed, budget, or delivery failures that did not recover on retry), `douse run` exits `2`.
- Otherwise, `douse run` exits `0`, or exits `2` on proxy startup/configuration errors.

### Default Data Directory

By default, Douse stores its content-addressed cache, trust ledger, approvals, and hash-chained audit log in `~/.douse` (owner-only `0700`/`0600` permissions). If `~/.douse` does not yet exist and a legacy `~/.capgate` directory is present, Douse transparently falls back to `~/.capgate`. If **both** `~/.douse` and `~/.capgate` exist, `~/.douse` takes precedence — migrate `~/.capgate` or pass `--data-dir` explicitly (see [Upgrading from capgate](../CHANGELOG.md#upgrading-from-capgate)).

### Review IDs

Quarantined and warned packages receive deterministic 12-hex Review IDs (`ds-<12hex>`). `douse explain` and `douse approve` accept both `ds-...` and legacy `cg-...` Review IDs as well as `<pkg>@<ver>`.

---

## Developer Workflow Commands

### `douse run`

Runs an npm/pnpm/yarn/npx command through an ephemeral loopback Douse proxy (`127.0.0.1:0`) without editing `~/.npmrc`. Injects `NPM_CONFIG_REGISTRY` and (by default) `NPM_CONFIG_IGNORE_SCRIPTS=true`, emits a run summary on stderr (structured JSON when `--log-format json`), exits `1` if any package remains quarantined even when the package manager exits `0`, and exits `2` if any requested artifact has a still-unresolved inspection refusal (for example, a persistent HTTP `502`/`503` on an optional dependency).

```bash
douse run [flags] -- <command> [args...]
```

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
  hostnames can bypass Douse on canonical `registry.npmjs.org` lockfiles), or
- any CLI argument before `--` overrides `NPM_CONFIG_REGISTRY` (for example
  `--registry`, `--reg`, `-reg`, `-registry`, or `---registry`; for `npx`,
  place executed-command flags after `--`).

For custom or private default registries, run a persistent proxy with
`douse start --upstream ... --public-base-url ...` instead of `douse run`.

**npm lockfiles.** After npm exits, Douse checks `npm-shrinkwrap.json`,
`package-lock.json`, and `node_modules/.package-lock.json` in npm's resolved
project prefix (including `--prefix`, `-C`, `NPM_CONFIG_PREFIX`, and
subdirectories; skipped for `--global` installs). For the default public
registry, it removes a generated `resolved` field only when the exact listener
URL, package, version, and SHA-512 integrity match canonical anonymous
`https://registry.npmjs.org` metadata issued by that Douse process. npm resolves
that version through its effective registry on the next clean install. The
version, integrity, existing private registry pins, and other lockfile fields
are preserved. This does not prove inspection of a download served from npm's
own cache; check Douse audit decisions for inspection evidence.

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
2. Restore only the verified public entry—either restore its canonical
   `https://registry.npmjs.org/...` URL or remove only that entry's dead
   loopback `resolved` field—while keeping all private/scoped `resolved` URLs
   and `integrity` hashes intact.
3. Verify the recovered lockfile with clean fresh-cache ordinary `npm ci` and
   protected `douse run -- npm ci`.

Never bulk-strip `resolved` URLs from a mixed lockfile: that can discard the
only mapping that keeps a private package name on its intended registry.

| Flag | Default | Description |
|---|---|---|
| `--upstream` | `https://registry.npmjs.org` | Upstream npm registry URL |
| `--data-dir` | `~/.douse` | Content-addressed store and audit directory |
| `--profile` | `balanced` | Policy guardrail profile (`balanced`, `strict`, `audit-only`) |
| `--policy` | `""` | Path to a JSON policy file (see [CONFIGURATION.md](CONFIGURATION.md)). Its path and SHA-256 are printed at startup and recorded in the JSON `run_summary` |
| `--policy-ref` | `""` (off) | Git revision to read the `--policy` file from instead of the working tree, such as a commit of a central policy repository, read once at startup. The path names the file in the repository that holds it; a revision without the file, or with a symlink or a file over 4 MiB in its place, stops the command. See [Pinning the policy file](CONFIGURATION.md#pinning-the-policy-file) |
| `--policy-sha256` | `""` (off) | SHA-256 the `--policy` file must have, as 64 hexadecimal digits. A file with another digest, read from disk or from `--policy-ref`, stops the command before it is parsed |
| `--allow-young-platform-binary` | `false` | Allow same-path binary recompiles in pure OS+CPU platform packages younger than 72h in `balanced` mode |
| `--ignore-scripts` | `true` | Inject `NPM_CONFIG_IGNORE_SCRIPTS=true` into the wrapped command |
| `--fail-on-quarantine` | `true` | Exit `1` if any package is quarantined during the run, even if the wrapped command exits `0` |
| `--osv` | `true` | Enable OSV advisory lookups (`MAL-*` malware quarantine and CVE context) |
| `--osv-url` | `https://api.osv.dev` | OSV API base URL (`http://` or `https://`, no embedded credentials) |
| `--osv-fail-mode` | `open` | Behavior on OSV lookup failure (`open` records `unavailable`; `closed` returns HTTP `503`) |
| `--fail-mode` | `closed` | Predecessor fetch failure policy (`closed` or `open`) |
| `--require-publish-timestamps` | `true` | Require registry publish timestamps for aged continuity anchors (set `false` for private registries lacking a `time` map) |
| `--max-cache-mb` | `1024` | CAS tarball disk quota in MiB (`<= 0` disables) |
| `--max-audit-mb` | `10` | `audit.jsonl` rotation threshold in MiB (`<= 0` disables) |
| `--audit-webhook` | `""` | Optional HTTP/HTTPS webhook URL for hash-chained audit events |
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

---

### `douse lockdiff`

Diffs two npm `package-lock.json` files (v1, v2, or v3) — either directly by path or across Git refs — to review every added, updated, or mutated transitive dependency in pull requests.

```bash
douse lockdiff <base-lockfile> <head-lockfile> [flags]
douse lockdiff --base <git-ref> [--head <git-ref>] [--lockfile package-lock.json] [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--base` | `""` | Git ref for the base lockfile (e.g., `origin/main` or `HEAD~1`) |
| `--head` | `""` | Optional Git ref for the head lockfile (defaults to working tree; requires `--base`) |
| `--lockfile` | `package-lock.json` | Lockfile path when using `--base` |
| `--offline` | `false` | Inspect lockfile metadata only without downloading tarballs |
| `--profile` | `balanced` | Guardrail profile (`balanced`, `strict`, `audit-only`) |
| `--compare-profile` | `""` | Optional second profile to dry-run for impact comparison (`balanced`, `strict`, `audit-only`) without extra downloads |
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
| `--concurrency` | `8` | Maximum concurrent tarball inspections |
| `--fetch-timeout` | `60s` | Per-request timeout for packument and tarball downloads |
| `--max-inflight-mb` | `256` | Global in-flight archive inspection memory budget in MiB |
| `--max-memory-mb` | `384` | Go runtime soft heap limit in MiB (`0` disables; `GOMEMLIMIT` is honored when unset). Soft GC target, not a hard OS RSS cap. |
| `--approvals-ref` | the `--base` ref | Git revision whose project approvals file is honored. Without `--base`, approvals are read only when this names a revision; an empty value (`--approvals-ref=`) reads none |
| `--approvals` | `douse-approvals.json` at the repository root | Project approvals file, relative to the current directory and inside the repository that holds the lockfile |
| `--json` | `false` | Emit structured JSON report |
| `--sarif` | `false` | Emit OASIS SARIF 2.1.0 JSON |
| `--markdown` | `false` | Emit single-comment GitHub PR Markdown with `<!-- douse-lockdiff-comment -->` marker |

**Project approvals.** With `--base`, lockdiff honors the approvals in `douse-approvals.json` as the base revision holds it, so a change cannot approve its own dependencies. The copy at `--head`, or in the working tree, is read too: an approval that only it holds is listed in the report and named in the item's reason, but not honored until it is on the base revision, and a copy that is not valid fails the check with exit `2`. A project approval lifts the findings on the reviewed tarball, as an approval does in the proxy, and an install script that the lockfile shows it adds; it never lifts a blocklist match, an OSV `MAL-*` advisory, an integrity mutation, a missing integrity hash or a non-registry source. The JSON report names the approval behind an allowed item in `approval_source` and summarizes what was read in `project_approvals`; the Markdown report adds a **Project Approvals** section. See [`douse approvals`](#douse-approvals).

---

### `douse scan`

Monitors an existing `package-lock.json` against OSV batch advisories (`MAL-*` malware and optional CVEs) and local durable malware/quarantine records. Designed for scheduled CI monitoring (see [CI_RECIPES.md](CI_RECIPES.md)).

```bash
douse scan [flags]
```

| Flag | Default | Description |
|---|---|---|
| `--lockfile` | `package-lock.json` | Path to `package-lock.json` |
| `--osv` | `true` | Query OSV `/v1/querybatch` for newly disclosed malware (`MAL-*`) and vulnerabilities |
| `--osv-url` | `https://api.osv.dev` | OSV API base URL |
| `--osv-timeout` | `15s` | Per-request timeout for OSV batch and hydration queries |
| `--osv-fail-mode` | `closed` | Behavior on OSV outage (`closed` exits `2`; `open` continues with local store if available) |
| `--fail-on-cve` | `false` | Exit `1` on CVE/GHSA vulnerabilities in addition to malware and local quarantines |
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
| `--lockfile` | `package-lock.json` | Optional `package-lock.json` for dependency-path and workspace attribution |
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

Seeds trusted baseline records into the local store from a reviewed `package-lock.json` (v1/v2/v3). Useful when onboarding an existing repository or using private registries without publish timestamps.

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
```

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
