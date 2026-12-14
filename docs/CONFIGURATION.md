# Douse Configuration Reference

Douse works out of the box with the `balanced` profile and zero config files. When teams need stricter enforcement, custom egress allowlists, private registry integration, or explicit memory ceilings, every knob is configurable through guardrail profiles, declarative JSON policy files, CLI flags, and environment variables.

---

## 1. Guardrail Profiles

Select a built-in profile with `--profile <name>` or `"profile"` inside a JSON policy file.

| Profile | Behavior | Recommended use |
|---|---|---|
| `balanced` *(default)* | Allows zero-delta updates on the fast lane; quarantines behavioral coupling (secret/env + net/exec), new install hooks (`preinstall`/`install`/`postinstall`), `binding.gyp`, `DOWNLOAD_EXEC`, `OBFUSCATION + CODE_EXEC`, MCP rug-pull diffs, slopsquatting, young (`<72h`) platform-binary recompiles, blocklists, and OSV `MAL-*` advisories; allows non-coupled single-capability additions with `ALLOW_WARN`. | Everyday developer workstations and initial CI rollouts |
| `strict` | Enables `quarantine_on_any_added_capability`, `quarantine_brand_new_with_any_cap`, and `quarantine_platform_binary_recompile` (quarantining any newly added capability, brand-new package with capabilities, or platform-binary recompile regardless of age). | High-security CI pipelines, production release locks, sensitive internal repos |
| `audit-only` | Downgrades capability/policy quarantines to `ALLOW_WARN` (`[audit-only] would quarantine: ...`) so teams can evaluate signal before blocking. **Hard exceptions:** explicit `blocked_packages` and OSV `MAL-*` malware advisories still quarantine even in `audit-only`. | Shadow rollouts and baseline observation |

---

## 2. Declarative JSON Policy File (`--policy`)

Pass a JSON policy file with `--policy path/to/policy.json`. The loader uses `DisallowUnknownFields()` and rejects trailing content so typos fail closed at startup rather than being silently ignored.

Douse names the policy file it enforces, with the SHA-256 of the bytes it parsed: `douse lockdiff` reports carry it (`policy` in JSON, a `Policy:` line in text and Markdown), `douse run` prints it at startup and records it in its JSON `run_summary`, and `douse start` prints it with its startup line. Compare the digest with the one your policy owner publishes to confirm which policy a check enforced.

### Pinning the policy file

A policy file read from the working tree is whatever the checkout holds, and in a pull request check that is the change under review: it can loosen the policy it is checked with, or delete it. `--policy-ref <git-ref>` (on `douse lockdiff`, `douse run` and `douse start`) reads the `--policy` file as a git revision holds it instead, with `git ls-tree` and `git cat-file`, the way project approvals are read:

```bash
# The policy kept in the project, as the base of the pull request holds it.
douse lockdiff --base "origin/$GITHUB_BASE_REF" --policy .github/douse-policy.json --policy-ref "origin/$GITHUB_BASE_REF"

# A central policy repository checked out next to the project, pinned by commit:
# POLICY_COMMIT is the full commit hash of the policy release to enforce.
douse lockdiff --base "origin/$GITHUB_BASE_REF" --policy org-policy/npm/douse-policy.json --policy-ref "$POLICY_COMMIT"
```

The `--policy` path is relative to the current directory and names the file in the repository that holds it, which need not be the current one; the file does not have to exist in the working tree. The revision must hold a regular file at that path, not a symlink or a submodule, of at most 4 MiB, and must be in the local clone (fetch it first in a shallow checkout); otherwise the command stops before checking anything, and `douse lockdiff` exits `2`. Reports name the path from the repository root, the revision, the commit it resolved to and the SHA-256. `douse start` reads the revision once at startup, so restart it after the policy changes. A branch or tag can move: pin a full commit hash where the policy must not change under you.

`--policy-sha256 <hex>` pins the bytes as well: Douse computes the SHA-256 of the file it read, from disk or from `--policy-ref`, and refuses a file with any other digest before parsing it, so a moved tag, a force-pushed branch, an edited checkout or a policy file fetched over the network cannot take the place of the one you reviewed. Publish the digest with each policy release (`sha256sum douse-policy.json`) and pass it next to the path. A mismatch stops `douse start` and `douse run`, and `douse lockdiff` exits `2`.

### Complete Schema

| JSON key | Type | Default (`balanced`) | Description |
|---|---|---|---|
| `profile` | `string` | `"balanced"` | Base profile: `"balanced"`, `"strict"`, or `"audit-only"`. Applied first; remaining fields in the file override the base profile. |
| `blocked_packages` | `string[]` | `[]` | Exact package names (`"evil-pkg"`), version pins (`"event-stream@3.3.6"`), or prefix wildcards (`"@bad-org/*"`). Always quarantines ahead of approvals and `audit-only`. |
| `deny_capabilities` | `string[]` | `[]` | Capabilities that always trigger quarantine if present (even when inherited from a predecessor). See [Capability Names](#capability-names). |
| `quarantine_on_any_added_capability` | `bool` | `false` (`true` in `strict`) | Quarantine whenever `delta.Added != 0` instead of emitting `ALLOW_WARN` for non-coupled additions. |
| `quarantine_brand_new_with_any_cap` | `bool` | `false` (`true` in `strict`) | Quarantine any brand-new package (no aged predecessor) that declares any tracked capability. |
| `quarantine_new_egress_hosts` | `bool` | `false` | Quarantine when a release introduces a previously unseen static egress host not covered by `allowed_egress_hosts`. |
| `allowed_egress_hosts` | `string[]` | `[]` | Egress hostnames allowed under `quarantine_new_egress_hosts` and downgraded to Tier 3 in `flow_diff`. |
| `quarantine_platform_binary_recompile` | `bool` | `false` (`true` in `strict`) | Quarantine same-path binary recompiles in pure OS+CPU platform packages (e.g., `@esbuild/*`, `@img/sharp-*`) regardless of age. |
| `allow_young_platform_binary_recompile` | `bool` | `false` | Allow same-path binary recompiles in pure OS+CPU platform packages published less than 72 hours ago in `balanced` mode. |
| `max_slopsquat_distance` | `int` | `2` | Maximum Levenshtein edit distance to popular package names for brand-new package slopsquatting quarantine. Set negative (e.g., `-1`) to disable. |
| `flow_diff` | `string` | `"shadow"` | Destination-comparison mode: `"off"`, `"shadow"`, `"warn"`, or `"enforce"`. See [FLOWDIFF.md](FLOWDIFF.md). |

### Capability Names

Values accepted in `deny_capabilities` (case-insensitive):

- `ENV_ACCESS` — `process.env`, `os.homedir()`, `os.userInfo()`, `Deno.env`
- `SECRET_PATHS` — references to `.ssh`, `.aws`, `.npmrc`, `.claude`, `.cursor`, `mcp.json`, `id_rsa`, `GITHUB_TOKEN`, `NPM_TOKEN`, `AWS_SECRET`
- `NET_EGRESS` — `fetch`, `http`/`https`, `net`, `dns`, `dgram`, `WebSocket`, `XMLHttpRequest`, `undici`
- `CODE_EXEC` — `child_process`, `vm`, `eval`, `new Function`, `WebAssembly.instantiate`, dynamic module loader primitives
- `INSTALL_HOOK` — registry-executable lifecycle scripts (`preinstall`, `install`, `postinstall`)
- `PHANTOM_GYP` — `binding.gyp` or `"gypfile": true` native build trigger
- `OBFUSCATION` — high-entropy literals, Unicode identifier escapes, base64/hex decode + exec, `fromCharCode` floods, minified single-line blobs
- `MCP_RUG_PULL` — suspicious diffs in bundled agent instruction files (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `mcp.json`, MCP tool schemas)
- `NATIVE_BINARY` — precompiled `.node`, ELF, Mach-O, PE, or XCOFF executables
- `DYNAMIC_REFLECTION` — computed non-literal subscripts on `globalThis`/`process`/`module` or obfuscated `String.fromCharCode` decoders
- `DOWNLOAD_EXEC` — intra-file fetched content flowing into code execution or `curl|sh` / `wget|sh` pipelines

### Example Policy (`policy/douse.strict.json`)

```json
{
  "profile": "strict",
  "blocked_packages": [
    "event-stream@3.3.6",
    "ua-parser-js@0.7.29",
    "coa@2.0.3",
    "rc@1.2.9"
  ],
  "deny_capabilities": [
    "PHANTOM_GYP",
    "NATIVE_BINARY"
  ],
  "quarantine_on_any_added_capability": true,
  "quarantine_brand_new_with_any_cap": true,
  "max_slopsquat_distance": 2
}
```

---

## 3. Memory, Archive, and Concurrency Limits

Douse enforces strict bounds against zip bombs, giant packuments, and concurrent memory exhaustion:

| Setting | Default | Scope |
|---|---|---|
| `--max-memory-mb` | `384` (`run`, `lockdiff`) / `512` (`start`) | Go runtime soft heap limit (`debug.SetMemoryLimit`). `0` disables; if unset, a non-empty `GOMEMLIMIT` env var is honored instead. **Note:** This is a Go GC soft target, not a hard OS process RSS ceiling—pair with container memory limits (`mem_limit` / cgroups) in production. |
| `--max-inflight-mb` | `320` (`start`, `run`) / `256` (`lockdiff`) | Global in-flight inspection memory budget (proxy reserves `64 MiB` dedicated to packument/metadata traffic and the remainder for archives). |
| `--max-concurrent-fetches` / `--concurrency` | `32` (`start`, `run`) / `8` (`lockdiff`) | Maximum simultaneous upstream fetches and inspections. |
| `--max-packument-mb` | `64` | Maximum raw upstream packument JSON payload streamed. |
| `--max-tarball-mb` | `48` | Maximum compressed `.tgz` size accepted. |
| `--max-uncompressed-mb` | `256` | Maximum decompressed archive bytes. |
| `--max-files` | `12000` | Maximum archive entries. |
| `--max-file-mb` | `16` | Maximum single extracted text/source file size (verified native/WASM binaries and provably non-JS assets stream directly without buffering whole). |
| `--max-file-tokens` | `4000000` | Maximum lexer tokens in one source file. |
| `--max-archive-tokens` | `32000000` | Maximum total lexer tokens across a tarball. |

Large tarballs (`> 1 MiB` compressed, or declaring `Content-Length > 1 MiB`) automatically spill to private `0600` temp files during download and are inspected directly from their open file descriptor, keeping steady-state heap usage low under concurrent workloads.

---

## 4. Storage Layout, Audit Integrity & Upgrades

Default directory: `~/.douse` (permissions `0700` dirs, `0600` files; OS advisory locks via `flock` on Unix / `LockFileEx` on Windows). If `~/.douse` does not exist, Douse transparently falls back to an existing `~/.capgate` store; if **both** exist, `~/.douse` takes precedence. For Docker volume migration (`capgate-data` → `douse-data`) and renamed headers/metrics/SARIF identifiers, see [Upgrading from capgate](../CHANGELOG.md#upgrading-from-capgate).

| Path inside `--data-dir` | Purpose | Default limit |
|---|---|---|
| `tarballs/sha512/<2hex>/<hex>.tgz` | Content-addressed verified tarballs (re-verified on read) | `1024 MiB` LRU (`--max-cache-mb`) |
| `fingerprints/sha512/<2hex>/<hex>.json` | Static fingerprints stamped with `AnalyzerVersion` | `256 MiB` LRU |
| `latest_index.json` | `pkg@ver → sha512` lookup index | `50,000` entries |
| `decisions.json` | Durable `TrustState` ledger (`OBSERVED`, `ADMITTED`, `APPROVED`, `QUARANTINED`, `REVOKED`) & malware marks | Compact sorted JSON |
| `approvals.json` | Digest-bound human approvals (`douse approve` / `douse revoke`) | Atomic temp+fsync+rename |
| `audit.jsonl` (+ `.1`..`.3`) | Append-only SHA-256 hash-chained audit events | `10 MiB` rotation (`--max-audit-mb`), 3 backups |

Project approvals are not kept in the data directory: they live in the repository, in the file that [section 8](#8-project-approvals-douse-approvalsjson) describes.

> **Audit integrity boundary:** Local SHA-256 hash chaining (`douse audit --verify`) is **tamper-evident** against accidental corruption, truncation, or partial edits. It is **not tamper-proof** against a local attacker with write access to `--data-dir` who rewrites the entire file from genesis. To detect full-log replacement, ship events or head hashes externally via `--audit-webhook` to a SIEM or WORM store.

> **OSV outage behavior:** By default, `douse run` and `douse start` use `--osv-fail-mode open`: if `api.osv.dev` is unreachable, evaluation continues and logs `osv_status: unavailable` (while keeping any version with an already-recorded durable `MAL-*` mark quarantined). For strict CI enforcement where an OSV outage must fail the job, pass `--osv-fail-mode closed` (returns HTTP `503`). `douse scan` defaults to `--osv-fail-mode closed` (exits `2`).

---

## 5. Environment Variables

| Variable | Effect |
|---|---|
| `GOMEMLIMIT` | Honored automatically when `--max-memory-mb` is not explicitly passed on the CLI (e.g., Docker sets `GOMEMLIMIT=384MiB`). |
| `DOUSE_AUDIT_WEBHOOK_SECRET` | Default env var read for HMAC-SHA256 signing of `--audit-webhook` deliveries (falls back to legacy `CAPGATE_AUDIT_WEBHOOK_SECRET`). |
| `DOUSE_AUDIT_WEBHOOK_TOKEN` | Default env var read for `Authorization: Bearer` header on `--audit-webhook` deliveries (falls back to legacy `CAPGATE_AUDIT_WEBHOOK_TOKEN`). |
| `NPM_CONFIG_REGISTRY` | Set automatically by `douse run`; checked by `douse doctor`. |
| `NPM_CONFIG_IGNORE_SCRIPTS` | Set to `true` automatically by `douse run` unless `--ignore-scripts=false`. |

---

## 6. Private Registries, Package-Manager Routing, Reverse Proxies, and Webhooks

- **Private / internal registries (Artifactory, Verdaccio, GitHub Packages):** Pass `--upstream https://registry.internal`, add `--allow-private-upstream` if the registry resolves to RFC1918/private IPs, list separate tarball CDN hosts with `--allowed-tarball-hosts "cdn.internal,*.artifacts.internal"`, and set `--require-publish-timestamps=false` if the registry omits the packument `time` map (seed a reviewed baseline with `douse seed`). Client `Authorization` / `Npm-Auth-Type` headers are forwarded **same-origin only** to `--upstream` and stripped on cross-origin tarball CDN redirects.
- **Scoped registries & proxy bypass conditions:** `douse run` sets `NPM_CONFIG_REGISTRY` for the default registry. Requests can still bypass Douse if:
  1. A project or user `.npmrc` defines a scoped registry override (e.g., `@company:registry=https://npm.pkg.github.com/`) — run `douse doctor` to detect scoped routes and point them through a dedicated Douse instance if needed.
  2. `package.json` or a lockfile references a direct `git+`, `https://`, or local `file:` dependency URL instead of the registry (use `douse lockdiff` in CI to flag non-registry dependency changes).
  3. The package manager satisfies a tarball entirely from its local cache without contacting the proxy (`douse run` prints a notice when zero tarballs flowed through the proxy).
- **Reverse proxy deployment:** Set `--public-base-url https://douse.internal` so rewritten packument tarball URLs always advertise your canonical origin; enable `--trust-proxy-headers` only when running behind a trusted TLS terminator; enable `--verify-warm-cache-auth` on shared multi-tenant proxies to verify upstream archive entitlement even on warm CAS hits.
- **External audit webhook:** Configure `--audit-webhook https://siem.internal/douse-events` with `DOUSE_AUDIT_WEBHOOK_SECRET` and/or `DOUSE_AUDIT_WEBHOOK_TOKEN`. Deliveries include `X-Douse-Entry-Hash`, `X-Douse-Prev-Hash`, and (when a secret is set) `X-Douse-Signature-256`, streamed in lock-ordered sequence with retry/backoff; delivery counters appear in `/metrics`.

---

## 7. Proxy HTTP Endpoints & Headers

When running `douse start`:

- **`GET /healthz`** — Liveness/readiness check (`200 OK`).
- **`GET /metrics`** — JSON snapshot of proxy counters; **`GET /metrics?format=prometheus`** emits Prometheus text exposition (`douse_requests_total`, `douse_cache_hits_total`, `douse_decisions_total{decision=...}`, `douse_upstream_fetches_total`, `douse_osv_lookup_errors_total`, `douse_audit_sink_sent_total`, etc.).
- **Response headers:** `X-Douse-Decision` (`ALLOW_FAST_LANE`, `ALLOW_WARN`, `ALLOW_APPROVED`, `QUARANTINE`) on tarball responses, and `X-Douse-Packument-Cache` (`HIT`, `REVALIDATED`, `MISS`) on packument responses.

---

## 8. Project Approvals (`douse-approvals.json`)

A project approvals file carries SHA-512 approvals through the repository, so that a release approved once is allowed on every workstation and in every CI job that checks the project, while each approval stays a reviewed change. It lives at the root of the git repository as `douse-approvals.json`; `--approvals` on `douse lockdiff`, `douse run` and `douse start`, and `--file` on `douse approvals`, name another path inside the repository. Edit it with [`douse approvals`](CLI.md#douse-approvals), which validates it and writes it sorted, so that the same approvals always give the same bytes.

```json
{
  "schema_version": 1,
  "approvals": [
    {
      "package": "color-pad",
      "version": "1.0.1",
      "sha512": "51e5836c781d2276792e1f94d5f18f8a6f3b54a91a0f8f0826ebab61a09aeb724b5b0f7b289651fa33c05d8320092f43e1ee125833acd005f6b9b0df05459b43",
      "reason": "Reviewed the new postinstall script: it only builds the native addon",
      "approved_by": "Ada Reviewer",
      "created_at": "2026-12-14T12:00:00Z",
      "expires_at": "2027-03-14T12:00:00Z",
      "reference": "https://github.com/example/app/pull/1234"
    }
  ]
}
```

| JSON key | Type | Description |
|---|---|---|
| `schema_version` | `int` | Must be `1`. |
| `approvals` | `object[]` | One entry per release. |
| `package` | `string` | npm package name, unscoped or `@scope/name`. |
| `version` | `string` | Exact semver version; ranges and dist-tags are refused. |
| `sha512` | `string` | SHA-512 of the reviewed tarball as 128 lowercase hex characters: the digest that the lockfile's `sha512-...` integrity pins. |
| `reason` | `string` | Required. What was reviewed and why the release is safe (at most 2048 bytes). |
| `approved_by` | `string` | Required. Who reviewed and approved the release (at most 256 bytes). |
| `created_at` | RFC 3339 time | When the approval was made. |
| `expires_at` | RFC 3339 time | Required, and after `created_at`. The approval holds up to this instant. |
| `reference` | `string` | Optional ticket, review or pull request (at most 2048 bytes). |

**Strict reading.** What a reviewer reads is what Douse applies, so the file is refused when it is not UTF-8 JSON with exactly these keys, each spelled exactly and given once, or when it holds a `\u` escape, text with control, format or line separator characters or with white space at either end, an invalid entry, two entries for one release, or more than 4 MiB. A refused file in the revision that checks trust stops the check (`douse lockdiff` exits `2`; `douse run` exits `2` and `douse start` does not start) rather than being ignored.

**Where approvals are honored from.** Approvals are read only from a git revision that the check trusts, never from the working tree or from the change under review, so that a change cannot approve its own dependencies:

| Command | Revision read | Copy only reported |
|---|---|---|
| `douse lockdiff --base <ref>` | `--approvals-ref`, by default the `--base` ref | the `--head` revision, or the working tree |
| `douse lockdiff <base-lockfile> <head-lockfile>` | `--approvals-ref` when given; otherwise none | the working tree |
| `douse run`, `douse start` | `--approvals-ref` when given (read once at startup); otherwise none | the working tree |

An approval that only the reported copy holds is named in the reason of the decision it would change and listed in the report, so that reviewers see it, but it is honored only once it is on the trusted revision.

**Precedence.** For each release, Douse applies, in order:

1. A policy `blocked_packages` match or an OSV `MAL-*` advisory for the exact version: quarantined, whatever approves it.
2. A local approval (`douse approve`) that has not expired and names the tarball's SHA-512.
3. A project approval from the trusted revision that has not expired and names the tarball's SHA-512.
4. Otherwise the policy decides as if no approval existed. When that leaves the release warned or quarantined, the reason names a project approval that has expired or names another digest (or, in `douse lockdiff`, an approval of a release whose lockfile entry pins no SHA-512), and a quarantine that a covering project approval does not lift says so.

In `douse lockdiff`, an approval also lifts an install script that the lockfile shows the approved release adds, but never an integrity mutation, a missing integrity hash or a non-registry source, which concern the lockfile rather than the reviewed tarball. A release a project approval allows is recorded with the approval's source (`approval_source` in audit events, decisions, `douse explain --json` and lockdiff JSON), as `douse-approvals.json at origin/main (<commit>)`.

**Revoking.** Remove the entry with `douse approvals revoke <pkg>@<ver>` (or delete it by hand) and merge the change: every check stops honoring the approval once the change is on the revision it trusts. A running `douse start` reads the file at startup, so restart it to pick up an approval or a revocation. `douse revoke` edits only the local data directory and does not withdraw a project approval; to refuse a release on one workstation whatever the project approves, add it to the policy's `blocked_packages`.
