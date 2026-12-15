# `douse` Architecture

**`douse`** is a local-first, zero-dependency Go security proxy for npm and Model Context Protocol (`npx` / MCP) registries. Instead of blindly imposing multi-day publish cooldowns, `douse` performs **Capability Delta (`ΔCap`) Analysis** on every requested package tarball in real time, gating installs on *what new security-relevant primitives were introduced* rather than *how many hours ago the tarball was published*.

---

## 1. What & Why: Beyond Publish-Time Cooldowns

### Where 72-Hour Cooldowns Fall Short

Time-based publish cooldowns (pnpm's `minimumReleaseAge` in minutes, which defaults to 1440 since pnpm 11; npm's `min-release-age` in days; Yarn's `npmMinimalAgeGate`; Renovate's `minimumReleaseAge`) rest on a simpler assumption: if a maintainer account is hijacked, the registry will yank the malicious version before the window ends. They are a useful layer, and Douse is meant to complement them, but the assumption breaks down in five ways:

1. **Daily AI SDK & MCP Velocity:** AI agent SDKs, provider adapters, and MCP server packages (`@modelcontextprotocol/sdk`, tool servers, agent wrappers) ship multiple releases per day. Blocking every patch for 72 hours forces teams either to bypass the cooldown entirely or to fall behind on protocol and model compatibility fixes.
2. **The CVE Emergency Patch Paradox:** When a critical vulnerability drops in a transitive dependency and a patched release is published at `T+0`, a 72-hour cooldown leaves security engineers two options: stay vulnerable to a known exploit for three days, or exempt the package by hand. pnpm can exempt a single version, while npm 12's `min-release-age-exclude` and name patterns in pnpm and Yarn exempt every version of the package, including the next malicious one.
3. **Sleeper Updates & Patient Attackers:** Compromised maintainer sessions or automated CI tokens that wait 72+ hours (or publish a benign `v1.4.1` to reset suspicion before shipping `v1.4.2` after the window) bypass age-based gates completely without triggering any time-based alarm.
4. **Valid-Sigstore OIDC Hijacks:** Trusted Publishing (npm provenance via GitHub Actions OIDC + Sigstore) verifies *who* ran the workflow and *which repository* built the tarball, not *what the code does*. If an attacker compromises a GitHub Actions workflow (`pull_request_target`, cache poisoning, or stolen repo secret), the resulting malicious tarball carries a **100% valid Sigstore provenance attestation**.
5. **Phantom Gyp (`binding.gyp`):** A package with **zero `"scripts"` in `package.json`** can still achieve arbitrary native code execution at `npm install` time. When the package root contains `binding.gyp`, `package.json` declares no `install` or `preinstall` script and does not set `"gypfile": false`, `npm` runs `node-gyp rebuild` as an implicit install script, even though no lifecycle hook is declared. `douse` flags a `binding.gyp` at any depth, or `"gypfile": true`, so it covers npm's trigger with margin.

### How `ΔCap` Solves Capability-Intent Ambiguity

When `pkg@v_new` is published, `douse` compares its static capability `Fingerprint` against the last known-good version `pkg@v_prev` (or evaluates it from scratch if `v_prev` is absent):

```
ΔCap = Capabilities(v_new) &^ Capabilities(v_prev)
```

Using the `Capability` bitmask defined in [`internal/model/model.go`](../internal/model/model.go):

| Bitmask Constant | String Name | What It Captures |
| --- | --- | --- |
| `CapEnvAccess` | `ENV_ACCESS` | `process.env`, `process["env"]`, `os.homedir()`, `os.userInfo()`, `Deno.env` |
| `CapSecretPaths` | `SECRET_PATHS` | References/strings matching `.ssh`, `.aws`, `.npmrc`, `.claude`, `.cursor`, `mcp.json`, `id_rsa`, `GITHUB_TOKEN`, `NPM_TOKEN`, `AWS_SECRET` |
| `CapNetEgress` | `NET_EGRESS` | `fetch`, `globalThis["fetch"]`, `XMLHttpRequest`, `WebSocket`, `http`/`https`/`node:http`/`node:https`/`net`/`dns`/`dgram`/`undici` |
| `CapCodeExec` | `CODE_EXEC` | `child_process`/`node:child_process`, `vm`/`node:vm`, `eval(`, `new Function(`, `WebAssembly.instantiate` |
| `CapInstallHook` | `INSTALL_HOOK` | Registry-executable lifecycle scripts (`preinstall`, `install`, `postinstall`) in `package.json` (excluding publish/git-only `prepublish`/`prepare`) |
| `CapPhantomGyp` | `PHANTOM_GYP` | A `binding.gyp` at any depth in the archive, or `"gypfile": true` in `package.json` |
| `CapObfuscation` | `OBFUSCATION` | High Shannon-entropy literals (`>= 4.8` bits/char, `len >= 48`), Unicode-escaped JS identifiers, `Buffer.from(..., "base64"|"hex")`/`atob(` paired with exec/eval/require, `String.fromCharCode` floods, or single-line minified blobs (`> 10KB` on `<= 3` lines) |
| `CapMCPRugPull` | `MCP_RUG_PULL` | Newly injected URLs, exfiltration/prompt-injection phrases, sensitive paths, hidden Unicode bidi/zero-width characters, or semantic MCP tool schema privilege escalations (`readOnlyHint`, `destructiveHint`, `openWorldHint`, sensitive params) across `SKILL.md` / `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` / `.cursorrules` / `.cursor/rules/*.mdc` / `mcp.json` / server `instructions` |
| `CapNativeBinary` | `NATIVE_BINARY` | Precompiled native executables (`.node` addons, ELF, Mach-O including fat binaries, and PE `MZ` detected by content signature regardless of filename) bundled in the archive; per-path SHA-256 `BinaryDigests` (also covering `.wasm`) quarantine newly added or byte-mutated binaries while unchanged binaries remain in the fast lane |
| `CapDynamicReflection` | `DYNAMIC_REFLECTION` | Computed non-literal, non-`Symbol` subscripts on `globalThis`/`global`/`window`/`self`/`process`/`module`, or obfuscated/array `String.fromCharCode`/`fromCodePoint` decoders (`.apply`/`.call`, callbacks, spread, arithmetic/XOR ciphers, `.map`/`.reduce` decoders) |
| `CapDownloadExec` | `DOWNLOAD_EXEC` | Fetched content run as code: data from `fetch`, `http`/`https`, `axios`, `got`, `undici` or another HTTP client, a `net`/`tls` socket or a DNS TXT lookup that reaches `eval`, `new Function`, `vm`, `Module._compile`, a shell command or the stdin of a shell or interpreter, followed through variables, callbacks, promise chains and function returns within one file; and command lines, in source or in install hooks, that pipe `curl`/`wget` into a shell or interpreter or download a script and run it. Evidence also carries `NET_EGRESS` and `CODE_EXEC`. A binary that is downloaded, written and run, a fetched value inside a larger command, and `eval` of a literal next to a fetch do not set it |

**Result:**
- An eligible patch or emergency CVE fix that introduces **zero new capabilities** (`delta.Added == 0` and no `MCPDiffs`) enters **`ALLOW_FAST_LANE`** without a multi-day publish cooldown once archive integrity, OSV advisory screening, predecessor trust rules, and configured policy checks pass.
- A compromised release (even with valid Sigstore provenance or >72h age) hits **`QUARANTINE`** with exact `file:line` forensic evidence and a SHA-512 approval command when it triggers a tracked rule: newly coupling credential/env access (`CapEnvAccess` | `CapSecretPaths`) with network egress or execution (`CapNetEgress` | `CapCodeExec`), adding an install hook / `binding.gyp`, adding a recognized download-and-execute pattern, combining obfuscation with execution, or mutating bundled MCP agent instructions.

---

## 2. End-to-End Architecture & Data Flow

### (a) HTTP Proxy, `singleflight`, Streaming Tarball, `ΔCap`, and CAS Pipeline

```mermaid
flowchart LR
    Client["npm / pnpm / npx -y client"] -->|"GET /pkg/-/pkg-ver.tgz or packument"| Proxy["douse HTTP Proxy"]
    Proxy -->|"Check approval by exact SHA-512"| StoreRead["CAS Store (~/.douse)"]
    Proxy -->|"Coalesce concurrent requests by pkg@ver"| SF["singleflight.Group"]
    SF -->|"1 leader fetches if cache miss"| Upstream["Upstream npm Registry"]
    Upstream -->|"32 KiB streaming packument parser / 1 MiB hybrid spill-to-disk StagedTarball"| Tar["tarball Inspector (pooled gzip + open-fd tar)"]
    Tar -->|"Streaming SRI sha512, binary sha256 (>64 KiB), zip-bomb/traversal limits"| Lex["lexer + capability Analyzer (v21)"]
    Tar -->|"Extract SKILL.md / mcp.json / MCP tools"| MCPDiff["mcpdiff Engine"]
    Proxy -->|"Look up the requested pkg@ver on every evaluation, cache hit or not (1.5s timeout)"| OSV["osv.dev Client"]
    StoreRead -->|"Lookup v_prev Fingerprint via latest_index.json"| Lex
    Lex -->|"Build Fingerprint and compute DeltaReport"| Policy["policy.Engine.Evaluate"]
    MCPDiff -->|"Populate MCPDiffs"| Policy
    OSV -->|"Populate MalwareAdvisories, NewVersionCVEs, OSVStatus (fail-open, or 503 when osv-fail-mode is closed)"| Policy
    Policy -->|"Persist Fingerprint, Tarball, AuditEvent"| StoreWrite["CAS + audit.jsonl"]
    Policy -->|"ALLOW_FAST_LANE / ALLOW_APPROVED / ALLOW_WARN"| Client200["200 OK stream .tgz from disk"]
    Policy -->|"QUARANTINE"| Client403["403 Forbidden + ForensicLines + approve hint"]
```

#### Component Responsibilities

1. **HTTP Proxy, Streaming Packument Metadata Decoder & Rewriter (`internal/proxy/packument_stream.go`, `packument.go`):** Accepts npm registry HTTP requests from `npm`, `pnpm`, `yarn`, or `npx`. Packument responses served to clients are rewritten with zero-allocation string skipping (`skipString`) so tarball URLs route back through `douse` while `dist.integrity` (`sha512-...`) is preserved. For internal security metadata lookups (baseline walks, publish timestamps, tarball integrity, and `lockdiff`), `DecodePackumentSecurityMeta` streams upstream JSON through a pooled **32 KiB** `bufio.Reader`, strictly validating RFC 8259 syntax with last-value-wins duplicate-key semantics matching Node.js `JSON.parse`, and byte-skips multi-megabyte READMEs, descriptions, and dependency trees without buffering them on the heap (actively fuzzed via `FuzzDecodePackumentSecurityMeta` in CI). Only the retained `name`, `dist-tags`, `time`, and `versions[*].dist` maps occupy heap memory proportional to the package's version count.
2. **Coalescing & Hybrid Streaming Tarball Staging (`internal/singleflight`, `internal/proxy/tarball_stage.go`):** When `npm install` or CI workers resolve the same artifact concurrently across dozens of goroutines, `singleflight.Group.Do` keys on the 5-tuple `SHA-256(upstreamOrigin|pkg|ver|digest|authScope)` (preventing cross-tenant/cross-digest collisions) and executes upstream fetch, decompression, and static analysis **once** per key (with panic recovery and a global `320 MiB` default cancellable in-flight `byteBudget`, including a `64 MiB` dedicated metadata share and `256 MiB` archive share). Downloads stream directly through `StageTarballFromReader` with simultaneous SHA-512 SRI verification: small archives (`<= 1 MiB`) stay on the in-memory fast path while larger archives (`> 1 MiB`, or advertising `Content-Length > 1 MiB`) spill directly from byte 0 to a private `0600` temp file and are inspected from their open file descriptor without ever buffering the compressed tarball in RAM or reloading it from disk. Both `proxy` and `lockdiff` share this staging abstraction, and `lockdiff` layers bounded `fetchSem` concurrency, immediate sibling cancellation on head failure, in-run `singleflight` + `16 MiB` estimated-byte caches, and Go runtime soft heap limits (`--max-memory-mb=384` for `run`/`lockdiff`, `512` for `start`, honoring `GOMEMLIMIT`; soft GC target, not a hard OS RSS cap).
3. **Streaming Tarball Inspector & Gzip Pool Retention Fix (`internal/tarball`):** Processes `.tgz` streams with stdlib `compress/gzip` and `archive/tar`, never invoking `tar` subprocesses. Pooled `*gzip.Reader` instances are paired with reusable 4 KiB `*bufio.Reader` buffers whose underlying caller reader is detached (`br.Reset(nil)`) and whose gzip `Header` fields are zeroed on release (and discarded on reset failure), fixing up-to-48 MiB download-buffer and 64 KiB header retention across pool reuses (covered by Go 1.26 `runtime.AddCleanup` regression tests in `internal/tarball/gzip_pool_test.go`). Enforces configurable zip-bomb and analysis bounds (`48 MiB` compressed, `256 MiB` uncompressed, `12,000` entries, `16 MiB` per text file, `4M` tokens per file, `32M` tokens per archive), stream-hashes native/WASM binaries `> 64 KiB` in 32 KiB chunks without whole-file buffering, validates oversized non-JS assets (`.map`/`.tsbuildinfo` strict JSON headers, media/font/PDF container headers) so V8-executable polyglots fail closed, stages reachable unconventional modules referenced by `package.json` or literal relative imports in a bounded scratch file, fingerprints executables by content magic (ELF, Mach-O, PE, XCOFF, WASM), rejects `..`, absolute paths, escaping symlinks/hardlinks, and duplicate archive paths (`ErrDuplicatePath`), and enforces fail-closed `package.json` `name`/`version` identity validation.
4. **Zero-Dep Lexer, Capability Analyzer & Flow Diff (`internal/lexer`, `internal/capability`, `internal/flowdiff`, `AnalyzerVersion = 22`):** Strips `//` and `/* ... */` comments with zero-allocation forward line cursor tracking, decodes ECMAScript Unicode identifier escapes (`ev\u0061l`, `\u{72}equire`), skips compile-time-only `.d.ts` ambient declarations, folds adjacent string concatenation, `[...].join()`/`.reverse().join()`, and local `const` strings, statically decodes `base64`/`hex` payloads, normalizes egress hosts per WHATWG/IDNA rules, computes full normalized coupled-file set diffs (`nextCoupled \ prevCoupled`, Rollup/Vite Base64URL & hex chunk-hash aware), tracks first-class `NonRegistryDeps`, semver-normalized `BinaryDigests` (including `-rc`/`-beta`/`-alpha`/`-canary` platform packages), and newly added registry dependencies, detects `CapDynamicReflection` and `CapDownloadExec` (including `process.getBuiltinModule`, `Module._load`, `module.constructor._load`, `require('module')._load`, `require.main.require.call`, `Module.prototype.require.call`, `module.parent.require`, `_compile`, and inline `createRequire`), and shares precomputed bracket tables with `flowdiff` under a deterministic linear step budget (`65,536 + 32/token`, shipped in `shadow` mode by default; see [`docs/FLOWDIFF.md`](FLOWDIFF.md)).
5. **Semantic MCP Diff & OSV Advisories (`internal/mcpdiff`, `internal/osv`):** Diffs agent-facing artifacts (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `mcp.json`, server `instructions`, and registered MCP tool input/output schemas & privilege annotations) using bounded order-preserving LCS alignment. The proxy looks up the requested `v_next` in `api.osv.dev` on every evaluation, fresh fetch or CAS cache hit (1.5s timeout, 10-minute TTL cache, failures never cached). All pages share the lookup deadline. The client reads up to 16 pages of at most 2 MiB each and caches only complete lookups. A confirmed malware advisory remains actionable if a later page fails. An OpenSSF `MAL-*` advisory quarantines it in every profile, ahead of SHA-512 approvals and audit-only mode, and every `v_prev` candidate is checked as well: a release carrying one is never trusted as `v_prev` when OSV answers for it. Other advisories are kept apart as CVEs, and zero-delta upgrades also query `v_prev` to classify `CVE_REMEDIATED` vs. `CVE_PERSISTS` / `CVE_INTRODUCED` (fail-open). Advisory IDs are validated, and at most 32 valid IDs of each kind are listed; the rest, and records with no valid ID, are only counted. When OSV cannot answer for the requested version or for the malware check on an older release that its verdict depends on (a `v_prev` candidate, the continuity anchor that an unseen candidate is verified against, or the aged release that keeps a request without a baseline from being judged brand-new), the failure is logged and counted in `douse_osv_lookup_errors_total`. With `--osv-fail-mode closed` the request then answers `503`, and no audit event or decision is recorded for the requested version. With `open` (the default) the requested version is evaluated without OSV and recorded with `osv_status: unavailable`, and an older release is treated as it would be without OSV, so a candidate can still become the baseline, an anchor is still used and an aged release still counts; if the candidate becomes the baseline, the audit event records `baseline_osv_status: unavailable`. A version already quarantined for a malware advisory is the exception: under `open`, and with `--osv=false`, the proxy answers `403` for it without asking the policy engine and leaves its record in `decisions.json` as it is, so it stays off `dist-tags.latest` and out of the baseline walk, across restarts, until an OSV lookup for that version is answered without the advisory; OSV's query API leaves withdrawn advisories out, so the first answer after a withdrawal clears it. None of these lookups is cut short when the client hangs up; the OSV client's timeout bounds each one. No approval or policy file clears a malware advisory: the record keeps the advisories in `malware_advisories` through every write that is not such an answer (a revocation, a blocklist verdict, the baseline walk), each version's verdicts and walk writes are committed under a per-version lock, and the 403 and audit event of a refusal kept this way list them in `malware_advisories_on_record`. A restart replays `audit.jsonl` for the versions that `decisions.json` has no record for, or only a record without an advisory that is older than a malware mark in the audit log (a quarantine that `decisions.json` did not take), and writes the malware marks they end with back to `decisions.json`. An operator who has checked the advisory while OSV cannot answer can clear it with `douse clear-malware-mark <pkg>@<ver> --reason "..."`, which first writes a `MALWARE_MARK_CLEARED` audit event, and then restart douse. `--osv=false` turns off every OSV lookup, so no version is checked any more, but it does not lift a malware quarantine already recorded.
6. **Content-Addressed Store, Trust Ledger & Tamper-Evident Audit Log (`internal/store`):** Pure Go, zero-CGO storage layout under a configurable `baseDir` (default `~/.douse`, owner-only `0700`/`0600` permissions, per-subsystem `RWMutex`es + zero-dependency OS kernel advisory locks via `syscall.Flock` on Unix and `LockFileEx` on Windows):
   - `tarballs/sha512/<2hex>/<hex>.tgz` (bounded by configurable LRU disk quota `--max-cache-mb`, default `1024 MiB`, re-verified with SHA-512 on read; a file that no longer matches its digest is removed and the archive fetched and inspected again)
   - `fingerprints/sha512/<2hex>/<hex>.json` (stamped with `AnalyzerVersion = 22`, bounded by `256 MiB` LRU quota)
   - `latest_index.json` (`pkg@version` -> `sha512` hex, capped at `50,000` entries, strictly ordered older semver lookups)
   - `decisions.json` (durable `TrustState` lifecycle ledger that survives `audit.jsonl` rotation, with the states `OBSERVED`, `ADMITTED`, `APPROVED`, `QUARANTINED`, and `REVOKED`)
   - `approvals.json` (atomic temp-file + `Sync()` + `os.Rename` persistence of `model.ApprovalRecord` with optional `ExpiresAt` TTL and `douse revoke`)
   - `audit.jsonl` (append-only SHA-256 `prev_hash -> entry_hash` chained `model.AuditEvent` stream with fail-closed $O(1)$ reverse-seek tail reader, startup verification, size rotation `--max-audit-mb`, and `douse audit --verify`)
   - On Unix, writing `decisions.json` or `approvals.json`, or creating `audit.jsonl` (the first log, or the next one after a rotation), also syncs the data directory, so a power loss cannot take back the rename or the new log. The tarball, fingerprint and index caches skip that sync, since Douse can fetch and inspect again what they lose.
7. **Resilience, Egress Guardrails & Observability (`internal/proxy`, `internal/policy`):** `net.Dialer.Control` SSRF IP guard (blocking loopback/RFC1918/CGNAT/cloud metadata `169.254.169.254` against DNS rebinding), redirect host allowlist + HTTPS downgrade rejection, same-origin tarball auth forwarding with strict cross-origin stripping, `64 MiB` byte-bounded auth-partitioned `packCache`, fail-closed SRI verification on both cold and warm hits, detached `singleflight` contexts, concurrency semaphore (`--max-concurrent-fetches`), global `byteBudget` (`--max-inflight-mb`), declarative policy profiles (`--profile balanced|strict|audit-only`, `--policy`, `quarantine_new_egress_hosts`, `allowed_egress_hosts`), and Prometheus exposition at `GET /metrics?format=prometheus`.

---

### (b) Policy Decision State Machine

The policy engine (`internal/policy`) maps `(delta, next, prev, approval, cves)` deterministically to one of the four `model.DecisionKind` states:

```mermaid
stateDiagram-v2
    [*] --> CheckDenylist: Evaluate(delta, next, prev, approval, cves)

    CheckDenylist --> QUARANTINE: blocklist match or OSV MAL-* advisory on next, whatever the approval or profile
    CheckDenylist --> CheckApproval: neither

    CheckApproval --> ALLOW_APPROVED: approval matches next.SHA512
    CheckApproval --> HardQuarantine: no matching SHA-512 approval

    state HardQuarantine {
        [*] --> RuleCheck
        RuleCheck --> Triggered: BehavioralCoupling is true
        RuleCheck --> Triggered: Added has INSTALL_HOOK or PHANTOM_GYP
        RuleCheck --> Triggered: Added has OBFUSCATION and next has CODE_EXEC
        RuleCheck --> Triggered: MCPDiffs non-empty
        RuleCheck --> Triggered: brand-new slopsquat, or standalone capability rule
        RuleCheck --> Clean: no hard-quarantine trigger
        Triggered --> [*]
        Clean --> [*]
    }

    HardQuarantine --> QUARANTINE: Triggered -> HTTP 403 + ForensicLines
    HardQuarantine --> CheckDelta: Clean

    CheckDelta --> ALLOW_WARN: delta.Added != 0 (non-coupled capability)
    CheckDelta --> ALLOW_FAST_LANE: delta.Added == 0 (0-minute instant allow)

    ALLOW_APPROVED --> [*]
    QUARANTINE --> [*]
    ALLOW_WARN --> [*]
    ALLOW_FAST_LANE --> [*]
```

#### Decision Semantics

| `model.DecisionKind` Constant | String Value | HTTP Outcome | Trigger Condition | Operational Meaning |
| --- | --- | --- | --- | --- |
| `DecisionAllowApproved` | `ALLOW_APPROVED` | `200 OK` | `approval != nil && approval.SHA512 == next.SHA512`, with no blocklist match and no OSV `MAL-*` advisory | Human explicitly audited and pinned this exact tarball digest via `douse approve <pkg>@<ver> --sha512 <hash>`. |
| `DecisionQuarantine` | `QUARANTINE` | `403 Forbidden` | OSV `MAL-*` advisory on the exact version (or one recorded for it, while OSV gives no answer) or blocklist match (in every profile, whatever the approvals), behavioral coupling, new install hook/`binding.gyp`, obfuscation+exec, MCP rug-pull diff, or risky brand-new/slopsquat package | Blocked immediately regardless of package age or Sigstore status. Emits up to five `ForensicLines` (file, line, reason and code snippet for each finding) plus the exact approval command. A malware advisory or blocklist match lists the advisory IDs or the matching pattern instead, with no approval command, because no approval clears it. A refusal kept for a malware advisory on record says what clears it: an answered OSV lookup, or `douse clear-malware-mark` and a restart. |
| `DecisionAllowWarn` | `ALLOW_WARN` | `200 OK` | Non-zero `delta.Added` without hard-quarantine triggers (e.g., adding `CapEnvAccess` alone) | Allowed with a logged warning in `audit.jsonl` and `PolicyDecision.Reason`. |
| `DecisionAllowFastLane` | `ALLOW_FAST_LANE` | `200 OK` | `delta.Added == 0` and no `MCPDiffs` / brand-new hard triggers | Zero new capabilities introduced vs. `v_prev`. Instant 0-minute pass (and notes `CVEList` context when `len(cves) > 0`). |

#### Flow Diff (experimental)

A release can reuse a capability it already had to reach somewhere new, such as one more `fetch` to an attacker's host, and still earn `ALLOW_FAST_LANE` above. The flow diff compares the constant destinations at known sinks with those of the trusted predecessor and attaches tiered findings to the delta. It runs in shadow mode by default and can only make a decision stricter. See [FLOWDIFF.md](FLOWDIFF.md) for its modes, tiers and limits.

### (c) Explicit Cold-Cache Trust Bootstrap

Observing or fingerprinting an artifact (`OBSERVED`) never makes it a trusted baseline, and `ALLOW_WARN` decisions (`WARNED`) never promote to a baseline without explicit SHA-512 approval. On a cold cache, an unseen predecessor earns baseline trust only through one of four explicit roots:

1. **Explicit SHA-512 Approval (`APPROVED`):** Operator approved the exact digest via `douse approve <pkg>@<ver> --sha512 <hex>`.
2. **Lockfile TOFU Seed (`lockfile_seed`):** Operator seeded existing lockfile SHA-512 hashes via `douse seed --lockfile package-lock.json`.
3. **Standalone Clean Admission (`standalone_clean`):** Predecessor holds no sensitive/coupled capabilities, hooks, native binaries, or disqualifiers. If published less than 72 hours ago (or with unknown publish time), it must also earn `ALLOW_FAST_LANE` against an anchor release public for at least 72 hours, preventing repeated rapid publishes of the same payload from vouching for themselves. With `--require-publish-timestamps=false`, an undated anchor must itself pass verification. The proxy walks up to four predecessor candidates; if none qualifies, the requested version is evaluated without a baseline (while still recognizing an aged unflagged release so brand-new / slopsquatting rules do not fire spuriously).
4. **Aged Continuity Anchor (`aged_anchor_verified`):** Predecessor holding established sensitive capabilities (e.g., `axios`, `@aws-sdk/*`, `sharp`) passes OSV `MAL-*` screening and exhibits zero capability escalation against an older anchor release aged `>= 72h` (verified using Douse's own `Accept: application/json` full packument fetch so abbreviated `pnpm` clients cannot strip `time` metadata).

---

## 3. Realistic Usage Patterns

### Ephemeral Wrapper (`douse run -- <cmd>`)

For zero-config daily use without mutating `~/.npmrc` (and without interfering with `npm publish` or private registries), `douse run` binds an ephemeral loopback listener (`127.0.0.1:0`), injects `NPM_CONFIG_REGISTRY`, `NPM_CONFIG_IGNORE_SCRIPTS=true`, and an empty npm cache of its own (`NPM_CONFIG_CACHE`), runs the wrapped command, prints a decision summary, and shuts down cleanly while preserving the child exit code:

```bash
douse run -- npm install lodash zod
douse run -- npx -y @org/tool-mcp@latest
```

### Local Developer Daemon (`~/.npmrc`)

Run `douse start --addr 127.0.0.1:4873 --fail-mode closed` on loopback and point npm/pnpm at it (read-only passthrough is enabled for `/-/ping`, `/-/v1/search`, and `/-/npm/v1/security/*` audit endpoints, while `PUT`/`DELETE` publish calls return `405 Method Not Allowed`):

```ini
# ~/.npmrc
registry=http://127.0.0.1:4873/
```

When a routine install hits a blocked update, the developer inspects the `file:line` forensic output and, if legitimate, pins an approval to that exact SHA-512:

```bash
douse approve acme-mcp-server@1.4.2 --sha512 <sha512-hex> --reason "Reviewed telemetry addition in src/client.ts:42"
```

Because approvals bind to `SHA512`, not just `pkg@version`, an attacker who unpublishes/re-publishes or serves a different tarball under the same version tag invalidates the approval automatically.

### Wrapping Ephemeral MCP Launches (`npx -y <mcp>@latest`)

MCP clients (Claude Desktop, Cursor, Antigravity, Codex) frequently spawn servers with `npx -y @org/tool-mcp@latest`, pulling the newest version on cold cache with zero human review:

```bash
NPM_CONFIG_REGISTRY=http://127.0.0.1:4873/ npx -y @org/tool-mcp@latest
```

`douse` inspects both the JavaScript bundle *and* any bundled `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `mcp.json`, or `server.tool(...)` descriptions before `npx` ever executes the downloaded package.

### Ephemeral CI/CD Proxy

In GitHub Actions or self-hosted runners, start `douse` as a background step bound to `127.0.0.1`, cache `~/.douse/fingerprints` and `~/.douse/tarballs` across workflow runs (keyed by workflow/lockfile), and point `npm ci` / `pnpm install --frozen-lockfile` at the local proxy. On `QUARANTINE`, CI fails deterministically with `ForensicLines` in the job log, and `audit.jsonl` can be uploaded as a build artifact.

---

## 4. Scaling Path: Laptop Daemon to Organization-Wide CI Mirror

`douse` intentionally keeps the single-node developer experience free of Docker, SQLite/CGO, or Redis. Every subsystem maps cleanly to a distributed equivalent when scaling from one MacBook Air to an enterprise CI mirror:

| Subsystem | Single-Node Daemon (`~/.douse`) | Org-Wide CI Registry Mirror |
| --- | --- | --- |
| **Ingress / TLS / Auth** | Direct `http.Server` on `127.0.0.1:4873` | Stateless Go `douse` replicas behind **Envoy / AWS ALB** terminating mTLS or OIDC workload tokens |
| **Request Coalescing** | In-process `internal/singleflight.Group` | **Envoy consistent-hash routing** by `pkg@ver` (for cache locality) backed by a **Redis `SET NX PX` distributed lock** + pub/sub waiter |
| **Tarball & Fingerprint CAS** | Local filesystem `tarballs/sha512/<2hex>/<hex>.tgz` & `fingerprints/...` | **S3 / GCS bucket** with content-addressed keys (`sha512/<2hex>/<hex>.tgz`) + local NVMe LRU read-through cache on each pod |
| **Capability & Approval Ledger** | `latest_index.json` + atomic `approvals.json` + `audit.jsonl` | **PostgreSQL** (`fingerprints`, `latest_index`, `approvals` tables with `(package, version, sha512)` primary key) + **Kafka / OpenTelemetry** audit sink |
| **Quarantine Workflow** | CLI `douse approve ... --sha512 ...` | **Slack / GitHub PR Approval Webhook** posting `ForensicLines` to `#sec-supply-chain` and writing signed `ApprovalRecord` rows to PostgreSQL upon security sign-off |

Because the static analyzer (`lexer`, `capability`, `mcpdiff`) is pure deterministic Go with zero shared mutable state, horizontal scaling requires **no coordination during analysis**, only coalescing the initial fetch and persisting the immutable SHA-512 fingerprint once.

---

## 5. Cons, Limitations, and How to Be Careful

Honest engineering requires stating clearly where static `ΔCap` hurts UX or misses attacks:

1. **Minified / Bundled JS False Positives:** Webpack/Rollup/esbuild bundles often compress runtime code onto 1–3 lines exceeding 10 KB with short identifier names and embedded base64 source maps or WASM blobs. That can trigger `CapObfuscation` (`OBFUSCATION`). When coupled with `CapCodeExec` (e.g., a legitimate CLI wrapper that shells out to `git` and ships a minified bundle), `douse` will `QUARANTINE` the update and require a one-time `--sha512` approval.
   - *How to be careful:* Review the exact `file:line` snippet in `ForensicLines`. Prefer packages that publish unminified ESM/CJS with separate `.map` files, or pre-approve verified vendor bundles via `approvals.json`.
2. **Dynamic Runtime-Computed Evasion Without Root Subscripting:** Since v0.8.0, `douse` catches Unicode identifier escapes (`ev\u0061l`), `[...].join()` / `.reverse().join()`, local `const` string propagation, static `base64`/`hex` decoding, computed `globalThis[...]`/`process[...]`/`module[...]` dynamic reflection, and array `String.fromCharCode` decoders (`.map`, `.apply`, spread, arithmetic/XOR). However, `douse` is still a static analyzer, not a JavaScript symbolic interpreter or VM sandbox. Heavily virtualized custom JS bytecode VMs or runtime XOR decoders that never touch `globalThis[...]`/`process[...]` and stay below entropy thresholds can evade static matching.
   - *How to be careful:* Treat `douse` as a high-signal static admission gate paired with runtime isolation, never as a solo runtime sandbox.
3. **Lockfile Exact-Pin Mismatch UX:** When `package-lock.json` or `pnpm-lock.yaml` pins a newly quarantined version, `npm ci` will fail with a `403 Forbidden` (instead of silently falling back to `v_prev`, because lockfile integrity pins forbid silent version substitution).
   - *How to be careful:* In CI, fail fast on `403` and surface `ForensicLines` directly in the PR check; do not configure `npm` to retry indefinitely against `403`.
4. **Cold-Cache First-Fetch Latency:** On a brand-new machine or wiped CI cache, `douse` must stream and inspect every tarball in the dependency tree (and for updates, fetch `v_prev` if not yet fingerprinted) before returning `200 OK`. Large monorepo installs (`1,000+` packages) will see higher first-run latency than a pass-through CDN, though warm CAS hits reuse the stored fingerprint instead of analyzing the archive again (the SHA-512 check, policy, predecessor and OSV lookups still run).
   - *How to be careful:* Persist the Douse data directory (`--data-dir`, default `~/.douse`, including `tarballs/`, `fingerprints/`, `packuments/` and `decisions.json`) in CI caches. Do not restore `node_modules` or an npm cache filled outside Douse: npm installs from them without contacting the proxy (`douse run` gives npm an empty cache of its own, counts entries kept in an existing `node_modules` as `npm_fulfilled`, and reports whether its verdict on record still holds, without judging them again in that run; see [measurements by cache state](research/ISSUE93_REPEAT_INSTALLS.md) and [THREAT_MODEL.md](THREAT_MODEL.md#5-security-assumptions--operational-controls)).
5. **Defense-in-Depth Is Mandatory:** `douse` inspects packages *before* `npm` writes them to `node_modules`, **not** while Node.js executes them. It is **not** a substitute for:
   - Setting `ignore-scripts=true` in `.npmrc` for untrusted environments (blocking install hooks even for pre-approved packages).
   - OS/container network egress policies (firewall / Cilium / sandbox) in CI and agent runtimes.
   - Lockfile enforcement (`npm ci` / `--frozen-lockfile`) and OS-level isolation for MCP servers.
