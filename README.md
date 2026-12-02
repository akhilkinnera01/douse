# capgate

capgate is an npm registry proxy and CLI for reviewing capability changes between package releases, including MCP servers installed through npm. It verifies tarball integrity, compares the requested release with a trusted predecessor when available, and records its decision in a hash-chained audit log.

The fast lane lets eligible releases install without a fixed cooldown. Registry fetches, advisory checks and static analysis still take time. Policy can allow, warn or quarantine an upgrade. A quarantine returns HTTP 403.

---

## Quick Start

```bash
# 1. Build from source (Go 1.26, zero external Go modules)
make build

# 2. Wrap an npm install (defaults: --profile balanced, --osv=true, --ignore-scripts=true)
./bin/capgate run -- npm install zod

# 3. Try Capgate on a branch or Dependabot/Renovate PR without changing your install workflow
./bin/capgate lockdiff --base origin/main --compare-profile strict

# 4. Scan your existing lockfile for newly disclosed OSV malware/CVEs (<1s via /v1/querybatch)
./bin/capgate scan --lockfile package-lock.json

# 5. Verify shell/IDE routing, store integrity, and loopback 200/403 enforcement
./bin/capgate doctor

# 6. Inspect why any package was blocked or warned (by package or Review ID cg-...)
./bin/capgate explain --last
```

`capgate run` starts an ephemeral loopback registry proxy, points `NPM_CONFIG_REGISTRY` at it, sets `NPM_CONFIG_IGNORE_SCRIPTS=true` by default (pass `--ignore-scripts=false` to allow install scripts), checks live OSV advisories, prints a plain-English summary at the end, and exits `1` by default whenever any package was quarantined (`--fail-on-quarantine=true`, even if `npm` exits `0` after skipping a quarantined optional dependency; pass `--fail-on-quarantine=false` to explicitly accept an incomplete install).

Common next commands:

```bash
# Seed trusted baselines from an existing lockfile (optional cold-cache TOFU)
./bin/capgate seed --lockfile package-lock.json

# Run the built-in offline incident & benign replay suite through the proxy
./bin/capgate replay

# Inspect & verify the tamper-evident SHA-256 audit log
./bin/capgate audit --limit 20
./bin/capgate audit --verify
```

Want a persistent proxy daemon or hardened Docker container?

```bash
# Local daemon (defaults: 127.0.0.1:4873, fail-closed, OSV enabled)
./bin/capgate start --profile balanced --addr 127.0.0.1:4873

# Non-root read-only distroless container (cap_drop: ALL, 512 MiB memory cap)
make docker && docker compose up -d
```

---

## Evaluation

| Measurement | What was measured | How to check |
| --- | --- | --- |
| Proxy replay | Six simplified reconstructions of reported npm incidents, one constructed MCP scenario and five benign controls. The fixtures run through the HTTP proxy and exercise cold and cached requests. | Build with `make build`, then run `./bin/capgate replay` and `./bin/capgate replay --profile strict`. [Fixture definitions](internal/eval/replay.go) |
| Historical single-version malware scan | In v0.8.0 (analyzer 6), balanced quarantined 87 of 100 Datadog archives and strict quarantined 92. With the same single-version setup on 20 benign archives, the counts were 14 and 20. These v0.8.0 figures predate the stricter scoring and paired-comparison updates in `bench/datadog/run_benchmark.py`; rerun the harness for current analyzer measurements. | [Pinned corpus and benchmark harness](bench/datadog/README.md) |
| Historical benign upgrades | On 20 benign version pairs, v0.8.0 quarantined zero in balanced and two in strict. GuardDog timings from that harness include Python and Semgrep startup. | [v0.8.0 evaluation](docs/WHITEPAPER.md) |
| Phase 1 calibration | On a frozen snapshot of 925 npm release pairs, analyzer 12 produced 888 fast-lane decisions, 18 warnings and 19 quarantines in balanced. All pairs completed. | [Method, decision changes and limits](NEXT_STEPS.md#phase-1-verification) |

## How $\Delta\text{Cap}^+$ & the Trust State Machine Work

```text
ΔCap           = Capabilities(v_new) \ Capabilities(v_prev)              // 11-bit capability escalation + behavioral source×sink coupling
ΔFileCoupling  = CoupledFiles(v_new) \ CoupledFiles(v_prev)              // Normalized coupled-file set diff (Rollup/Vite hash & semver aware)
ΔEgress        = SuspiciousEgress(v_new) \ SuspiciousEgress(v_prev)      // Raw public IPs, webhooks, OAST/C2 + optional allowed_egress_hosts
ΔDeps          = NonRegistryDeps(v_new) \ NonRegistryDeps(v_prev)        // First-class URL/git/tarball dependency deltas
ΔScripts       = Mutated(preinstall | install | postinstall)             // Registry-executable lifecycle script body mutations
ΔMCP           = Diff(SKILL.md, AGENTS.md, CLAUDE.md, .cursor/rules, mcp.json, tool schemas & annotations)
```

```mermaid
flowchart LR
    Client["npm / pnpm / npx"] -->|"GET packument or .tgz"| Proxy["capgate Proxy (:4873)"]
    Proxy -->|"Streaming JSON rewrite + ETag/304 cache"| PackCache["packRespCache + packCache"]
    Proxy -->|"5-tuple SHA-256 singleflight + memBudget"| SF["singleflight.Group"]
    SF -->|"SSRF IP-pinned fetch + same-origin auth + forced Accept: application/json"| Upstream["registry.npmjs.org"]
    Upstream -->|"Bounded gzip/tar (SRI, duplicate-path & manifest-ID verified)"| Analyzer["lexer + capability delta + mcpdiff"]
    Proxy -->|"1.5s MAL-* + CVE lookup per requested version and baseline (osv-fail-mode open or closed)"| OSV["api.osv.dev"]
    Store["CAS Store (~/.capgate, OS kernel locks)"] -->|"Strictly older ADMITTED/APPROVED v_prev"| Analyzer
    Analyzer --> Policy["policy.Engine.Evaluate"]
    OSV --> Policy
    Policy -->|"ALLOW_FAST_LANE / APPROVED / WARN"| Allow["200 OK stream .tgz"]
    Policy -->|"QUARANTINE"| Block["403 Forbidden + ForensicLines + dist-tags.latest rewrite"]
    Store -->|"MAL-* advisory on record while OSV gives no answer"| Block
    Allow & Block --> Audit["Fail-closed O(1)-tail SHA-256 audit.jsonl + decisions.json"]
```

### Explicit Cold-Cache Trust Bootstrap

Observing or fingerprinting an artifact (`OBSERVED`) never makes it a trusted baseline, and `ALLOW_WARN` decisions (`WARNED`) never promote to a baseline without explicit SHA-512 approval. On a cold cache, an unseen predecessor earns baseline trust only through one of four explicit roots:

1. **Explicit SHA-512 Approval (`APPROVED`):** Operator approved the exact digest via `capgate approve <pkg>@<ver> --sha512 <hex>`.
2. **Lockfile TOFU Seed (`lockfile_seed`):** Operator seeded existing lockfile SHA-512 hashes via `capgate seed --lockfile package-lock.json`.
3. **Standalone Clean Admission (`standalone_clean`):** Predecessor holds no sensitive/coupled capabilities, hooks, native binaries, or disqualifiers. If it was published less than 72h ago (or its publish time is unknown), it must also earn `ALLOW_FAST_LANE` against an anchor release that has been public for at least 72h, so a burst of copies of the same payload cannot vouch for itself. That check compares the predecessor with the anchor rather than with its own predecessor, so a capability the anchor already had does not count against it even if a release in between dropped it. With `--require-publish-timestamps=false`, an undated anchor must itself pass verification. The proxy follows up to four predecessor candidates. On an undated registry, seed a reviewed lockfile or approve a release to establish a baseline on a cold cache. If that anchor's tarball cannot be downloaded, the walk skips it and keeps looking for an older baseline instead of failing the install; if none qualifies, the requested version is evaluated with no baseline. A package left without a baseline is still not judged as brand-new if it has an older release published at least 72h ago (with `--require-publish-timestamps=false`, an older release with no publish time also counts): the slopsquatting and brand-new rules then do not apply, and all of its capabilities count as newly added. An aged release that has an OSV `MAL-*` advisory, or that is quarantined, blocked, revoked or warned without an approval, does not count, so a look-alike whose only aged release is flagged as malware is still checked as brand-new. If OSV cannot answer for an aged release, it counts under `--osv-fail-mode open` (the default), and the install is answered with 503 under `closed`. At most four aged releases are looked up, newest first; if all four are flagged, the package is checked as brand-new.
4. **Aged Continuity Anchor (`aged_anchor_verified`):** Predecessor holding established sensitive capabilities (e.g. `axios`, `@aws-sdk/*`, `sharp`) passes OSV `MAL-*` screening and exhibits zero capability escalation against an older anchor release aged `>= 72h` (verified using `capgate`'s own `Accept: application/json` full packument fetch so abbreviated `pnpm` clients cannot strip `time` metadata).

---

## CLI Reference

```text
Usage:
  capgate start [--addr 127.0.0.1:4873] [--upstream https://registry.npmjs.org] [--data-dir ~/.capgate]
                [--profile balanced|strict|audit-only] [--policy policy.json] [--osv=true]
                [--osv-fail-mode open|closed] [--fail-mode closed|open] [--require-publish-timestamps=true]
                [--allow-young-platform-binary=false]
                [--max-cache-mb 1024] [--max-audit-mb 10] [--max-concurrent-fetches 32] [--max-inflight-mb 320]
                [--max-memory-mb 512]
                [--max-packument-mb 64] [--max-tarball-mb 48] [--max-uncompressed-mb 256]
                [--max-files 12000] [--max-file-mb 16]
                [--max-file-tokens 4000000] [--max-archive-tokens 32000000]
                [--allow-private-upstream=false] [--allowed-tarball-hosts ""]
                [--trust-proxy-headers=false] [--log-format text|json]
  capgate run [proxy flags...] [--max-memory-mb 384] [--ignore-scripts=true] [--fail-on-quarantine=true] [--allow-young-platform-binary=false] -- <cmd> [args...]
  capgate inspect <tarball.tgz> [--max-file-tokens 4000000] [--max-archive-tokens 32000000] [--json|--sarif]
  capgate diff <prev.tgz> <new.tgz> [--profile balanced|strict|audit-only] [--policy policy.json] [--allow-young-platform-binary=false] [--flow-diff off|shadow|warn|enforce] [--json|--sarif]
  capgate lockdiff (<base-lockfile> <head-lockfile> | --base <git-ref> [--head <git-ref>] [--lockfile package-lock.json]) [--offline] [--profile balanced|strict|audit-only] [--compare-profile strict] [--policy policy.json] [--allow-young-platform-binary=false] [--flow-diff off|shadow|warn|enforce] [--registry https://registry.npmjs.org] [--osv=true] [--concurrency 8] [--fetch-timeout 60s] [--max-inflight-mb 256] [--json|--sarif|--markdown]
  capgate scan [--lockfile package-lock.json] [--osv=true] [--osv-fail-mode closed|open] [--fail-on-cve=false] [--data-dir ~/.capgate] [--json|--sarif|--markdown]
  capgate explain [--last | <pkg>@<ver> | <review-id>] [--lockfile package-lock.json] [--json] [--data-dir ~/.capgate]
  capgate doctor [--data-dir ~/.capgate] [--osv=true] [--json]
  capgate seed --lockfile package-lock.json [--data-dir ~/.capgate] [--json]
  capgate approve (<pkg>@<ver> | <review-id>) [--sha512 <hex>] [--ttl 24h] [--by user] [--reason "..."] [--data-dir ~/.capgate]
  capgate revoke <pkg>@<ver> [--data-dir ~/.capgate]
  capgate clear-malware-mark <pkg>@<ver> --reason "..." [--by user] [--data-dir ~/.capgate]
  capgate allowlist [--json] [--data-dir ~/.capgate]
  capgate audit [--limit 20] [--verify] [--json] [--data-dir ~/.capgate]
  capgate bench [--concurrency 50] [--json]
  capgate replay [--profile balanced|strict] [--flow-diff off|shadow|warn|enforce] [--json]
  capgate calibrate [--packages "..."] [--packages-file list.txt] [--pairs 3] [--concurrency 8] [--profile balanced|strict] [--json]
  capgate version
```

`--max-memory-mb` sets the Go soft heap limit (`0` turns it off, and so does a value too large to count in bytes, with a warning). When the flag is not given and `GOMEMLIMIT` is set to a non-empty value, the environment value is used instead.

`capgate lockdiff` and `capgate scan` use distinct exit codes for CI automation: `0` when the check completes cleanly, `1` when a valid report contains blocking security findings, and `2` on operational errors (missing/malformed lockfile, invalid flags/git ref, zero active scan sources, or OSV outage under fail-closed mode).

---

The default in-flight budget is 320 MiB. Package metadata has a dedicated share (64 MiB by default), leaving 256 MiB for archives. A scan or inspection whose estimated working set exceeds the archive share receives HTTP 502. Queued archives use temporary files in the data directory, limited to one per concurrent target or predecessor slot. Token limits apply independently. The reservation estimates analysis memory. The Go heap soft limit and the container memory limit apply to the process as a whole.

## Comparing destinations across upgrades

By default, capgate records changes to constant destinations at supported network, mail and code-loading calls in shadow mode. To review a pair, run `capgate diff prev.tgz next.tgz --flow-diff shadow --json`. For the proxy, set `flow_diff` in the policy file. The `warn` and `enforce` modes are opt-in. Missing or incomplete comparisons limit coverage. [Modes, evidence and rollout](docs/FLOWDIFF.md)

## Known limitations

`capgate` is a fast static capability admission gate, **not** a runtime JavaScript sandbox or distributed consensus system. Operators should understand these explicit boundaries:

- **Capability reuse.** A change inside a file that already has the same privileges and destinations can keep the same fingerprint. Static analysis follows supported literal module edges and bounded flows. Runtime resolution, computation and execution can add behavior the fingerprint cannot see. Download tracking has bounded propagation within one source file. Coverage is incomplete for shell scripts invoked by hooks, closures, properties and data passed between files.
- **First publishes.** Without a trusted predecessor, policy evaluates the requested tarball on its own. With OSV enabled, the proxy checks the target version on fresh and cached requests. A known malware mark is durable. With the default `--osv-fail-mode open`, an outage can leave a previously unseen advisory unknown. Choose `closed` to require an answer. [Malware advisory handling](internal/proxy/advisories.go)
- **Added registry dependencies.** On upgrades with a verified predecessor, the proxy checks the release history of newly declared dependencies, including optional dependencies and retargeted npm aliases. Both profiles quarantine when a new dependency has no releases or only releases younger than 72 hours. An established addition with no literal import, or a registry that omits dates, triggers a warning. The proxy checks at most 128 added edges per upgrade. A registry outage returns HTTP 503 in fail-closed mode. Offline diffs and calibration can identify declarations and literal imports. Package age requires registry metadata.
- **Runtime-Registered MCP Tools:** `capgate` statically diffs bundled `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `mcp.json`, and literal `server.tool(...)` / `registerTool(...)` schemas. MCP servers that fetch or synthesize tool descriptions dynamically at runtime can evade static diffs.
- **Static JS Analysis Scope:** Custom JS bytecode VMs or low-entropy runtime decoders that never reference `globalThis[...]`/`process[...]`/`eval`/`Function` cannot be resolved statically. Newly introduced ordinary C2 domains inside an already-coupled file are logged in `NewEgressHosts` and SARIF; auto-blocking them requires `quarantine_new_egress_hosts: true` + `allowed_egress_hosts` in `policy.json`.
- **Single-Node Storage Locking:** `decisions.json`, `approvals.json`, and `audit.jsonl` use OS kernel advisory locks (`flock` on Unix, `LockFileEx` on Windows). They are safe across multiple local processes on one host, **not** across multi-replica containers sharing NFS/EFS. Each process caches rewritten package metadata for 30 seconds by default. When one process records a malware mark, another can still advertise that version as latest until its cached response expires. The tarball request checks the durable mark. Next time the metadata is rebuilt, it also checks the mark. Multi-replica deployments should run a single stateful proxy or front a shared read-through cache with centralized persistence.
- **External Audit Head Anchoring:** `audit.jsonl` is SHA-256 hash-chained and verified fail-closed at startup and via `capgate audit --verify`. To detect full-file rewrite by a compromised host/root user, ship audit records or periodic head hashes to an external append-only sink (SIEM, S3 Object Lock, or WORM storage).
- **Proxy Auth & Upstream Token Forwarding:** `capgate` binds to `127.0.0.1:4873` by default; `/healthz` and `/metrics` are unauthenticated local endpoints, and `approve`/`revoke`/`seed` are gated by OS filesystem permissions (`0700`/`0600`) on `--data-dir`. Client `Authorization` / `Npm-Auth-Type` headers are forwarded **same-origin only** to the configured upstream registry and stripped on cross-origin tarball CDN redirects.

---

## Documentation & Roadmap

- **[CI & Automation Recipes (`docs/CI_RECIPES.md`)](docs/CI_RECIPES.md)** — copy-pasteable GitHub Actions workflows for PR comments (`lockdiff --markdown`), daily lockfile monitoring (`scan`), and IDE checks (`doctor`).
- **[Changelog (`CHANGELOG.md`)](CHANGELOG.md)** — chronological release history (`v0.4.0`–`v1.1.1`).
- **[Technical Whitepaper (`docs/WHITEPAPER.md`)](docs/WHITEPAPER.md)** — formal $\Delta\text{Cap}^+$ model, Guardrail Catalog, and evaluation methodology.
- **[Threat Model (`docs/THREAT_MODEL.md`)](docs/THREAT_MODEL.md)** — trust boundaries, attacker scenarios, and residual risks.
- **[Architecture & Scaling Guide (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)** — internals and scaling path.
- **[Engineering Case Studies (`docs/CASE_STUDIES.md`)](docs/CASE_STUDIES.md)** — concrete failure → fix → proof narratives.
- **[Reproducible Air-Gapped Benchmark (`bench/datadog/README.md`)](bench/datadog/README.md)** — Docker-isolated malware evaluation.
- **Architecture Decision Records:** [ADR-001](docs/adr/ADR-001-zero-wait-capability-delta.md) · [ADR-002](docs/adr/ADR-002-go-zero-dep-cas-jsonl.md) · [ADR-003](docs/adr/ADR-003-static-lexer-over-sandbox.md) · [ADR-004](docs/adr/ADR-004-mcp-rugpull-defense.md) · [ADR-005 (PyPI & ML Ecosystem Roadmap)](docs/adr/ADR-005-pypi-ml-ecosystem-roadmap.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
