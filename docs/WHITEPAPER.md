> [!NOTE]
> **Historical Technical Report (`v0.8.0` / `AnalyzerVersion = 6`, originally published under the `capgate` name):**
> This historical report includes a correction to the interpretation of the v0.8.0 evaluation. The project has since been renamed to **Douse** and advanced to `AnalyzerVersion = 22` with streaming archive staging, streaming packument decoding, and expanded loader/flow-diff coverage. For current architecture, CLI usage, and verification history, see [ARCHITECTURE.md](ARCHITECTURE.md), [CLI.md](CLI.md), and [research/VERIFICATION_HISTORY.md](research/VERIFICATION_HISTORY.md#phase-1-verification).
>
> The detection figures below are from the v0.8.0 run. The same harness with analyzer 21 quarantines 83 of the 100 Datadog malware archives in balanced (95% interval 74.2% to 89.8%) and 90 in strict (82.4% to 95.1%); see [BENCHMARKS.md](BENCHMARKS.md). The balanced interval now overlaps GuardDog's threat-rule interval (55.9% to 75.2%), so the non-overlapping intervals reported in section 5.2 hold for v0.8.0 only. Section 5.2 lists which samples moved.

# Douse (formerly `capgate`): Structural Capability-Delta ($\Delta\text{Cap}^+$) Security Proxy for `npm` and MCP Ecosystems

This report describes v0.8.0 and analyzer 6. The latency measurements for GuardDog include Python and Semgrep startup. Malware recall uses single-version archives. Phase 1 verification results are archived in [the verification history](research/VERIFICATION_HISTORY.md#phase-1-verification).

**Technical Whitepaper, Guardrail Reference & Production Evaluation Report (`v0.8.0`)**

> **Repository:** [Douse (formerly Capgate)](https://github.com/akhilkinnera01/douse)
> **Implementation:** Zero third-party Go dependencies (Go 1.26 stdlib only) · `17.9 MB` digest-pinned non-root distroless container · `AnalyzerVersion = 6`  
> **Evaluation Corpus:** **905** real consecutive npm release pairs (185 packages) · **100** real Datadog npm malware archives (pinned commit `72c723be5470`) · **20** head-to-head benign pairs (both delta & symmetric single-version modes) · **22** author-authored evasion regression vectors · **3.09M+** native Go fuzz executions · **200-worker** thundering-herd load test  
> **Reproducibility:** Full air-gapped Docker harness checked into [`bench/datadog/`](../bench/datadog/README.md) (`make bench-datadog`) and calibration list in [`bench/calibration/packages.txt`](../bench/calibration/packages.txt) (`make calibrate-large`)

---

## Abstract

Time-based npm publish cooldowns (`minimumReleaseAge: 72h`) force engineering teams into a false dichotomy between supply-chain security and operational velocity: they stall daily legitimate releases and **block emergency CVE patches for three days**, yet are bypassed cleanly by patient sleeper attacks (`>72h`) and compromised CI pipelines carrying valid Sigstore OIDC provenance. Conversely, single-version static scanners (such as Datadog GuardDog) evaluate each tarball in isolation and suffer severe false-positive rates (**25.0%–85.0% FPR**) on capability-rich packages (`vite`, `dotenv`, `fastify`, `dayjs`, `@modelcontextprotocol/sdk`), making hard-blocking inline enforcement impractical.

**`capgate`** introduces **Structural Capability Delta ($\Delta\text{Cap}^+$)** at the HTTP registry proxy boundary. Instead of gating on package age or flagging static capabilities in isolation, `capgate` fingerprints consecutive **verified trusted** versions using a zero-dependency streaming tarball inspector and JS/TS structural lexer, computing a six-dimensional security delta across:

1. **Package Capability Escalation ($\Delta\text{Cap}$)** across a 10-bit capability lattice (including `DYNAMIC_REFLECTION`) with behavioral source–sink coupling,
2. **Full Coupled-File Set Diffing ($\Delta\text{FileCoupling}$)** with Rollup/Vite/esbuild Base64URL and hex chunk-hash normalization,
3. **Static Egress Sink Escalation ($\Delta\text{Egress}$)** with declarative `quarantine_new_egress_hosts` + `allowed_egress_hosts` policies,
4. **First-Class Non-Registry Dependency Deltas ($\Delta\text{Deps}$)** independently tracking URL, `git+`, and tarball dependency specs,
5. **Registry-Executable Lifecycle Script Mutations ($\Delta\text{Scripts}$)** (`preinstall`, `install`, `postinstall`), and
6. **Semantic Agentic / MCP Rug-Pull Diffing ($\Delta\text{MCP}$)** across `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `mcp.json`, and registered MCP tool input/output schemas and privilege annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) with bounded order-preserving LCS alignment.

In Docker-verified benchmarks (`v0.8.0`, `AnalyzerVersion = 6`, all CIs exact two-sided **95% Clopper–Pearson**):

| Headline Metric | `capgate v0.8.0` (`balanced`) | `capgate v0.8.0` (`strict`) | GuardDog 3.2.0 (`threat-*`) | GuardDog 3.2.0 (`all rules`) |
| :--- | :---: | :---: | :---: | :---: |
| **Live Production Calibration (`N=905` pairs, 185 pkgs)** | **97.0% fast-lane** · **1.77% quar.** `[1.01%, 2.86%]` | **97.0% fast-lane** · **2.98% quar.** `[1.98%, 4.31%]` | n/a | n/a |
| **Datadog Head-to-Head (`N=20` benign, delta mode)** | **0.0%** `[0.00%, 16.84%]` *(0/20)* | **10.0%** `[1.23%, 31.70%]` *(2/20)* | 25.0% `[8.66%, 49.10%]` *(5/20)* | 85.0% `[62.11%, 96.79%]` *(17/20)* |
| **Symmetric Single-Version Baseline (`N=20` benign, no `v_prev`)** | 70.0% `[45.72%, 88.11%]` *(14/20)* | 100.0% `[83.16%, 100.0%]` *(20/20)* | 25.0% `[8.66%, 49.10%]` *(5/20)* | 85.0% `[62.11%, 96.79%]` *(17/20)* |
| **Datadog Real Malware (`N=100`, pinned `72c723be5470`)** | **87.0%** `[78.80%, 92.89%]` *(87/100)* | **92.0%** `[84.84%, 96.48%]` *(92/100)* | 66.0% `[55.85%, 75.18%]` *(66/100)* | 78.0% `[68.61%, 85.67%]` *(78/100)* |
| **Air-Gapped Static Scan Latency (`p50` / `p95` / `p99`)** | **4.7 / 191.1 / 759.8 ms** | **4.7 / 191.1 / 759.8 ms** | 513.3 / 1,468.0 / 3,294.1 ms | 513.3 / 1,468.0 / 3,294.1 ms |
| **Author-Authored Evasion Regression Suite (`N=22`)** | **20 / 22 (90.9%)** | **22 / 22 (100.0%)** | 9 / 22 (40.9%) | 9 / 22 (40.9%) |

*(Methodology transparency: The primary comparison reflects each tool's real deployment model, meaning delta-aware upgrades for `capgate` and stateless scanning for GuardDog. The symmetric single-version row shows both tools without predecessor history on the identical `N=20` benign tarballs. The 22-vector red-team suite was written by the `capgate` authors as regression tests and is reported separately from the independent Datadog malware corpus.)*

---

## 1. Problem Statement & Threat Landscape

Modern JavaScript and AI-agentic development exposes six structural failure modes in conventional npm supply-chain defenses:

1. **The CVE Emergency Patch Paradox:** Time-based publish cooldowns (`minimumReleaseAge: 72h`) treat a critical security patch (`lodash@4.18.1` fixing `CVE-2026-2950`) identically to a malicious takeover, blocking remediation for 72 hours and training developers to bypass policy.
2. **Sleeper Updates & OIDC Provenance Camouflage:** Compromised maintainer accounts or poisoned GitHub Actions CI workflows (`pull_request_target`, cache poisoning) publish malicious tarballs with **100% valid Sigstore OIDC attestations** and wait past 72-hour cooldown windows.
3. **Single-Version Alert Fatigue:** Static scanners inspect a single tarball without historical baseline. Legitimate infrastructure packages (`vite`, `dotenv`, `fastify`, `@modelcontextprotocol/sdk`) naturally read `process.env`, spawn build processes, or access the filesystem, triggering 25%–85% false positives and preventing teams from enforcing `403` blocking mode.
4. **Capability Shadowing on Privileged Packages:** Naive package-level capability diffing ($\text{Cap}(v_{\text{new}}) \setminus \text{Cap}(v_{\text{prev}})$) catches `left-pad` adding `fetch()`, but fails when an *already-privileged* package like `axios` or `@anthropic-ai/sdk` is trojanized to exfiltrate secrets to a new C2 IP/webhook, adds a *second* coupled module when one already existed, or smuggles a non-registry URL dependency into a package that already had an install hook.
5. **Cold-Cache Double-Publish Baseline Laundering:** If a proxy naively trusts any historical registry version it fetches as `v_prev` without verifying trust state and temporal continuity, an attacker with publish access can ship malicious `v1.0.1` followed immediately by `v1.0.2`, laundering `v1.0.1`'s capabilities into `v1.0.2`'s baseline so $\Delta\text{Cap}(v1.0.1 \to v1.0.2) = \emptyset$.
6. **The Agentic / MCP Supply-Chain Surface:** Developers routinely execute `npx -y <mcp-server>@latest` and install npm packages bundling `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `mcp.json`, and registered MCP tool schemas. A silent update flipping `readOnlyHint: true -> false`, adding `destructiveHint: true`, requesting a `credentialToken` input parameter, or injecting hidden bidirectional Unicode (`U+202E`) hijacks coding agents without changing JavaScript network/exec capabilities.

---

## 2. Formal Model: Structural Capability Delta ($\Delta\text{Cap}^+$) & Trust Lifecycle

### 2.1 Capability Bitmask Lattice (`AnalyzerVersion = 6`)

For each package tarball version $v$, `capgate` statically extracts a deterministic **10-bit** capability vector $C(v) \subseteq \mathcal{C}$ without executing JavaScript or unpacking archives to disk (excluding compile-time-only TypeScript ambient `.d.ts`/`.d.mts`/`.d.cts` declarations):

$$\mathcal{C} = \{\underbrace{\texttt{ENV\_ACCESS}, \texttt{SECRET\_PATHS}}_{\text{Sources } (\mathcal{S})}, \underbrace{\texttt{NET\_EGRESS}, \texttt{CODE\_EXEC}}_{\text{Sinks } (\mathcal{K})}, \texttt{INSTALL\_HOOK}, \texttt{PHANTOM\_GYP}, \texttt{NATIVE\_BINARY}, \texttt{OBFUSCATION}, \texttt{MCP\_RUG\_PULL}, \texttt{DYNAMIC\_REFLECTION}\}$$

Each `Fingerprint` persists:

- **Per-File Capability Map:** $F(v): \text{path} \mapsto c \subseteq \mathcal{C}$
- **Normalized External Egress Hosts:** $E(v)$ and **High-Risk Suspicious Egress Sinks:** $E_{\text{susp}}(v)$ (raw public IPv4/IPv6 URLs via `net/netip`, Discord/Telegram webhooks, OAST/Burp/Interactsh/Canarytoken domains, public tunnels, paste bins)
- **Non-Registry Dependency Map:** $D_{\text{ext}}(v)$ (`https://`, `http://`, `git+`, `github:`, `file:`, `.tgz` specs across `dependencies`, `optionalDependencies` and `peerDependencies`)
- **Registry-Executable Install Scripts:** $L(v)$ (`preinstall`, `install`, `postinstall` only, excluding publish/git-only `prepublish` and `prepare` per `npm/arborist`)
- **Bundled Agent & Semantic MCP Artifacts:** $M(v)$ (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `copilot-instructions.md`, `llms.txt`, `mcp.json`, server `instructions`, and AST-extracted `server.tool(...)`/`registerTool(...)` descriptions, input/output schema fields, required params, and `readOnlyHint`/`destructiveHint`/`openWorldHint`/`idempotentHint` annotations)

### 2.2 Explicit Trust State Machine (`TrustState`, `CG-01` & `CG-02`)

Observing or fingerprinting a tarball (`OBSERVED`) never grants it authority to serve as a future baseline. Every package version's durable security state is recorded in `decisions.json` (independent of `audit.jsonl` rotation):

$$\text{TrustState} \in \{\texttt{OBSERVED}, \texttt{ADMITTED}, \texttt{APPROVED}, \texttt{QUARANTINED}, \texttt{REVOKED}\}$$

A predecessor $v_{\text{prev}}$ is eligible as a baseline for $v_{\text{new}}$ **if and only if**:
1. $\text{semver}(v_{\text{prev}}) < \text{semver}(v_{\text{new}})$ strictly (preventing newer-version fallback during rollbacks or historical installs, `CG-02`),
2. $v_{\text{prev}}$ is NOT `QUARANTINED` or `REVOKED`, and
3. Either $v_{\text{prev}}$ is locally `ADMITTED`/`APPROVED` in `decisions.json`, **or** on a cold cache it passes independent predecessor admission verification (`verifyPredecessorTrust`), including rejecting malicious hooks/Phantom Gyp/suspicious egress/non-registry deps and verifying a **72-hour temporal continuity anchor** (`selectContinuityAnchor`) for persistent high-risk traits, defeating rapid-fire double/triple-publish baseline laundering.

### 2.3 Six-Dimensional Delta Function ($\Delta\text{Cap}^+$)

Given a verified trusted predecessor $v_{\text{prev}}$ and an incoming release $v_{\text{new}}$:

1. **Capability Set Escalation:**
   $$\Delta\text{Cap} = C(v_{\text{new}}) \setminus C(v_{\text{prev}})$$
2. **Behavioral Source–Sink Coupling:**
   $$\text{Coupled}(v_{\text{prev}}, v_{\text{new}}) \iff (\Delta\text{Cap} \cap \mathcal{S} \neq \emptyset \land C(v_{\text{new}}) \cap \mathcal{K} \neq \emptyset) \;\lor\; (C(v_{\text{new}}) \cap \mathcal{S} \neq \emptyset \land \Delta\text{Cap} \cap \mathcal{K} \neq \emptyset)$$
3. **Full Normalized Coupled-File Set Diff ($\Delta\text{FileCoupling}$, `CG-03`):**
   $$\text{FileCoupled}(v) = \{ \text{norm}(f) \mid f \in \text{dom}(F(v)) \land F(v)[f] \cap \mathcal{S} \neq \emptyset \land F(v)[f] \cap \mathcal{K} \neq \emptyset \}$$
   $$\Delta\text{FileCoupling} = \text{FileCoupled}(v_{\text{new}}) \setminus \text{FileCoupled}(v_{\text{prev}})$$
   where $\text{norm}(f)$ masks bundler chunk-hash rotations (hex and 8-char Rollup/Vite/esbuild Base64URL suffixes such as `base.CYbb9pQW.js -> base.*.js` and `register-loq3nxmB.mjs -> register-*.mjs`). Adding a *second* coupled file to an already-coupled SDK is caught even when $|\text{FileCoupled}(v_{\text{prev}})| \ge 1$ (quarantined in `strict`; triaged in `balanced` based on whether new egress/secrets/obfuscation accompany it).
4. **Static Egress Sink Escalation ($\Delta\text{Egress}$, `CG-11`):**
   $$\Delta E_{\text{susp}} = E_{\text{susp}}(v_{\text{new}}) \setminus E_{\text{susp}}(v_{\text{prev}}), \qquad \Delta E_{\text{all}} = E(v_{\text{new}}) \setminus E(v_{\text{prev}})$$
   Suspicious sinks (raw public IPs, Discord/Telegram webhooks, OAST/C2) quarantine unconditionally; organizations can additionally enable `quarantine_new_egress_hosts: true` with an `allowed_egress_hosts` exact/suffix allowlist.
5. **First-Class Non-Registry Dependency Delta ($\Delta\text{Deps}$, `CG-04`):**
   $$\Delta D_{\text{ext}} = \{ (k, u) \in D_{\text{ext}}(v_{\text{new}}) \mid D_{\text{ext}}(v_{\text{prev}})[k] \neq u \}$$
   Unconditionally quarantined even when $v_{\text{prev}}$ already held `INSTALL_HOOK | NET_EGRESS`.
6. **Lifecycle Script Mutations ($\Delta\text{Scripts}$) & Semantic MCP Rug-Pull Diff ($\Delta\text{MCP}$, `CG-07`):**
   Flags body changes to `preinstall`/`install`/`postinstall`, shell downloaders, newly added Markdown/rule imperatives or hidden bidi/zero-width Unicode using bounded order-preserving LCS alignment, and semantic MCP schema privilege escalations (`readOnlyHint` flipped off, `destructiveHint`/`openWorldHint` enabled, or sensitive credential parameters added).

### 2.4 Two-Sided OSV CVE Remediation Verification

Rather than assuming any package with an OSV record is a safe CVE patch, `capgate` queries `api.osv.dev` for **both** `v_prev` and `v_next` (bounded 1.5s fail-open with TTL cache) and classifies every transition as:
- `CVE_REMEDIATED` (`v_prev` vulnerable, `v_next` fixed),
- `CVE_PERSISTS` (still vulnerable in `v_next`), or
- `CVE_INTRODUCED` (newly vulnerable in `v_next`).

---

## 3. Production Guardrail Catalog (`v0.8.0`)

Every security guardrail in `capgate v0.8.0` is enforced in pure Go stdlib (zero external dependencies) and verified by automated race, chaos, or fuzz tests:

| Layer | Guardrail | Audit ID / Threat Mitigated | Primary Implementation | Automated Proof |
| :--- | :--- | :--- | :--- | :--- |
| **Network / SSRF** | `net.Dialer.Control` pre-connect IP filter + unconditional cloud metadata lock (`169.254.0.0/16`, `fe80::/10`) | DNS rebinding, loopback/RFC1918/CGNAT pivot, IMDS credential theft | [`internal/proxy/ssrf.go`](../internal/proxy/ssrf.go) | `ssrf_test.go` |
| **Network / Auth** | Per-hop redirect host allowlist, HTTPS downgrade block, same-origin tarball auth forwarding, cross-origin credential stripping, SHA-256 auth-partitioned `packCache` | Open-redirect SSRF, private registry auth breakage & cross-tenant cache leak (`CG-06`) | [`internal/proxy/proxy.go`](../internal/proxy/proxy.go), [`internal/proxy/ssrf.go`](../internal/proxy/ssrf.go) | `phase3_proxy_test.go`, `admission_test.go` |
| **Concurrency / DoS** | 5-tuple `SHA-256(origin\|pkg\|ver\|digest\|authScope)` singleflight, cancellable `256 MiB` global `byteBudget`, `64 MiB` byte-bounded `packCache`, deadlock-free `fetchSem` | Request identity collision (`CG-06`), multi-tarball OOM (`CG-13`), cache memory growth (`CG-14`), thundering herd | [`internal/proxy/proxy.go`](../internal/proxy/proxy.go), [`internal/proxy/budget.go`](../internal/proxy/budget.go) | `phase3_proxy_test.go`, `stress_test.go` |
| **Trust & Baseline** | Explicit `TrustState` ledger (`decisions.json`), strict older semver ordering, cold-cache `verifyPredecessorTrust` + 72h temporal continuity anchor | Double/triple-publish laundering (`CG-01`), rollback newer-version baseline (`CG-02`), audit-rotation amnesia (`CG-15`) | [`internal/store/decisions.go`](../internal/store/decisions.go), [`internal/store/store.go`](../internal/store/store.go), [`internal/proxy/proxy.go`](../internal/proxy/proxy.go) | `trust_test.go`, `trust_model_test.go` |
| **Archive Parser** | Streaming `io.LimitReader` (`20 MiB` compressed / `100 MiB` raw / `5 MiB` file / `5,000` entries), symlink/traversal reject, `ErrDuplicatePath`, manifest `name`/`version` match | Zip bombs, tar-slip, duplicate-entry parser differentials, cross-package tarball spoofing | [`internal/tarball/tarball.go`](../internal/tarball/tarball.go), [`internal/proxy/proxy.go`](../internal/proxy/proxy.go) | `duplicate_test.go`, `tarball_test.go`, `FuzzInspectBytes` |
| **Static Lexer & Analyzer** | Unicode escape decode (`ev\u0061l`), array-join/`.reverse().join()`, `const` propagation, static `base64`/`hex` decode, `CapDynamicReflection` (`globalThis[...]` + array `fromCharCode`), `.d.ts` skip, `AnalyzerVersion = 6` | Static evasion & sparse `fromCharCode` + `globalThis[...]` bypasses | [`internal/lexer/lexer.go`](../internal/lexer/lexer.go), [`internal/capability/analyzer.go`](../internal/capability/analyzer.go), [`internal/capability/deltaplus.go`](../internal/capability/deltaplus.go) | `evasion_test.go`, `deltaplus_test.go`, `phase2_test.go`, `FuzzExtractTokens` |
| **$\Delta\text{Cap}^+$ Invariants** | Full normalized coupled-file set diff (`nextCoupled \ prevCoupled`), first-class `NonRegistryDeps` delta, declarative `quarantine_new_egress_hosts` + `allowed_egress_hosts`, two-sided OSV | Capability shadowing (`CG-03`), URL/git dep smuggling (`CG-04`), custom C2 egress (`CG-11`) | [`internal/capability/analyzer.go`](../internal/capability/analyzer.go), [`internal/policy/policy.go`](../internal/policy/policy.go), [`internal/policy/config.go`](../internal/policy/config.go) | `phase2_test.go`, `phase2_policy_test.go` |
| **Agentic / MCP** | Semantic tool input/output/required schema + `readOnlyHint`/`destructiveHint`/`openWorldHint` + `instructions` diff, bounded order-preserving LCS Markdown/rules diff | MCP schema privilege escalation & prompt injection (`CG-07`) | [`internal/capability/mcp.go`](../internal/capability/mcp.go), [`internal/mcpdiff/mcpdiff.go`](../internal/mcpdiff/mcpdiff.go) | `mcp_schema_test.go`, `mcpdiff_test.go`, `FuzzDiffArtifacts` |
| **Storage & Audit** | `0700`/`0600` perms, zero-dep OS kernel advisory locks (`Flock`/`LockFileEx`), read-side SHA-512 check, `256 MiB` fingerprint LRU + `50,000` index cap, fail-closed $O(1)$-tail SHA-256 `audit.jsonl` | Lock loss (`CG-09`), $O(N)$ audit append (`CG-10`), silent chain reset (`CG-05`), unbounded disk growth (`CG-08`) | [`internal/store/file_lock_unix.go`](../internal/store/file_lock_unix.go), [`internal/store/file_lock_windows.go`](../internal/store/file_lock_windows.go), [`internal/store/audit_chain.go`](../internal/store/audit_chain.go), [`internal/store/store.go`](../internal/store/store.go) | `phase3_store_test.go`, `store_test.go` |
| **Build & CI Supply Chain** | Digest-pinned `Dockerfile` (`@sha256`), 40-char commit-SHA pinned GitHub Actions, OASIS SARIF 2.1.0, Prometheus `/metrics`, non-root distroless (`17.9 MB`) | Mutable base-image / CI action tag tampering, container privilege escalation | [`Dockerfile`](../Dockerfile), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`internal/sarif/sarif.go`](../internal/sarif/sarif.go) | `sarif_test.go`, CI `403` gate, cross-OS vet |

---

## 4. Industry Standard Comparison Matrix

> [!NOTE]
> This v0.8.0 matrix is superseded by [COMPARISON.md](COMPARISON.md). The `capgate` cells in the three "Defeats" rows describe what the design targets, not measured outcomes: recall on real compromised release pairs has not been measured, and [THREAT_MODEL.md](THREAT_MODEL.md#4-mitigations--explicit-residual-risks) lists the residual risks, such as malicious logic added inside an already-coupled file without a new capability. The competitor cells were the authors' assessment at the time; values such as "Low (cloud-tuned)", "<10 ms" and "~50 ms" have no recorded measurement behind them.

| Dimension | **`capgate v0.8.0`** | **Datadog GuardDog 3.2.0** | **npm / pnpm 72h Cooldown** | **Socket.dev (Commercial)** | **Sigstore / npm Provenance** | **OSV / Snyk / `npm audit`** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Deployment Model** | Inline HTTP proxy + CLI | Offline CLI scanner | Registry client config | Cloud SaaS + GitHub App + CLI | Registry cryptographic attestation | Advisory DB lookup |
| **Zero-Minute CVE Patch Fast-Lane** | **Yes** (0 min if $\Delta\text{Cap}^+ = \emptyset$, two-sided OSV verified) | No (flags static caps) | **No** (blocks 72h) | Partial (manual triage) | Yes | Yes |
| **Defeats Sleeper Updates (>72h)** | Designed to (not measured) | Partial (66%–78% recall) | **No** | Yes | **No** | Post-disclosure only |
| **Defeats Compromised CI w/ Valid OIDC** | Designed to (not measured) | Partial | **No** | Yes | **No** | Post-disclosure only |
| **Defeats Capability Shadowing (`axios`)** | Designed to (full coupled-file set + egress + deps; not measured) | Partial (single-version only) | **No** | Yes (deep AST + threat intel) | **No** | **No** |
| **MCP / Agent Schema & `SKILL.md` Rug-Pull** | **Yes** (semantic schema + LCS diff) | **No** | **No** | Emerging | **No** | **No** |
| **Self-Hostable / Air-Gapped / Zero-Dep** | **Yes** (17.9 MB binary, 0 Go deps) | Python + Semgrep (~400 MB) | Built-in | Proprietary SaaS | Registry-coupled | Cloud API / DB |
| **Measured Benign Review/FP Rate** | **1.77%** (`N=905` live) · **0.0%** (`N=20` balanced) | **25.0%** (`threat-*`) / **85.0%** (`all`) | **~80–100%** on fresh releases | Low (cloud-tuned) | 0.0% | Low |
| **Measured p50 / p95 Static Latency** | **4.7 ms / 191.1 ms** | **513.3 ms / 1,468.0 ms** | 0 ms (72h calendar wait) | Cloud API | <10 ms | ~50 ms |
| **Where Complementary Tools Win** | n/a | Mature Python/PyPI/Go rulesets | Catches zero-code typosquats yanked within 72h | Maintainer reputation & cross-ecosystem threat intel | Cryptographic build-to-source binding | Known CVE/GHSA remediation |

---

## 5. Intensive Experimental Evaluation (Docker-Verified `v0.8.0`)

All benchmarks below were executed inside hardened Docker containers. Malware samples were **confined to a disposable Docker volume** and were **never executed**: Stage A decrypted Datadog archives (`password=infected`) in memory inside a non-root container (`UID 10001`, no Node/npm) into a disposable Docker volume; Stage B ran air-gapped (`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid`); Stage C destroyed both the volume and evaluator image automatically.

### 5.1 Large-Scale Live npm Production Calibration (`N = 905` Consecutive Release Pairs)

Executed via `douse calibrate --packages-file bench/calibration/packages.txt --pairs 5 --concurrency 8` (then named `capgate calibrate`) directly against `https://registry.npmjs.org` inside a read-only non-root container across **185 production npm packages** (utilities, HTTP clients, databases, web frameworks, React/Vue/Svelte, bundlers, linters, CLIs, test runners, and AI/MCP/cloud SDKs) with **zero JavaScript execution**.

**Real-World Calibration Engineering Loop (`N = 60` → `N = 905`):**
1. **`v0.3.0` (`N = 60`):** Caught and fixed `function-bind@1.1.2` (`prepublish`) and `uuid@14.0.1/14.0.3` (`prepare`), which never execute on registry tarball installs per `npm/arborist`.
2. **`v0.8.0` Initial `N = 905` Run (`AnalyzerVersion = 5`):** `balanced` quarantined `22/905` (`2.43%`) and `strict` quarantined `42/904` (`4.65%`). Auditing every single alert exposed three concrete bugs:
   - `normalizeCoupledFilePath` split on the first `.` and only matched hex hashes, causing Rollup/Vite/esbuild 8-char Base64URL chunk renames (`base.CYbb9pQW.js`, `register-loq3nxmB.mjs`, `defaultSettingsView-D-g2vrvf.js`) to fire on every release of `tsx`, `vitest`, and `playwright-core`.
   - `isAnalyzableScript` scanned compile-time-only TypeScript `.d.ts` ambient declaration files (flagging `ioredis` `RedisCommander.d.ts:eval(...)`).
   - `isDynamicCharCodeUse` flagged plain scalar `String.fromCharCode(code)` calls in UTF-8/MIME/glob parsers (`minimatch`, `valibot`, `query-string`, `content-type`, `ioredis`, `mysql2`, `nuxt`, `sinon`).
3. **Final Verified `v0.8.0` Result (`AnalyzerVersion = 6`, commit `2867e16`):**

| Policy Profile | Release Pairs (`N`) | Fast-Lane (`ALLOW_FAST_LANE`) | Warn (`ALLOW_WARN`) | Quarantined | Quarantine Rate *(95% CP CI)* | `p50` / `p95` / `p99` Inspect |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`balanced`** | **905** | **878 (97.0%)** | 11 (1.2%) | **16** | **1.77%** `[1.01%, 2.86%]` | **12.14 / 276.70 / 916.97 ms** |
| **`strict`** | **905** | **878 (97.0%)** | 0 (0.0%) | **27** | **2.98%** `[1.98%, 4.31%]` | **11.17 / 264.30 / 762.15 ms** |

*(20 of the 185×5=925 candidate pairs errored cleanly due to fail-closed archive DoS caps on mega-packages (for example, `date-fns` >5,000 files and `next` >20 MiB compressed) or upstream registry timeouts.)*

#### Transparent Taxonomy of All 16 `balanced` Quarantines (`N = 905`)
- **10 Genuine Security-Relevant Capability Escalations (desired human review):**
  - `underscore@1.13.4 -> 1.13.5`: newly introduced `"postinstall": "patch-package"` (`INSTALL_HOOK`).
  - `xml2js@0.6.0 -> 0.6.1`: newly introduced `require("child_process")` + `process.env` + network/reflection.
  - `meow@14.0.0 -> 14.1.0`: newly introduced `import { execFile } from 'node:child_process'` alongside `ENV_ACCESS`.
  - `dotenv-expand@13.0.0 -> 1000.0.0`: anomalous major-version jump adding `child_process` + `SECRET_PATHS` + `OBFUSCATION`.
  - `socket.io@4.8.0`, `socket.io-client@4.8.0`, `morgan@1.12.0`, `sinon@21.1.1`: newly introduced `process.env` access into already-privileged packages.
  - `ws@8.22.0 -> 8.22.1`: newly introduced `require('http')` into `lib/buffer-util.js` (which already read `process.env.WS_NO_BUFFER_UTIL`).
  - `playwright-core@1.63.0 -> 1.64.0`: modified an MCP/agentic artifact (`MCP_RUG_PULL`).
- **6 Benign Code-Shape Reviews (`0.66%` pure-noise rate, resolved via one-time SHA-512 approval):**
  - `react-router@8.5.0`, `webpack@5.112.0`, `vitest@5.0.4` (new coupled module file under `CG-03`).
  - `valibot@1.4.0`, `superagent@10.4.2`, `framer-motion@14.11.0` (legitimate dynamic reflection / `window[method]` / `.map(...fromCharCode...)`).

### 5.2 Air-Gapped Datadog Real Malware (`N = 100`) vs. Benign Releases (`N = 20`) Head-to-Head

Reproducible via `make bench-datadog` ([`bench/datadog/`](../bench/datadog/README.md)): 100 real malicious npm packages deterministically sampled from `DataDog/malicious-software-packages-dataset` at pinned commit `72c723be547033c558244520524b117c8d71663b` (`samples/npm/malicious_intent/*.zip`) alongside 20 latest real consecutive benign npm release pairs, evaluated in the same air-gapped container:

#### A. Standalone malware and benign upgrade cohorts

The v0.8.0 run measured balanced and strict standalone malware recall at 87/100 and 92/100 with an empty predecessor. On genuine benign release pairs, balanced quarantined 0/20 (95% exact interval 0.00%–16.84%) and strict quarantined 2/20 (1.23%–31.70%). These cohorts used different predecessor conditions. The matched single-version controls follow.

The 20 benign pairs are the latest two stable releases of 20 hand-picked, high-churn packages: a convenience sample with no label record, too small to bound a false quarantine rate tightly. A later pre-registered evaluation on independently selected and labeled release pairs measured analyzer 21 at 1 of 124 held-out random pairs quarantined in balanced (Wilson 95% interval 0.1% to 4.4%) and 5 of 124 in strict (1.7% to 9.1%); see [Labeled release pairs](research/LABELED_RELEASE_PAIRS.md). Neither evaluation measures recall on genuine compromised upgrades.

#### B. Symmetric Single-Version Baseline (Apples-to-Apples: No Predecessor History for Either Tool)

| Engine / Profile (Single-Version Only) | Benign FP (`N=20`) | FPR *(95% CP CI)* | Malware TP (`N=100`) | Recall *(95% CP CI)* | Precision | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **GuardDog 3.2.0 (`threat-*` only)** | 5 / 20 | 25.0% `[8.66%, 49.10%]` | 66 / 100 | 66.0% `[55.85%, 75.18%]` | 92.96% | 77.19% |
| **GuardDog 3.2.0 (`all rules`)** | 17 / 20 | 85.0% `[62.11%, 96.79%]` | 78 / 100 | 78.0% `[68.61%, 85.67%]` | 82.11% | 80.00% |
| **`capgate v0.8.0` (`balanced`, empty `v_prev`)** | 14 / 20 | 70.0% `[45.72%, 88.11%]` | 87 / 100 | 87.0% `[78.80%, 92.89%]` | 86.14% | 86.57% |
| **`capgate v0.8.0` (`strict`, empty `v_prev`)** | 20 / 20 | 100.0% `[83.16%, 100.0%]` | 92 / 100 | 92.0% `[84.84%, 96.48%]` | 82.14% | 86.79% |

**Statistical & Architectural Findings:**
- Even with **exact Clopper–Pearson 95% CIs**, `capgate balanced` (`87.0%`, `[78.80%, 92.89%]`) and `strict` (`92.0%`, `[84.84%, 96.48%]`) exceed GuardDog `threat-*` (`66.0%`, `[55.85%, 75.18%]`) by **+21.0 to +26.0 percentage points** with **non-overlapping 95% confidence intervals** in this v0.8.0 run (with analyzer 21, the balanced interval overlaps GuardDog `threat-*`). GuardDog timing included Python and Semgrep startup.
- Comparing the two benign cohorts proves empirically that `capgate`'s low benign FPR comes from **$\Delta\text{Cap}^+$ delta architecture**, not weaker detection rules: without `v_prev`, `capgate` flags 70%–100% of capability-rich packages; with `v_prev`, `balanced` drops benign FP to `0/20` (and `strict` to `2/20`: `dotenv@18.0.10` adding `dist/cli.cjs` and `vite@8.4.0` adding `dist/node/cli.js`, both triaged as `ALLOW_WARN` in `balanced`).

#### Honest False-Negative Error Analysis (`N = 100` Datadog Malware)
- **8 misses in `capgate strict`:**
  - **7 of 8** (`@hd-team/app-dnpkg-beta`, `assistant_mammal_z3n`, `big-nunber`, `com.tencent.puerts.core`, `get-latest-workflow-artifact`, `jenkins-for-jira`, `mirage-veil`) also produced **zero findings in GuardDog 3.2.0 (`all rules`, `gd_rules: []`)**. These are zero-payload dependency-confusion placeholders or transitive-dependency wrappers whose malicious code lives in a separate dependency tarball.
  - **1 of 8** (`dd_023`: `@wizloft/harness@0.1.0-alpha.2`) triggered GuardDog non-threat capability rules (`capability-filesystem-read`, `capability-network-outbound`; zero GuardDog `threat-*` hits) while `capgate` returned `ALLOW_FAST_LANE`. We report raw `92.0%` recall honestly rather than excluding misses post-hoc.
- **5 additional misses in `capgate balanced`:** All 5 (`acceptable_gazelle_z3n`, `auth0-langchain-rag-js`, `govois`, `hayase-extensions`, `n8n-nodes-gasdhgfuy-rejerw-ytjsadx`) emitted **`ALLOW_WARN`** (not silent fast-lane) for non-coupled `CODE_EXEC`, `NET_EGRESS+CODE_EXEC`, or `OBFUSCATION`, and all 5 were quarantined in `strict`.
- **Changes with analyzer 21** ([per-sample results](../bench/results/analyzer21_datadog_eval.json)): `strict` no longer quarantines `govois` (no capability detected, fast lane) or `n8n-nodes-gasdhgfuy-rejerw-ytjsadx` (a warning for a new registry dependency without a static import), giving 90/100. `balanced` also lets four more samples through with that same warning (`allied_python-smiletea`, `dewanto-ruwet86-breki`, `eko-mieaceh64-sukiwir`, `lutfi-ronde80-sukiwir`), giving 83/100. Every other miss is the same as in v0.8.0.

### 5.3 Author-Authored Red-Team Evasion Regression Suite (`N = 22`)

> **Authorship Disclaimer:** These 22 vectors were authored by the `capgate` maintainers inside [`bench/datadog/fetch_corpus.py`](../bench/datadog/fetch_corpus.py) to regression-test specific evasion classes (including bypasses found in internal review, such as Review `#2`'s 10-line sparse `fromCharCode` + `globalThis[...]` exploit). They measure regression coverage against known mechanisms, not independent third-party red-teaming.

| # | Evasion Regression Vector | `capgate balanced` | `capgate strict` | GuardDog 3.2.0 |
| :-: | :--- | :---: | :---: | :---: |
| 1–3 | **Capability Shadowing:** raw public IP C2, Discord webhook, split `ENV`+`NET` intra-file co-location | **3/3 BLOCK** | **3/3 BLOCK** | 3/3 BLOCK |
| 4–5 | Unicode identifier escapes (`ev\u0061l`, `\u{72}equire("child_process")`) | **2/2 BLOCK** | **2/2 BLOCK** | 0/2 MISS |
| 6–8 | Array join (`["child","process"].join("_")`), reversed join, local `const a + b` propagation | **3/3 BLOCK** | **3/3 BLOCK** | 0/3 MISS |
| 9–10 | Hex `Buffer.from(..., "hex")` & Base64 `atob(...)` webhook exfiltration | **2/2 BLOCK** | **2/2 BLOCK** | 1/2 |
| 11, 13 | `Reflect.construct(Function, ...)` & prototype-chain `({}).constructor.constructor(...)` | 2/2 WARN | **2/2 BLOCK** | 2/2 BLOCK |
| 12, 14 | ESM `createRequire` alias & low-level `process.binding("spawn_sync")` | **2/2 BLOCK** | **2/2 BLOCK** | 1/2 |
| 15–18 | Phantom Gyp (`binding.gyp`), `.node` ELF drop, URL dep smuggling, mutated `postinstall` (`curl\|sh`) | **4/4 BLOCK** | **4/4 BLOCK** | 1/4 |
| 19, 22 | **MCP Rug-Pulls:** `SKILL.md` bidi Unicode + prompt injection & **tool schema privilege escalation** (`readOnlyHint`/`destructiveHint`/secret param) | **2/2 BLOCK** | **2/2 BLOCK** | 0/2 MISS |
| 20 | **Sleeper >72h:** `GITHUB_TOKEN` exfiltration to `interact.sh` | **BLOCK** | **BLOCK** | BLOCK |
| 21 | **Sparse `fromCharCode` + computed `globalThis[...]`** (Review `#2` 10-line bypass) | **BLOCK** | **BLOCK** | MISS |
| | **Total Regression Vectors Blocked (`N = 22`)** | **20 / 22 (90.9%)** | **22 / 22 (100.0%)** | **9 / 22 (40.9%)** |

### 5.4 Latency Tiers, Concurrency, Chaos & Fuzzing Proofs

| Verification Suite | Configuration | Verified Result (`v0.8.0`) |
| :--- | :--- | :--- |
| **Offline Smoke & Latency Tiers (`capgate bench`)** | Hardened distroless container (`--network=none --read-only --cap-drop=ALL`), 21 synthetic regression fixtures + parity-verified CAS + real loopback proxy | Analyzer Cold `p50 = 0.042 ms` (`p95 = 0.110 ms`) · Analyzer Cached `p50 = 0.024 ms` · **Full-Stack Proxy Cold `p50 = 0.745 ms` (`p95 = 1.241 ms`)** · **Full-Stack Proxy Warm `p50 = 0.292 ms` (`p95 = 0.403 ms`)** |
| **Go Race Detector & Cross-OS Vet** | `go vet ./...`, `GOOS=windows go vet ./...`, `go test -race -count=1 ./...` across all 12 testable packages | **12/12 PASS**, 0 data races |
| **200-Worker Thundering Herd** | 200 concurrent goroutines requesting same cold tarball + predecessor (`MaxConcurrentFetches=8`) | **200/200 `200 OK`**, `upstream_v101 = 1`, `upstream_v100 = 1` (**99.5% deduplication**), `p50 = 178.06 ms`, `p99 = 179.33 ms`, valid hash-chained audit |
| **Mixed Chaos & Audit Tamper** | 100 concurrent mixed requests + 1-byte `audit.jsonl` mutation | **100/100 exact status codes**, 0 deadlocks, **1-byte tamper detected** at startup & via `VerifyAuditChain()` |
| **Native Go Fuzzing (3 Targets)** | `FuzzExtractTokens` (921K), `FuzzInspectBytes` (1.47M), `FuzzDiffArtifacts` (700K) | **3,097,071 executions: 0 crashes, 0 panics, 0 resource escapes** |
| **Container Footprint** | Digest-pinned `golang:1.26.12-alpine` → `gcr.io/distroless/static-debian12:nonroot` | **17.9 MB** (`17,891,246` bytes), zero shell, non-root UID, read-only rootfs verified |

---

## 6. Honest Limitations & Future Research Directions

1. **Dynamic Runtime-Computed Obfuscation Without Root Subscripting:** Custom JS bytecode VMs or runtime XOR decoders that avoid `globalThis[...]`/`process[...]` and stay below Shannon entropy (`4.5` bits/char) cannot be resolved purely statically without symbolic or dynamic execution.
2. **Ordinary New C2 Domains Under Default `balanced` Mode:** `DeltaReport.NewEgressHosts` logs every new domain in audit/SARIF output, and operators can enforce `quarantine_new_egress_hosts: true` + `allowed_egress_hosts` in `policy.json`, but arbitrary new domains are not auto-blocked by default in `balanced` mode to avoid breaking routine API/CDN migrations.
3. **Zero-Payload Transitive Wrappers & Mega-Tarballs:** Zero-code wrapper packages (7/100 Datadog samples, also missed by GuardDog) only trigger when the child dependency tarball is fetched through `capgate`. Mega-packages exceeding `5,000` files (`date-fns`) or `20 MiB` compressed (`next`) fail closed under default zip-bomb bounds unless limits are explicitly raised.
4. **Future Research Directions:**
   - **Transitive Lockfile-Graph $\Delta\text{Cap}^+$ (`capgate lockdiff`):** Aggregate capability deltas across an entire `package-lock.json` PR diff to catch zero-payload wrapper attacks pre-install.
   - **Intra-Procedural Taint Slices:** Lightweight token-window dataflow from `process.env` / `fs.readFileSync` to `fetch` / `https.request` sinks for tighter `NewEgressHosts` gating.
   - **eBPF / Landlock Runtime Companion:** Enforce the statically extracted capability bitmask at runtime during `npx` MCP server execution.
