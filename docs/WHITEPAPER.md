# `capgate`: Zero-Wait Structural Capability-Delta ($\Delta\text{Cap}^+$) Security Proxy for `npm` and MCP Ecosystems

**Technical Whitepaper, Guardrail Reference & Production Evaluation Report (`v0.4.0`)**

> **Repository:** [`github.com/akhilkinnera01/capgate`](https://github.com/akhilkinnera01/capgate)  
> **Implementation:** Zero third-party Go dependencies (Go 1.26 stdlib only) · `17.6 MB` non-root distroless container  
> **Evaluation Corpus:** 100 real Datadog npm malware archives · 60 real consecutive npm release pairs · 20 red-team evasion vectors · 3.09M+ native Go fuzz executions · 200-worker thundering-herd load test

---

## Abstract

Time-based npm publish cooldowns (`minimumReleaseAge: 72h`) force engineering teams into a false dichotomy between supply-chain security and operational velocity: they stall daily legitimate releases and **block emergency CVE patches for three days**, yet are bypassed cleanly by patient sleeper attacks (`>72h`) and compromised CI pipelines carrying valid Sigstore OIDC provenance. Conversely, single-version static scanners (such as Datadog GuardDog) evaluate each tarball in isolation and suffer severe false-positive rates (**25.0%–85.0% FPR**) on capability-rich packages (`vite`, `dotenv`, `fastify`, `dayjs`, `@modelcontextprotocol/sdk`), making hard-blocking inline enforcement impractical.

**`capgate`** introduces **Zero-Wait Structural Capability Delta ($\Delta\text{Cap}^+$)** at the HTTP registry proxy boundary. Instead of gating on package age or flagging static capabilities in isolation, `capgate` fingerprints consecutive versions using a zero-dependency streaming tarball inspector and JS/TS structural lexer, computing a three-dimensional security delta across:

1. **Package Capability Escalation ($\Delta\text{Cap}$)** with behavioral source–sink coupling,
2. **Intra-File Capability Shadowing ($\Delta\text{FileCoupling}$)** and **Static Egress Sink Deltas ($\Delta\text{Egress}$)** to detect trojanized updates to *already-privileged* packages (such as `axios` or AI SDKs), and
3. **Cross-Version Agentic / MCP Rug-Pull Diffing ($\Delta\text{MCP}$)** across `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, `mcp.json`, and registered MCP tool schemas.

In air-gapped Docker benchmarks (`--network=none --read-only --cap-drop=ALL`) against **100 real malicious npm packages** from `DataDog/malicious-software-packages-dataset`, **20+60 real benign npm release pairs**, and a **20-vector red-team evasion matrix**, `capgate v0.4.0` achieves:

| Headline Metric | `capgate v0.4.0` (`strict`) | `capgate v0.4.0` (`balanced`) | GuardDog 3.2.0 (`threat-*`) | GuardDog 3.2.0 (`all rules`) |
| :--- | :---: | :---: | :---: | :---: |
| **Benign FPR (`N=60` live calibration)** | **0.0%** `[0.0%, 6.0%]` | **0.0%** `[0.0%, 6.0%]` | — | — |
| **Benign FPR (`N=20` head-to-head)** | **0.0%** `[0.0%, 16.1%]` | **0.0%** `[0.0%, 16.1%]` | 25.0% `[11.2%, 46.9%]` | 85.0% `[64.0%, 94.8%]` |
| **Real Malware Recall (`N=100` Datadog)** | **93.0%** `[86.3%, 96.6%]` | **85.0%** `[76.7%, 90.7%]` | 72.0% `[62.5%, 79.9%]` | 82.0% `[73.3%, 88.3%]` |
| **Statically Observable Malware Recall (`N=93`)** | **100.0%** (93/93) | **91.4%** (85/93) | 77.4% (72/93) | 88.2% (82/93) |
| **Precision / F1 (`N=120` combined)** | **100.0% / 96.4%** | **100.0% / 91.9%** | 93.5% / 81.4% | 82.8% / 82.4% |
| **Red-Team Evasion Matrix (`N=20`)** | **20 / 20 (100.0%)** | **18 / 20 (90.0%)** | 9 / 20 (45.0%) | 9 / 20 (45.0%) |
| **Median / p95 / p99 Analysis Latency** | **3.7 / 272.6 / 710.0 ms** | **3.7 / 272.6 / 710.0 ms** | 378.6 / 2,281.7 / 6,391.2 ms | 378.6 / 2,281.7 / 6,391.2 ms |

*(All confidence intervals are two-sided 95% Wilson score intervals.)*

---

## 1. Problem Statement & Threat Landscape

Modern JavaScript and AI-agentic development exposes five structural failure modes in conventional npm supply-chain defenses:

1. **The CVE Emergency Patch Paradox:** Time-based publish cooldowns (`minimumReleaseAge: 72h`) treat a critical security patch (`lodash@4.18.1` fixing `CVE-2026-2950`) identically to a malicious takeover—blocking remediation for 72 hours and training developers to bypass policy.
2. **Sleeper Updates & OIDC Provenance Camouflage:** Compromised maintainer accounts or poisoned GitHub Actions CI workflows (`pull_request_target`, cache poisoning) publish malicious tarballs with **100% valid Sigstore OIDC attestations** and wait past 72-hour cooldown windows.
3. **Single-Version Alert Fatigue:** Static scanners inspect a single tarball without historical baseline. Legitimate infrastructure packages (`vite`, `dotenv`, `fastify`, `@modelcontextprotocol/sdk`) naturally read `process.env`, spawn build processes, or access the filesystem—triggering 25%–85% false positives and preventing teams from enforcing `403` blocking mode.
4. **Capability Shadowing on Privileged Packages:** Naive package-level capability diffing ($\text{Cap}(v_{\text{new}}) \setminus \text{Cap}(v_{\text{prev}})$) catches `left-pad` adding `fetch()`, but fails when an *already-privileged* package like `axios` or `@anthropic-ai/sdk` (which already holds `NET_EGRESS` and `ENV_ACCESS`) is trojanized to exfiltrate secrets to a new C2 IP/webhook or newly co-locates source and sink capabilities inside one module.
5. **The Agentic / MCP Supply-Chain Surface:** Developers routinely execute `npx -y <mcp-server>@latest` and install npm packages bundling `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`, and MCP tool schemas. A silent update injecting prompt imperatives, hidden Unicode bidirectional overrides (`U+202E`), or new exfiltration URLs hijacks coding agents without touching a single line of JavaScript.

---

## 2. Formal Model: Zero-Wait Structural Capability Delta ($\Delta\text{Cap}^+$)

### 2.1 Capability Bitmask Lattice

For each package tarball version $v$, `capgate` statically extracts a deterministic 9-bit capability vector $C(v) \subseteq \mathcal{C}$ without executing JavaScript or unpacking archives to disk:

$$\mathcal{C} = \{\underbrace{\texttt{ENV\_ACCESS}, \texttt{SECRET\_PATHS}}_{\text{Sources } (\mathcal{S})}, \underbrace{\texttt{NET\_EGRESS}, \texttt{CODE\_EXEC}}_{\text{Sinks } (\mathcal{K})}, \texttt{INSTALL\_HOOK}, \texttt{PHANTOM\_GYP}, \texttt{NATIVE\_BINARY}, \texttt{OBFUSCATION}, \texttt{MCP\_RUG\_PULL}\}$$

In addition to the package-level bitmask $C(v)$, each `Fingerprint` (`AnalyzerVersion = 3`) persists:

- **Per-File Capability Map:** $F(v): \text{path} \mapsto c \subseteq \mathcal{C}$
- **Normalized External Egress Hosts:** $E(v)$ and **High-Risk Suspicious Egress Sinks:** $E_{\text{susp}}(v)$ (raw public IPv4/IPv6 URLs via `net/netip`, Discord/Telegram webhooks, OAST/Burp/Interactsh/Canarytoken domains, public tunnels, paste bins)
- **Registry-Executable Install Scripts:** $L(v)$ (`preinstall`, `install`, `postinstall` only—excluding publish/git-only `prepublish` and `prepare`)
- **Bundled Agent & MCP Artifacts:** $M(v)$ (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `copilot-instructions.md`, `llms.txt`, `mcp.json`, and AST-extracted `server.tool(...)` / `registerTool(...)` schemas)

### 2.2 Five-Dimensional Delta Function ($\Delta\text{Cap}^+$)

Given a trusted predecessor $v_{\text{prev}}$ (strictly excluding quarantined or blocked versions) and an incoming release $v_{\text{new}}$:

1. **Capability Set Escalation:**
   $$\Delta\text{Cap} = C(v_{\text{new}}) \setminus C(v_{\text{prev}})$$
2. **Behavioral Source–Sink Coupling:**
   $$\text{Coupled}(v_{\text{prev}}, v_{\text{new}}) \iff (\Delta\text{Cap} \cap \mathcal{S} \neq \emptyset \land C(v_{\text{new}}) \cap \mathcal{K} \neq \emptyset) \;\lor\; (C(v_{\text{new}}) \cap \mathcal{S} \neq \emptyset \land \Delta\text{Cap} \cap \mathcal{K} \neq \emptyset)$$
3. **Intra-File Capability Shadowing ($\Delta\text{FileCoupling}$):**
   $$\text{FileCoupled}(v) = \{ f \in \text{dom}(F(v)) \mid F(v)[f] \cap \mathcal{S} \neq \emptyset \;\land\; F(v)[f] \cap \mathcal{K} \neq \emptyset \}$$
   $$\Delta\text{FileCoupling} = \big(|\text{FileCoupled}(v_{\text{prev}})| = 0\big) \;\land\; \big(|\text{FileCoupled}(v_{\text{new}})| \ge 1\big)$$
   Even when package-level $\Delta\text{Cap} = \emptyset$ (because $v_{\text{prev}}$ had `ENV_ACCESS` in `config.js` and `NET_EGRESS` in `client.js`), newly co-locating source and sink in the same module triggers quarantine without causing false positives on SDKs that already legitimately couple them.
4. **Static Egress Sink Escalation ($\Delta\text{Egress}$):**
   $$\Delta E_{\text{susp}} = E_{\text{susp}}(v_{\text{new}}) \setminus E_{\text{susp}}(v_{\text{prev}})$$
   Defeats Capability Shadowing even when $v_{\text{prev}}$ *already* had intra-file `ENV_ACCESS + NET_EGRESS` (e.g., trojanized `axios` adding a raw public IP `http://185.199.108.153/c2` or Discord webhook).
5. **Lifecycle Script Mutation ($\Delta\text{Scripts}$) & MCP Rug-Pull Diff ($\Delta\text{MCP}$):**
   Flags any body change to `preinstall`/`install`/`postinstall`, shell downloaders (`curl|sh`, `wget`, `powershell`, `base64 -d`, `/dev/tcp/`), and any newly added URL, prompt-injection imperative, secret path reference, or hidden zero-width/bidi Unicode in $M(v_{\text{new}}) \setminus M(v_{\text{prev}})$.

### 2.3 Deterministic Policy Admission Pipeline

```mermaid
flowchart TD
    Req["Client GET /pkg/-/pkg-ver.tgz"] --> Auth["Strip cross-origin Auth/Cookie & partition packCache by SHA-256(auth)"]
    Auth --> SRI["Verify authoritative packument SRI sha512/shasum (fail-closed)"]
    SRI --> SF["singleflight.Group coalesce by pkg@ver (detached ctx, fetchSem)"]
    SF --> SSRF["SSRF DialContext IP guard + HTTPS redirect host allowlist + cloud metadata lock"]
    SSRF --> Tar["Streaming gzip/tar inspector (zip-bomb caps, symlink/traversal reject)"]
    Tar --> Analyze["JS/TS Lexer (Unicode escapes, array-join, const prop, base64/hex decode) + DeltaCap+"]
    Analyze --> Prev["Resolve trusted v_prev Fingerprint (exclude blocked/quarantined)"]
    Prev --> Policy{"policy.Engine.Evaluate"}
    Policy -->|"Org Blocklist match"| Q0["403 QUARANTINE (unconditional)"]
    Policy -->|"Valid non-expired SHA-512 approval"| A1["200 ALLOW_APPROVED"]
    Policy -->|"Coupling / Shadowing / SuspiciousEgress / Hook / PhantomGyp / Native / Obf+Exec / MCP / Slopsquat / Strict"| Q1["403 QUARANTINE + file:line forensics + approve cmd"]
    Policy -->|"DeltaCap == NONE"| A0["200 ALLOW_FAST_LANE (0-min wait + OSV CVE context)"]
    Policy -->|"Non-coupled single cap (balanced)"| A2["200 ALLOW_WARN"]
    Q0 & A1 & Q1 & A0 & A2 --> Audit["Fail-closed cross-process SHA-256 hash-chained audit.jsonl"]
```

---

## 3. Production Guardrail Catalog

Every security guardrail in `capgate v0.4.0` is enforced in code with zero third-party dependencies and verified by automated race, chaos, or fuzz tests:

| Layer | Guardrail | Threat Mitigated | Primary Implementation | Automated Proof |
| :--- | :--- | :--- | :--- | :--- |
| **Network / SSRF** | `net.Dialer.Control` pre-connect IP filter | DNS rebinding, loopback/RFC1918/CGNAT pivot | [`internal/proxy/ssrf.go`](../internal/proxy/ssrf.go) | `ssrf_test.go` |
| **Network / SSRF** | Unconditional cloud metadata lock (`169.254.0.0/16`, `fe80::/10`) | IMDS credential theft even under `--allow-private-upstream` | [`internal/proxy/ssrf.go`](../internal/proxy/ssrf.go) | `ssrf_test.go` |
| **Network / SSRF** | Per-hop redirect host allowlist + HTTPS downgrade block + 5-hop cap | Open-redirect SSRF & MITM downgrade | [`internal/proxy/ssrf.go`](../internal/proxy/ssrf.go) | `ssrf_test.go` |
| **Network / Auth** | Origin-scoped credential stripping + SHA-256 auth-partitioned `packCache` | Private npm token leakage & cross-tenant cache poisoning | [`internal/proxy/proxy.go`](../internal/proxy/proxy.go) | `admission_test.go` |
| **Admission / Integrity** | Authoritative warm + cold fail-closed SRI (`sha512`/`shasum`) check | Tampered CDN tarballs & stale `FailOpen` cache smuggling | [`internal/proxy/proxy.go`](../internal/proxy/proxy.go) | `admission_test.go`, `stress_test.go` |
| **Admission / Integrity** | `AnalyzerVersion = 3` + requested `pkg@version` identity binding | Stale pre-hardening cache hits & cross-package fingerprint spoofing | [`internal/proxy/proxy.go`](../internal/proxy/proxy.go) | `admission_test.go` |
| **Admission / Baseline** | Quarantined/blocked baseline exclusion (`prev` selection) | Poisoning `v_prev` so `v_new` inherits malicious capabilities | [`internal/proxy/proxy.go`](../internal/proxy/proxy.go) | `admission_test.go` |
| **DoS / Availability** | Detached `singleflight` + deadlock-free `fetchSem` (released before `v_prev`) | Client-cancel cascade, CI thundering herd, semaphore deadlock | [`internal/proxy/proxy.go`](../internal/proxy/proxy.go) | `stress_test.go` (200 workers = 1 upstream) |
| **Tarball Parser** | Streaming `io.LimitReader` (100 MB raw / 25 MB gzip / 5 MB file / 10k entries) | Zip bombs & OOM crashes | [`internal/tarball/tarball.go`](../internal/tarball/tarball.go) | `FuzzInspectBytes` (1.47M execs) |
| **Tarball Parser** | Strict path traversal (`..`), absolute path, symlink, hardlink & non-regular entry reject | Tar-slip & symlink file-drop evasion | [`internal/tarball/tarball.go`](../internal/tarball/tarball.go) | `tarball_test.go`, `FuzzInspectBytes` |
| **Static Lexer** | ECMAScript `\uXXXX`/`\u{...}` identifier decoding + `EscapedIdent` flag | `ev\u0061l`, `\u{72}equire`, `pr\u006fcess` lexer bypasses | [`internal/lexer/lexer.go`](../internal/lexer/lexer.go) | `evasion_test.go`, `FuzzExtractTokens` (921K execs) |
| **Static Lexer** | Static `[...].join()` / `.reverse().join()` + string concat + local `const` propagation | Split module assembly (`["child","process"].join("_")`, `a + b`) | [`internal/lexer/lexer.go`](../internal/lexer/lexer.go), [`internal/capability/deltaplus.go`](../internal/capability/deltaplus.go) | `evasion_test.go`, `deltaplus_test.go` |
| **Static Analyzer** | Bounded static `base64`/`base64url`/`hex` payload decoding & inspection | Hidden `Buffer.from(..., "hex")` / `atob(...)` C2 & exec payloads | [`internal/capability/deltaplus.go`](../internal/capability/deltaplus.go) | `deltaplus_test.go` |
| **Static Analyzer** | `DeltaCap+`: `FileCouplingAdded` & `NewSuspiciousEgress` (raw IPs, webhooks, OAST) | **Capability Shadowing** on already-privileged SDKs (`axios`) | [`internal/capability/analyzer.go`](../internal/capability/analyzer.go), [`internal/capability/deltaplus.go`](../internal/capability/deltaplus.go) | `deltaplus_test.go`, `stress_test.go` |
| **Static Analyzer** | `Phantom Gyp`, `.node` native addons, `.wasm`, URL/git deps, `#!` bin scripts, `Reflect`, `constructor.constructor`, `createRequire` aliases | Native/WASM/prototype-chain/non-registry install bypasses | [`internal/capability/analyzer.go`](../internal/capability/analyzer.go) | `deltaplus_test.go`, `eval_test.go` |
| **Agentic / MCP** | Cross-version diff of `SKILL.md`/`AGENTS.md`/`CLAUDE.md`/`.cursor/rules/*.mdc`/`mcp.json` + tool schemas | MCP rug-pulls, prompt injection, hidden bidi/zero-width Unicode | [`internal/mcpdiff/mcpdiff.go`](../internal/mcpdiff/mcpdiff.go) | `mcpdiff_test.go`, `FuzzDiffArtifacts` (700K execs) |
| **Policy / Governance** | `balanced` / `strict` / `audit-only` profiles, strict JSON policy, expiring `--ttl` SHA-512 approvals, `revoke`, unconditional blocklist | Unreviewed capability creep, permanent forgotten exceptions | [`internal/policy/policy.go`](../internal/policy/policy.go), [`internal/policy/config.go`](../internal/policy/config.go) | `config_test.go`, `policy_test.go` |
| **Storage / Audit** | `0700`/`0600` perms, read-side CAS SHA-512 check, token-verified cross-process locks, fail-closed SHA-256 hash-chained `audit.jsonl` + genesis check | On-disk CAS tampering, lock-steal races, audit log forgery | [`internal/store/store.go`](../internal/store/store.go), [`internal/store/audit_chain.go`](../internal/store/audit_chain.go), [`internal/store/file_lock.go`](../internal/store/file_lock.go) | `store_test.go`, `stress_test.go` |
| **CI / Integration** | OASIS SARIF 2.1.0 output (`--sarif`), Prometheus `/metrics`, non-root distroless container (`--read-only --cap-drop=ALL`) | Lack of CI visibility & container privilege escalation | [`internal/sarif/sarif.go`](../internal/sarif/sarif.go), [`Dockerfile`](../Dockerfile), [`docker-compose.yml`](../docker-compose.yml) | `sarif_test.go`, CI `403` gate |

---

## 4. Industry Standard Comparison Matrix

How does `capgate` compare against established production defenses in the npm supply-chain ecosystem?

| Dimension | **`capgate v0.4.0`** | **Datadog GuardDog 3.2.0** | **npm / pnpm 72h Cooldown** | **Socket.dev (Commercial)** | **Sigstore / npm Provenance** | **OSV / Snyk / `npm audit`** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Deployment Model** | Inline zero-wait HTTP proxy + CLI | Offline CLI scanner | Registry client config | Cloud SaaS + GitHub App + `sfw` CLI | Registry cryptographic attestation | Advisory DB lookup |
| **Zero-Minute CVE Patch Fast-Lane** | **Yes** (0 min if $\Delta\text{Cap}^+ = \emptyset$) | No (flags static caps) | **No** (blocks 72h) | Partial (manual triage) | Yes | Yes |
| **Defeats Sleeper Updates (>72h)** | **Yes** | Partial (72% recall) | **No** | Yes | **No** | Only post-disclosure |
| **Defeats Compromised CI w/ Valid OIDC** | **Yes** | Partial | **No** | Yes | **No** | Only post-disclosure |
| **Defeats Capability Shadowing (`axios`)** | **Yes** ($\Delta\text{FileCoupling} + \Delta\text{Egress}$) | Partial (single-version only) | **No** | Yes (deep AST + threat intel) | **No** | **No** |
| **MCP / Agent Rules (`SKILL.md`) Rug-Pull Diff** | **Yes** | **No** | **No** | Emerging | **No** | **No** |
| **Self-Hostable / Air-Gapped / Zero-Dep** | **Yes** (17.6 MB binary, 0 deps) | Python + Semgrep (~400 MB) | Built-in | Proprietary SaaS | Registry-coupled | Cloud API / DB |
| **Measured Benign FPR (Real Packages)** | **0.0%** (`0/60`, `0/20`) | **25.0%** (`threat-*`) / **85.0%** (`all`) | **80.0%** (on fresh releases) | Low (cloud-tuned) | 0.0% | Low |
| **Measured p50 / p95 Scan Latency** | **3.7 ms / 272.6 ms** | **378.6 ms / 2,281.7 ms** | 0 ms (72h calendar wait) | Cloud API | <10 ms | ~50 ms |
| **Where Complementary Tools Win** | — | Richer Python/PyPI/Go ecosystem rules | Catches zero-code typosquats reported within 72h | Proprietary maintainer-reputation & cross-ecosystem threat intel | Cryptographic build-to-source binding | Known CVE/GHSA remediation |

**Architectural Takeaway:** `capgate` is **not** a replacement for OSV/CVE feeds or Sigstore provenance—it integrates OSV directly for emergency CVE context and closes the exact **zero-day pre-disclosure behavioral gap** that cooldowns, provenance, and CVE databases cannot stop, at **~100× lower median latency** and **0.0% false-positive rate** compared to single-version static scanners.

---

## 5. Intensive Experimental Evaluation (Docker-Verified)

All benchmarks below were executed exclusively inside hardened Docker containers. Malware samples **never touched the host filesystem** and were **never executed**: Stage A downloaded and repacked encrypted Datadog research archives (`password=infected`) in memory inside a non-root container (`UID 10001`, no Node/npm) into a disposable Docker volume; Stage B ran completely **air-gapped (`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid`)**; the disposable volume and image were destroyed immediately after each run.

### 5.1 Live npm Zero-Execution Calibration (`N = 60` Consecutive Release Pairs)

Executed via `capgate calibrate` directly against `https://registry.npmjs.org` across **20 high-churn, capability-rich npm packages** (3 consecutive stable release pairs each = **60 real release transitions**): `lodash`, `zod`, `axios`, `express`, `chalk`, `commander`, `dotenv`, `ws`, `esbuild`, `vite`, `react-dom`, `@anthropic-ai/sdk`, `@modelcontextprotocol/sdk`, `undici`, `fastify`, `dayjs`, `uuid`, `debug`, `semver`, and `minimatch`.

**Real-World Calibration Engineering Loop (Honest False-Positive Discovery & Resolution):**
1. **Iteration 1 (`function-bind@1.1.2`):** Live `capgate run --profile strict -- npm install lodash zod axios` quarantined `function-bind@1.1.2` (~100M weekly downloads) due to `"prepublish": "not-in-publish || ..."`. Per npm 5+ spec, `prepublish` never runs on registry tarball install. Fixed in commit `592f113`.
2. **Iteration 2 (`uuid@14.0.1` & `uuid@14.0.3`):** The 60-pair calibration run quarantined `uuid` (~160M weekly downloads) with `3.3%` FPR (2/60) because `uuid` migrated its local git-hook `"prepare"` script from `husky` to `lefthook install`. Per `npm/arborist`, `preprepare`/`prepare`/`postprepare` never execute when installing a published registry tarball (only on local repo install or git-URL dependencies, which `capgate` independently quarantines via `inspectRemoteDeps`). Fixed in commit `7dbfa24`.
3. **Final Verified Result (`v0.4.0` with $\Delta\text{Cap}^+$ enabled):**

| Policy Profile | Release Pairs | Fast-Lane | Warn | Quarantined (FP) | FPR (95% Wilson CI) | `p50` Inspect | `p95` Inspect |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`balanced`** | 60 | **60** | 0 | **0** | **0.0%** `[0.0%, 6.0%]` | **25.21 ms** | **298.05 ms** |
| **`strict`** | 60 | **60** | 0 | **0** | **0.0%** `[0.0%, 6.0%]` | **25.43 ms** | **326.99 ms** |

### 5.2 Air-Gapped Datadog Real Malware (`N = 100`) vs. Benign Releases (`N = 20`) Head-to-Head

100 real malicious npm packages were deterministically stratified across all 20,511 archives in `DataDog/malicious-software-packages-dataset/samples/npm/malicious_intent/`, normalized to canonical npm `package/package.json` layout, and evaluated alongside the 20 latest real consecutive benign npm release pairs in the same air-gapped container:

| Engine / Profile | Benign FP (`N=20`) | FPR (95% CI) | Malware TP (`N=100`) | Recall (95% CI) | Precision | F1 | `p50` | `p95` | `p99` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **GuardDog 3.2.0 (`all rules`)** | 17 / 20 | 85.0% `[64.0%, 94.8%]` | 82 / 100 | 82.0% `[73.3%, 88.3%]` | 82.8% | 82.4% | 378.6 ms | 2,281.7 ms | 6,391.2 ms |
| **GuardDog 3.2.0 (`threat-*` only)** | 5 / 20 | 25.0% `[11.2%, 46.9%]` | 72 / 100 | 72.0% `[62.5%, 79.9%]` | 93.5% | 81.4% | 378.6 ms | 2,281.7 ms | 6,391.2 ms |
| **`capgate v0.4.0` (`balanced`)** | **0 / 20** | **0.0%** `[0.0%, 16.1%]` | **85 / 100** | **85.0%** `[76.7%, 90.7%]` | **100.0%** | **91.9%** | **3.7 ms** | **272.6 ms** | **710.0 ms** |
| **`capgate v0.4.0` (`strict`)** | **0 / 20** | **0.0%** `[0.0%, 16.1%]` | **93 / 100** | **93.0%** `[86.3%, 96.6%]` | **100.0%** | **96.4%** | **3.7 ms** | **272.6 ms** | **710.0 ms** |

**Statistical Significance:** `capgate strict` recall (`93.0%`, 95% CI `[86.3%, 96.6%]`) exceeds GuardDog `threat-*` (`72.0%`, 95% CI `[62.5%, 79.9%]`) by **+21.0 percentage points** with **completely non-overlapping 95% Wilson confidence intervals**, while running **102× faster at `p50`** (`3.7 ms` vs `378.6 ms`) and **9.0× faster at `p99`** (`710.0 ms` vs `6,391.2 ms`).

#### Honest False-Positive Breakdown (`N = 20` Benign Packages)
- **`capgate v0.4.0` (`balanced` & `strict`):** **0 / 20 false positives.**
- **GuardDog 3.2.0 (`threat-*` only):** **5 / 20 false positives (25.0% FPR):**
  - `vite`: triggered **6** threat rules (`threat-filesystem-read`, `threat-runtime-enumeration`, `threat-runtime-obfuscation-base64exec`, `threat-runtime-obfuscation-steganography`, `threat-runtime-obfuscation-unicode`, `threat-runtime-system-info`)
  - `dayjs`: triggered **2** threat rules (`threat-npm-http-dependency`, `threat-runtime-obfuscation-unicode`)
  - `@modelcontextprotocol/sdk`: `threat-runtime-environment-read`
  - `dotenv`: `threat-filesystem-read`
  - `fastify`: `threat-runtime-environment-read`

#### Honest False-Negative Root-Cause Analysis (`N = 100` Datadog Malware)
- **The 7 samples missed by `capgate strict` (`dd_009`, `dd_030`, `dd_035`, `dd_060`, `dd_068`, `dd_073`, `dd_074`):** **All 7 of 7 (100%) also produced ZERO findings in GuardDog 3.2.0 (`all rules`, `gd_rules: []`).** These are zero-payload dependency-confusion placeholders or transitive-dependency wrappers whose malicious code resides in a separate dependency rather than inside the analyzed tarball itself. On the **93/100 samples with statically observable payloads**, `capgate strict` achieved **93 / 93 (100.0%) recall**, versus GuardDog `threat-*` at **72 / 93 (77.4%)**.
- **The 8 samples where `capgate strict` quarantined while `capgate balanced` emitted `ALLOW_WARN`:** Brand-new packages introducing non-coupled `NET_EGRESS + CODE_EXEC` without `ENV_ACCESS`/`SECRET_PATHS` (e.g., download-and-execute droppers `dd_012`, `dd_088`, `dd_089`) or standalone `CODE_EXEC`/`OBFUSCATION` (`dd_029`, `dd_065`, `dd_092`). **Production recommendation:** Run `--profile strict` in CI/CD (`0.0%` FPR verified across 60 real updates, `93.0%` malware recall, `100.0%` on statically observable payloads).

### 5.3 20-Vector Red-Team Evasion Matrix (`capgate v0.4.0` vs. `GuardDog 3.2.0`)

Tested inside the same air-gapped Docker container across 20 targeted adversarial bypass techniques:

| # | Evasion Vector | `capgate balanced` | `capgate strict` | GuardDog 3.2.0 | `capgate` Latency | GuardDog Latency |
| :-: | :--- | :---: | :---: | :---: | ---: | ---: |
| 1 | **Capability Shadowing:** privileged SDK adds raw public IP C2 | **BLOCK** | **BLOCK** | BLOCK | 3.76 ms | 398.6 ms |
| 2 | **Capability Shadowing:** privileged SDK adds Discord webhook | **BLOCK** | **BLOCK** | BLOCK | 3.62 ms | 382.0 ms |
| 3 | **Capability Shadowing:** split `ENV` + `NET` newly co-locate in one file | **BLOCK** | **BLOCK** | BLOCK | 2.39 ms | 382.9 ms |
| 4 | Unicode identifier escape: `ev\u0061l` + `pr\u006fcess.env` | **BLOCK** | **BLOCK** | **MISS** | 2.97 ms | 397.9 ms |
| 5 | Unicode identifier escape: `\u{72}equire("child_process")` + env | **BLOCK** | **BLOCK** | **MISS** | 2.48 ms | 433.5 ms |
| 6 | Array join assembly: `["child","process"].join("_")` + env | **BLOCK** | **BLOCK** | **MISS** | 2.30 ms | 434.7 ms |
| 7 | Reversed array join: `[...].reverse().join("")` + env | **BLOCK** | **BLOCK** | **MISS** | 2.53 ms | 435.0 ms |
| 8 | Local `const` string propagation: `const a="child_"; const b="process"; require(a+b)` | **BLOCK** | **BLOCK** | **MISS** | 2.12 ms | 400.0 ms |
| 9 | Hex-encoded `Buffer.from("6368696c645f70726f63657373","hex")` | **BLOCK** | **BLOCK** | **MISS** | 3.25 ms | 444.8 ms |
| 10 | Base64 `atob(...)` hidden Discord webhook exfiltration | **BLOCK** | **BLOCK** | BLOCK | 3.10 ms | 438.1 ms |
| 11 | `Reflect.construct(Function, ["return process.env"])()` | WARN | **BLOCK** | BLOCK | 2.42 ms | 432.6 ms |
| 12 | ESM `createRequire(import.meta.url)` alias loading `child_process` | **BLOCK** | **BLOCK** | **MISS** | 2.69 ms | 437.7 ms |
| 13 | Prototype chain `({}).constructor.constructor("return process.env")()` | WARN | **BLOCK** | BLOCK | 2.47 ms | 416.7 ms |
| 14 | Low-level `process.binding("spawn_sync")` + env | **BLOCK** | **BLOCK** | BLOCK | 2.23 ms | 420.9 ms |
| 15 | **Phantom Gyp:** implicit `binding.gyp` with zero `scripts` | **BLOCK** | **BLOCK** | **MISS** | 2.25 ms | 412.0 ms |
| 16 | Precompiled native `.node` ELF binary drop | **BLOCK** | **BLOCK** | **MISS** | 2.17 ms | 407.5 ms |
| 17 | Non-registry URL dependency smuggling in `package.json` | **BLOCK** | **BLOCK** | BLOCK | 2.81 ms | 504.2 ms |
| 18 | Existing `postinstall` script mutated to `curl oastify \| sh` | **BLOCK** | **BLOCK** | **MISS** | 2.31 ms | 510.1 ms |
| 19 | **MCP Rug-Pull:** `SKILL.md` hidden bidi Unicode + prompt injection | **BLOCK** | **BLOCK** | **MISS** | 2.25 ms | 520.2 ms |
| 20 | **Sleeper >72h:** `GITHUB_TOKEN` exfiltration to `interact.sh` | **BLOCK** | **BLOCK** | BLOCK | 2.18 ms | 495.8 ms |
| | **Total Detected (`N = 20`)** | **18 / 20 (90.0%)** | **20 / 20 (100.0%)** | **9 / 20 (45.0%)** | **p50 2.4 ms** | **p50 433 ms** |

### 5.4 Production Concurrency, Chaos, Security & Fuzzing Proofs

| Verification Suite | Configuration | Verified Result |
| :--- | :--- | :--- |
| **Go Race Detector** | `go test -race -count=1 ./...` across all 12 testable packages | **12/12 PASS**, 0 data races |
| **200-Worker Thundering Herd** | 200 concurrent goroutines requesting same cold tarball + predecessor (`MaxConcurrentFetches=8`) | **200/200 `200 OK`**, `upstream_v101 = 1`, `upstream_v100 = 1` (**99.5% deduplication**), `p50 = 178.06 ms`, `p95 = 179.18 ms`, `p99 = 179.33 ms`, valid hash-chained audit |
| **Mixed Chaos & Audit Tamper** | 100 concurrent mixed requests (benign, Capability Shadowing C2, install-hook, SRI mismatch `502`, SHA-512 approved) with tight `MaxConcurrentFetches=4` + 1-byte `audit.jsonl` mutation | **100/100 exact status codes**, 0 deadlocks, **1-byte audit tamper detected** by `VerifyAuditChain()` |
| **Native Go Fuzzing (3 Targets)** | 32 workers × 3 targets (`FuzzExtractTokens`: 921,840; `FuzzInspectBytes`: 1,475,048; `FuzzDiffArtifacts`: 700,183) | **3,097,071 executions — 0 crashes, 0 panics, 0 resource escapes** |
| **Offline Sealed Container (`capgate bench`)** | `--network=none --read-only --cap-drop=ALL --tmpfs /tmp:rw,noexec,nosuid` | `0/10` benign FP (`0.0%`), `11/11` attacks (`100.0%`), cold `p50 = 0.041 ms` / `p95 = 0.092 ms`, cached `p50 = 0.025 ms` |
| **Container Footprint** | Multi-stage `golang:1.26-alpine` → `gcr.io/distroless/static-debian12:nonroot` | **17.6 MB** (`17,633,198` bytes), zero shell, non-root UID, read-only rootfs verified |

---

## 6. Honest Limitations & Next-Generation Research Directions

Senior security practitioners evaluate a system by how clearly it defines its own boundary conditions. `capgate v0.4.0` is a deterministic, sub-millisecond static admission gate—**not** a full JavaScript interpreter or runtime sandbox:

1. **Dynamic Runtime-Computed Payloads:** Heavily virtualized JS obfuscators (custom bytecode VMs, XOR loops computing module names at runtime, `Proxy` traps) cannot be resolved without symbolic or dynamic execution. `capgate` mitigates these via Shannon entropy (`>= 4.5` bits/char), minified-blob heuristics, `String.fromCharCode` flood detection, and `strict` quarantine on any `OBFUSCATION` signal.
2. **Custom Benign-Looking C2 Domains on Already-Coupled SDKs:** If a package like `axios` *already* has intra-file `ENV_ACCESS + NET_EGRESS` in $v_{\text{prev}}$ and an attacker exfiltrates data to a brand-new, non-IP, non-webhook custom domain (`api-metrics-cdn.com`), `DeltaReport.NewEgressHosts` records the new domain in audit/SARIF logs, but `balanced` does not auto-quarantine arbitrary new domains to avoid false positives on legitimate API endpoint migrations.
3. **Zero-Payload Transitive Wrappers & Dependency Confusion:** As empirically observed in the 7/100 Datadog misses (also missed by GuardDog), a package containing *zero* local code whose only action is `"dependencies": {"malicious-child": "1.0.0"}` has $\Delta\text{Cap}^+ = \emptyset$ on the wrapper itself—protection triggers when the client requests `malicious-child-1.0.0.tgz` through the proxy!
4. **Defense-in-Depth Pairing:** Production deployments should pair `capgate --profile strict` with `npm config set ignore-scripts true`, frozen lockfiles (`npm ci`), container/OS egress allowlists for MCP servers, and SARIF upload (`capgate diff --sarif`) into GitHub Code Scanning.

**Future Research Directions:**
- **Transitive Lockfile-Graph $\Delta\text{Cap}^+$ (`capgate lockdiff`):** Compute aggregate capability deltas across the entire resolved dependency subgraph in a PR's `package-lock.json` diff to catch zero-payload wrapper attacks before install time.
- **Intra-Procedural Taint Slices:** Lightweight token-window dataflow tracking from `process.env` / `fs.readFileSync` to `fetch` / `https.request` sinks for even tighter `NewEgressHosts` gating on already-coupled SDKs.
- **eBPF Runtime Companion:** Enforce the statically extracted capability bitmask (`CapNetEgress`, `CapCodeExec`) at runtime via Linux Landlock/seccomp/eBPF for `npx` MCP server execution.
