# Comparing Douse with Existing Supply-Chain Security Tools

> **Last verified:** December 2026
> **Scope:** Public documentation and official repositories of each project as of December 2026. Features that could not be verified from official documentation are marked **Not publicly documented** rather than assumed absent.

Douse is designed as a **complementary security control**, not a universal replacement for advisory scanners, hosted threat-intelligence firewalls, or runtime sandboxes. Each tool below solves a different part of the software supply-chain problem.

---

## High-Level Positioning

| Tool | Primary approach | Core strength |
|---|---|---|
| **Douse** | Local capability-delta analysis and install-time policy gate | Inspects security-relevant changes between npm releases locally, with digest-bound approvals and tamper-evident audit logs |
| **Socket** (`socket` CLI & `sfw`) | Cloud-backed behavioral analysis, threat intelligence, and package firewall | Broad multi-ecosystem coverage, PR diff alerts, threat intel, and low-friction `sfw` firewall |
| **Aikido Safe Chain** | Install-time malware interception and package-age wrapper | Real-time Aikido Intel malware blocking plus minimum-age rules across JS and Python package managers |
| **Datadog GuardDog** | Open-source static malicious-package scanner | Extensible Semgrep + YARA + metadata heuristics across PyPI, npm, Go, RubyGems, GitHub Actions, and VS Code extensions |
| **OSV-Scanner** | Advisory-based vulnerability and malware scanner | Fast lockfile/SBOM matching against the open OSV database (CVEs and `MAL-*` advisories) across many ecosystems |
| **Endor Labs** | Commercial enterprise supply-chain security platform | Call-graph reachability, governance policies, and curated enterprise Package Firewall |
| **npm & pnpm native controls** | Built-in lifecycle-script disablement and release-age cooldowns | Zero extra binaries; blocks lifecycle scripts (`--ignore-scripts`) and delays brand-new releases (`min-release-age` / `minimumReleaseAge`; pnpm 11 and later delay by one day by default) |

---

## Detailed Feature Matrix (11 Dimensions)

### 1–6: Detection, Ecosystems, Enforcement, Offline Analysis, Diffing, and Policy

| Tool | Detection approach | Supported ecosystems | Install-time enforcement | Offline analysis | Local version-to-version diff | Cloud / PR behavioral diff | Policy customization |
|---|---|---|---|---|---|---|---|
| **Douse** | Local static capability-delta, intra-file flow-diff, lifecycle/binary/MCP inspection, optional OSV advisory lookup | npm (JavaScript / TypeScript, bundled MCP packages) | Yes — local registry proxy (`douse run`, `douse start`) blocking before install | Yes — `douse diff`, `douse inspect`, and `douse lockdiff --offline` run locally without cloud telemetry; upstream tarball fetches and optional OSV checks require network | **Yes (core design)** — locally diffs `v_prev → v_next` tarballs and lockfile updates | No cloud backend (`douse lockdiff --markdown` posts PR comments from CI) | Built-in profiles (`balanced`, `strict`, `audit-only`), JSON policy files (`--policy`), blocked packages, egress allowlists, digest-bound approvals, flow-diff modes (`off`, `shadow`, `warn`, `enforce`), memory budgets |
| **Socket** (`socket` CLI & `sfw`) | Static behavioral analysis, supply-chain risk signals, and Socket threat intelligence | Free `sfw`: npm, yarn, pnpm, pip, uv, cargo; CLI / Enterprise: adds Go, Java, Ruby, .NET, and others | Yes — `sfw` intercepts installs; `socket npm`/`npx` wraps npm commands | No for full verdict engine — relies on Socket cloud API and threat intelligence | No — analysis runs in Socket's cloud backend rather than as a local offline tarball diff | **Yes** — Socket PR alerts and diffs flag newly introduced risky APIs, network/fs access, obfuscation, and maintainer changes between releases | `socket.yml` / organization alert actions (`block`, `warn`, `monitor`, `ignore`); enterprise custom policies & private registries |
| **Aikido Safe Chain** | Real-time lookup against Aikido Intel malware database + minimum package release age | JS (`npm`, `npx`, `yarn`, `pnpm`, `bun`, `rush`) and Python (`pip`, `uv`, `poetry`, `pipx`, `pdm`) | Yes — wraps/proxies package managers and blocks malicious or too-new packages before install | No — requires Aikido Intel lookups for malware verdicts | Not publicly documented | Not publicly documented as code-level release diffing | Minimum release age threshold and package manager configuration |
| **Datadog GuardDog** | Single-version static analysis (Semgrep rules, YARA rules, and package metadata heuristics) | PyPI, npm, Go, RubyGems, GitHub Actions, VS Code extensions | No: CLI scanner invoked in CI or locally (not a registry proxy) | Partial: local directory/archive scans run locally; metadata heuristics query registry APIs | No: evaluates a single package version rather than diffing `v_prev → v_next` | No | Select/exclude individual rules and custom rule sets via CLI flags |
| **OSV-Scanner** | Matching declared dependencies/hashes against OSV advisories (CVEs + `MAL-*`) | Multi-ecosystem (npm, PyPI, Go, Cargo, Maven, NuGet, RubyGems, OS packages, SBOMs, etc.) | No — lockfile/directory/container scanner (not a registry proxy) | Yes — supports offline scanning against a locally downloaded OSV database | No — advisory lookup per version (lockfile diffing flags newly introduced advisories, not code behavior diffs) | No | `osv-scanner.toml` ignored advisories with expiration dates and reasons |
| **Endor Labs** | Reachability analysis, malware/supply-chain threat intel, phantom-dependency detection, Package Firewall curation | Multi-ecosystem (npm, PyPI, Go, Java, .NET, Rust, containers, CI/CD) | Yes — commercial Package Firewall proxies registries (npm, PyPI, Go) with curation & age gates | No — SaaS platform with cloud analysis backend | No (SaaS backend) | Cloud PR risk/reachability diff checks (local diff internals not publicly documented) | Enterprise policy engine (governance rules, age gates, allowlists, license & risk rules) |
| **npm & pnpm native controls** | Release-age delay (`min-release-age` / `minimumReleaseAge`) and lifecycle-script disablement (`--ignore-scripts`) | npm (npm CLI) / pnpm (pnpm CLI) | Yes: native to package resolution and install execution | N/A: age gate uses registry publish timestamps; `--ignore-scripts` works offline | No: evaluates publish timestamp only, not code changes | No | Exclusion lists (npm `min-release-age-exclude` by package name; pnpm `minimumReleaseAgeExclude` by name, pattern or exact version) and per-project config (`.npmrc`, `pnpm-workspace.yaml`) |

### 7–11: Explainability, Auditability, External Dependencies, Deployment Models, and Licensing

| Tool | Explainability | Auditability | External service dependencies | Deployment models | Licensing |
|---|---|---|---|---|---|
| **Douse** | Structured evidence reports (`douse explain --last`, JSON/SARIF/PR comment) listing exact capability jumps, file/line flow-diff witnesses, and policy rule triggers | Append-only SHA-256 hash-chained local audit log (`douse audit --verify`, tamper-evident; ship head hashes via `--audit-webhook` to detect full-file rewrites), digest-bound approvals | None required for core static analysis (connects only to your configured npm registry; optional OSV advisory queries default to `--osv-fail-mode open`, or `closed` for CI) | Single static Go binary (0 third-party Go deps), ephemeral wrapper (`douse run`), local/CI daemon (`douse start`), Docker container, CI lockdiff/scan | **Apache-2.0** |
| **Socket** (`socket` CLI & `sfw`) | Detailed alert explanations, code snippets, and supply-chain scores in CLI/PR comments/dashboard | Organization audit logs and dashboards (commercial/enterprise tiers) | Socket cloud API and threat intelligence | CLI (`@socketsecurity/cli`), local firewall wrapper (`sfw`), GitHub App, CI integrations, Enterprise Firewall | `sfw-free`: custom source-available license; Socket platform & Enterprise: proprietary SaaS |
| **Aikido Safe Chain** | Reports malware match reason or package-age block in terminal output | Enterprise reporting via Aikido Security platform (local hash-chained audit log not publicly documented) | Aikido Intel service | Local CLI wrapper / shell integration, CI pipelines | Dual-licensed: **AGPL-3.0-or-later** or Commercial license |
| **Datadog GuardDog** | Lists matched Semgrep/YARA/metadata rules and source locations in terminal/JSON/SARIF output | Standard CLI/CI logs and SARIF artifacts (no built-in hash-chained ledger) | Registry metadata APIs when scanning remote packages | Python CLI, Docker image (`ghcr.io/datadog/guarddog`), CI workflows | **Apache-2.0** |
| **OSV-Scanner** | Lists matched advisory IDs (`CVE-*`, `GHSA-*`, `MAL-*`), affected versions, and call-analysis details where supported | JSON/SARIF/CycloneDX outputs in CI pipelines | OSV API (unless configured with local offline database) | Standalone Go binary, GitHub Action, Docker image, CI pipelines | **Apache-2.0** |
| **Endor Labs** | Findings UI, reachability call paths, PR annotations, and compliance reports | Enterprise audit trail and governance reporting | Endor Labs SaaS backend | SaaS platform, CLI (`endorctl`), CI/CD apps, Package Firewall proxy | Proprietary commercial SaaS |
| **npm & pnpm native controls** | Package manager resolution/warning messages | Lockfile and `.npmrc` / `pnpm-workspace.yaml` version control history | Registry publish timestamps (`time` field in packument) | Built directly into `npm` (≥ 11.10.0 for `min-release-age`, ≥ 12.0.0 for `min-release-age-exclude`) and `pnpm` (≥ 10.16.0 for `minimumReleaseAge`, on by default with 1440 minutes since 11.0.0) | **Artistic-2.0** (npm CLI) / **MIT** (pnpm) |

---

## Where Douse Fits Best

Douse's distinctive combination is:

1. **Differential analysis by default:** Trust decisions hinge on *what changed* between a trusted predecessor and the requested release (`v_prev → v_next`), rather than flagging every package that legitimately uses `child_process` or `fs` on every install.
2. **Local-first, zero-cloud-dependency execution:** A single static Go binary with zero third-party Go dependencies inspects tarballs locally in a streaming pipeline without shipping internal lockfiles or private package contents to an external vendor API.
3. **Explicit trust state and tamper-evident auditability:** Approvals are bound to exact artifact digests (`sha512` / `sha256`), predecessor trust is inspectable and manageable, and every admission, warning, quarantine, and approval is recorded in a SHA-256 hash-chained log (`douse audit --verify`).
4. **Transparent evaluation and limits:** Benchmarks, regression corpora, and an explicit [Threat Model](./THREAT_MODEL.md) ship in the same repository so teams can verify decisions and understand where static analysis stops.

### Where Other Tools Are Better Suited

- **Multi-ecosystem coverage today:** If you need immediate install-time protection for Python, Rust, Go, or Java alongside npm, tools like **Socket (`sfw`)**, **Aikido Safe Chain** (JS + Python), **OSV-Scanner**, or **Endor Labs** cover those ecosystems today. Douse currently focuses on npm (with Python/PyPI exploration documented in [ADR-005](./adr/ADR-005-pypi-ml-ecosystem-roadmap.md)).
- **Managed threat-intelligence feeds:** If you want human-curated zero-day malware indicators updated centrally every few minutes across millions of packages, pair Douse with a threat-intel-backed firewall or advisory feed (**Socket**, **Aikido Safe Chain**, or **OSV-Scanner**).
- **Known CVE & reachability management:** Douse checks optional OSV advisories, but dedicated SCA tools (**OSV-Scanner**, **Endor Labs**) are purpose-built for full vulnerability/CVE triage, SBOM management, and call-graph reachability.

---

## Recommended Layered Configurations

Douse is strongest when combined with complementary controls:

- **Developer workstation:** `douse run -- npm install` + `npm config set ignore-scripts true` (for projects that do not require lifecycle scripts) + optional short cooldowns (`min-release-age` / `minimumReleaseAge`).
- **Pull-request CI gate:** `douse lockdiff --base origin/main` (capability-delta review on dependency updates) alongside `osv-scanner` (known CVEs and `MAL-*` advisories).
- **AI / MCP package adoption:** Run new or updated npm-distributed MCP servers through `douse run` or `douse diff` to inspect added scripts, shell/network/env capabilities, and bundled MCP manifests before granting tool access.

---

## Official Sources Consulted (December 2026)

- **Socket:** [Socket Documentation](https://docs.socket.dev/), [`SocketDev/socket-cli`](https://github.com/SocketDev/socket-cli), [`SocketDev/sfw-free`](https://github.com/SocketDev/sfw-free)
- **Aikido Safe Chain:** [`AikidoSec/safe-chain`](https://github.com/AikidoSec/safe-chain), [Aikido Security](https://www.aikido.dev/)
- **Datadog GuardDog:** [`DataDog/guarddog`](https://github.com/DataDog/guarddog)
- **OSV-Scanner:** [`google/osv-scanner`](https://github.com/google/osv-scanner), [OSV-Scanner Docs](https://google.github.io/osv-scanner/)
- **Endor Labs:** [Endor Labs Documentation](https://docs.endorlabs.com/), [Endor Labs Platform](https://www.endorlabs.com/)
- **npm & pnpm:** [npm CLI Config (`min-release-age`)](https://docs.npmjs.com/cli/using-npm/config), [pnpm Settings (`minimumReleaseAge`)](https://pnpm.io/settings#minimumreleaseage)
