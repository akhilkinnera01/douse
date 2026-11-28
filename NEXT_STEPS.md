# Next Steps & Docker Device Handoff Roadmap

> **Repo:** `github.com/akhilkinnera01/capgate` (Private while running container & real-world benchmarks)  
> **Current Version:** `v0.2.0` on `main`  
> **Toolchain Required on New Device:** Docker, Go `1.26+`, Git (Node `24+` optional if running outside containers)

---

## 1. What Is Already Done & Verified (`v0.2.0`)

Everything below is built with **zero third-party Go dependencies** (Go 1.26 stdlib only), race-tested (`go test -race -count=1 ./...` across all 11 testable packages), and merged cleanly into `main` with full local feature-branch history:

- **Static JS/TS Lexer & Capability-Delta Engine** (`internal/lexer/`, `internal/capability/`):
  - Comment-aware JS/TS/MJS/CJS lexer with exact 1-based line numbers, string-concatenation folding (`"child_" + "process"`), bracket access (`process["env"]`, `globalThis["fetch"]`), Shannon entropy / base64+exec / minified-blob heuristics, MCP tool registration extraction (`server.tool(...)`, `registerTool(...)`), and `ΔCap = Cap(v_new) \ Cap(v_prev)` with behavioral coupling detection.
- **Streaming Tarball Inspector, CAS Store & `singleflight`** (`internal/tarball/`, `internal/store/`, `internal/singleflight/`):
  - Pure-Go streaming `.tgz` inspection with zip-bomb caps (`io.LimitReader`), path-traversal/symlink/hardlink rejection, `binding.gyp` (*Phantom Gyp*) detection, bundled agent file extraction (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `mcp.json`), npm SRI `sha512` verification, CAS tarball LRU disk-quota eviction (`--max-cache-mb`), atomic `approvals.json`, rotated `audit.jsonl` (`--max-audit-mb`), and panic-safe `singleflight.Group`.
- **MCP Rug-Pull Diff, OSV Client & Zero-Wait Policy Engine** (`internal/mcpdiff/`, `internal/osv/`, `internal/policy/`):
  - Cross-version diffing of MCP tool schemas & agent markdown files (new external URLs, prompt-injection/shell imperatives, secret paths, hidden zero-width/bidi Unicode), fail-open OSV.dev client with TTL cache, Levenshtein slopsquatting guard, and deterministic 4-state verdict engine (`ALLOW_FAST_LANE`, `ALLOW_APPROVED`, `ALLOW_WARN`, `QUARANTINE`).
- **Hardened Reverse Proxy & CLI** (`internal/proxy/`, `cmd/capgate/`):
  - Loopback-by-default `capgate start` (`127.0.0.1:4873`), explicit `--fail-mode closed|open`, background `packCache` TTL sweeper, cross-origin `Authorization`/`Cookie` header stripping, `TrustProxyHeaders` gating, `/-/ping` + `/-/v1/search` + `npm audit` passthrough, and Prometheus exposition (`/metrics?format=prometheus`).
  - Ephemeral Socket `sfw`-style wrapper: `capgate run -- npm install ...` / `capgate run -- npx ...` (binds `127.0.0.1:0`, injects `NPM_CONFIG_REGISTRY` and `NPM_CONFIG_IGNORE_SCRIPTS=true`, prints metrics summary, propagates exact child exit code).
- **Offline Synthetic Benchmark, Docs & Ops Skeleton**:
  - `capgate bench` (16-case synthetic corpus: `0.0%` FPR on 10 benign cases, `100.0%` recall on 6 attack archetypes, 50-goroutine `singleflight` = 1 upstream fetch / 49 shared).
  - `README.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/adr/ADR-001`..`ADR-004`, multi-stage distroless `Dockerfile`, `.github/workflows/ci.yml`, and `scripts/colab_benign_smoke.ipynb`.

---

## 2. What Is Pending (To Make `capgate` Production-Proven & 10/10 Portfolio-Ready)

All tests so far ran against mock `httptest` registries and 16 synthetic tarballs. The remaining work proves `capgate` against **real npm packages**, **real containers**, and **real public malware corpora**:

### Milestone 1 — Container & Live Registry Verification (Issue #1)
Run on the Docker device first to verify real container builds and real `npm`/`npx` client compatibility:
```bash
# 1. Verify race tests & build
go vet ./...
go test -race -count=1 ./...
go build -trimpath -o bin/capgate ./cmd/capgate

# 2. Verify non-root distroless Docker build & startup
docker build -t capgate:local .
docker run -d --name capgate-smoke -p 127.0.0.1:4873:4873 capgate:local
curl -fsS http://127.0.0.1:4873/healthz
curl -fsS "http://127.0.0.1:4873/metrics?format=prometheus"
curl -fsS http://127.0.0.1:4873/-/ping
docker rm -f capgate-smoke

# 3. Verify live benign npm install inside an ephemeral Node container (zero host side effects)
docker run --rm --network=host -v "$PWD/bin/capgate:/usr/local/bin/capgate:ro" node:24-alpine sh -c '
  mkdir -p /tmp/smoke && cd /tmp/smoke && npm init -y >/dev/null &&
  capgate run --data-dir /tmp/capgate-data -- npm install --ignore-scripts lodash zod axios @modelcontextprotocol/sdk &&
  capgate audit --data-dir /tmp/capgate-data --limit 25
'
```
Check and fix any real-world registry edge cases encountered (e.g., gzipped upstream responses, abbreviated packument missing `time` fields, scoped package URL encoding, or real minified bundle false positives).

### Milestone 2 — Adversarial Benign Calibration (`feat/adversarial-eval-calibration`, Issue #2)
1. Add a zero-execution calibration command/tool (`capgate calibrate` or `cmd/calibrate`) that fetches **30–50 real consecutive npm releases** of "adversarial benign" packages (packages that legitimately look risky: `axios`, `esbuild`, `vite`, `react-dom`, `lodash`, `zod`, `typescript`, `sharp`, `@anthropic-ai/sdk`, `@modelcontextprotocol/sdk`, `next`, `chalk`, `express`).
   - **Zero JS is executed** — only HTTP packument/tarball fetches piped straight into `tarball.InspectBytes` → `capability.BuildFingerprint` → `ComputeFullDelta` → `policy.Engine`.
2. Record **Before** False-Positive Rate and exact false-positive triggers (especially minified `dist/*.js` files tripping `CapObfuscation`).
3. Tune `internal/lexer/` and `internal/capability/` (e.g., distinguishing legitimate bundler boilerplate / source-map comments from actual obfuscated `eval` payloads) while keeping malicious recall at 100%, then re-run and record **After** FPR + p50/p95 cold & cached latency!

### Milestone 3 — Sealed-Container Real Malware + GuardDog Head-to-Head Benchmark (Issue #3)
1. On the Docker device, fetch **`datadog/malicious-software-packages-dataset`** (npm subset) and prepare an **offline, read-only, network-disabled container**:
   ```bash
   docker run --rm --network=none --read-only \
     -v /path/to/malicious-npm-corpus:/corpus:ro \
     -v "$PWD/bin/capgate:/usr/local/bin/capgate:ro" \
     capgate-eval-image ...
   ```
   - **NEVER run `npm install` on malware samples** — feed `.tgz`/source archives statically into `capgate inspect` / `capgate diff` only.
2. Run a head-to-head evaluation on the exact same benign + malicious corpus comparing:
   - **Plain 72h Cooldown** (`minimumReleaseAge`)
   - **Datadog GuardDog** (open-source single-version static scanner)
   - **`capgate`** (Zero-Wait `ΔCap` proxy)
3. Capture honest Precision, Recall, F1, FPR, and p95 latency—explicitly documenting **both** where `capgate` wins (near-0% FPR on updates to `axios`/`esbuild`/`@modelcontextprotocol/sdk`, catching sleepers >72h, Phantom Gyp, MCP `SKILL.md` rug-pulls, sub-ms inline proxy latency) **and** where GuardDog beats `capgate` (brand-new single-version obfuscated malware with no `v_prev`).

### Milestone 4 — Real Engineering Case Studies & Portfolio Launch (`docs/case-studies`)
1. Write `docs/CASE_STUDIES.md` with 3 concise **"Problem → Real Failure We Hit → Code Fix → Verified Proof"** case studies:
   - **Case Study 1:** Adversarial Benign Calibration (Before vs. After FPR on real npm packages & minified bundles).
   - **Case Study 2:** Defeating 2026 Evasion Patterns (Sleeper >72h + Valid Sigstore OIDC + Phantom Gyp `binding.gyp` + MCP Rug-Pull + GuardDog head-to-head comparison).
   - **Case Study 3:** Production Hardening & Concurrency (`singleflight` under load, zip-bomb ceilings, `--fail-mode closed`, CAS LRU eviction, and `capgate run` container demo).
2. Update `README.md` with the verified real-world benchmark tables and links to `docs/CASE_STUDIES.md`.
3. Once verified and clean, switch `github.com/akhilkinnera01/capgate` visibility from **Private → Public** for portfolio showcase.

---

## 3. Copy-Paste Prompt to Resume on Your Docker Device

After cloning on your Docker device (`git clone https://github.com/akhilkinnera01/capgate.git && cd capgate`), paste this to pick up immediately:

> Read `NEXT_STEPS.md`, `README.md`, and `docs/ARCHITECTURE.md`. We just pulled `capgate` onto our Docker testing machine. Start with Milestone 1 in `NEXT_STEPS.md` (build and test the Docker image + run the live benign `npm install --ignore-scripts` smoke test inside an ephemeral Node container), then proceed to Milestone 2 (`feat/adversarial-eval-calibration`) and Milestone 3 (sealed `--network=none --read-only` Docker benchmark against Datadog's malicious dataset + GuardDog), committing cleanly on feature branches as we go.
