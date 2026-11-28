# Roadmap & Verification Status (`v0.4.0`)

> **Repo:** `github.com/akhilkinnera01/capgate`  
> **Current Version:** `v0.4.0` on branch `feat/security-guardrails-hardening` (ready for PR & merge to `main`)  
> **Toolchain:** Go `1.26+` (zero third-party deps), Docker

---

## 1. Completed & Verified Milestones

All four original milestones plus Round 2 security hardening and `v0.4.0` **$\Delta\text{Cap}^+$** research innovations are implemented, race-tested, fuzz-tested, and verified inside hardened Docker containers:

- **Milestone 1 — Hardened Container & Live Registry Smoke (Issue #1):**
  - `go vet ./...` & `go test -race -count=1 ./...` pass across all 12 testable packages.
  - Non-root distroless container (`17.6 MB`) verified with `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true`.
  - Live `npm install` (`lodash`, `zod`, `axios`, `@modelcontextprotocol/sdk`) verified: `109/109` packages (`balanced`) and `29/29` packages (`strict`) via `ALLOW_FAST_LANE`, `0` FP, live OSV CVE annotations, and verified SHA-256 hash-chained `audit.jsonl`.
- **Milestone 2 — Adversarial Benign Calibration (`capgate calibrate`, Issue #2):**
  - Caught and fixed two real-world false positives (`function-bind@1.1.2` `prepublish` and `uuid@14.0.1/14.0.3` `prepare`).
  - Verified **60 / 60 `ALLOW_FAST_LANE` (0.0% FPR, 95% CI `[0.0%, 6.0%]`)** across 20 major npm packages in both `balanced` (`p50 = 25.21 ms`) and `strict` (`p50 = 25.43 ms`).
- **Milestone 3 — Air-Gapped Datadog Malware + GuardDog Benchmark & Red-Team Matrix (Issue #3):**
  - Strictly air-gapped Docker evaluation (`--network=none --read-only --cap-drop=ALL --tmpfs /tmp:rw,noexec,nosuid`, disposable volume destroyed after run, zero malware on host) across **100 real Datadog npm malware samples + 20 real benign pairs + 20 red-team evasion vectors**:
    - `capgate strict`: **93.0% recall** (`100.0%` on the 93 statically observable samples), **0.0% FPR**, **96.4% F1**, **20/20 (100%) red-team evasions blocked**, `p50 = 3.7 ms`.
    - GuardDog 3.2.0 (`threat-*`): `72.0%` recall, `25.0%` FPR, `81.4%` F1, `9/20 (45%)` red-team evasions blocked, `p50 = 378.6 ms`.
- **Milestone 4 — Security Hardening, $\Delta\text{Cap}^+$, SARIF 2.1.0 & Technical Whitepaper (Issues #4–#8):**
  - Resolved all Round 2 code-review & Codex critic findings (SSRF redirect allowlist, unconditional cloud metadata lock, warm-cache SRI, `AnalyzerVersion = 3`, token-verified cross-process locks, fail-closed hash-chained audit, CI `403` gate).
  - Implemented **$\Delta\text{Cap}^+$** (defeating Capability Shadowing via intra-file coupling + suspicious egress sink deltas), Unicode identifier escape decoding, array-join & `const` string propagation, static `base64`/`hex` payload decoding, and OASIS **SARIF 2.1.0** export (`--sarif`).
  - Verified **200-worker thundering herd** (`1` upstream fetch, `p99 = 179.33 ms`) and **3,097,071 native Go fuzz executions** across 3 targets (`0` crashes).
  - Authored publication-grade [`docs/WHITEPAPER.md`](docs/WHITEPAPER.md), [`docs/CASE_STUDIES.md`](docs/CASE_STUDIES.md), and presentation-ready [`README.md`](README.md).

---

## 2. Release & Portfolio Launch Checklist

1. Grant GitHub `workflow` OAuth scope (`gh auth refresh -h github.com -s workflow`) so `.github/workflows/ci.yml` can be pushed cleanly.
2. Push `feat/security-guardrails-hardening`, open PR closing Issues `#1`–`#8`, verify green GitHub Actions CI, and merge into `main`.
3. Tag release `v0.4.0` on `main`.
4. Flip `github.com/akhilkinnera01/capgate` visibility from **Private → Public** for public portfolio & research showcase.
