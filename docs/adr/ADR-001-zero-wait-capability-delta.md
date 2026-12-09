# ADR-001: Zero-Wait Capability Delta (`ΔCap`) Over Time-Based Cooldowns

- **Status:** Accepted
- **Date:** 2026-11-27
- **Note:** Written under the project's former name, `capgate`. The command is now `douse` (for example, `douse approve`), and the default data directory is `~/.douse`.
- **Component:** `internal/capability`, `internal/policy`, `internal/model`

---

## Context

Software supply-chain defenses for npm in 2024–2025 converged on **publish-time cooldowns** (e.g., `minimumReleaseAge` of 24–72 hours) paired with **Sigstore / GitHub Actions OIDC provenance** checks. By late 2026, three operational shifts broke that model:

1. **High-Frequency AI/MCP Releases:** AI SDKs and MCP servers (`npx -y <mcp>@latest`) routinely ship multiple legitimate patch releases per day. A 72-hour cooldown breaks developer velocity and forces teams to disable the policy or add broad allowlists.
2. **The CVE Emergency Patch Paradox:** When a zero-day or critical CVE is patched at `T+0`, a time-based gate blocks the fix for 72 hours, leaving CI and developers exposed during the highest-risk window.
3. **Sleeper Payloads & Valid-OIDC Compromises:** Patient attackers wait >72 hours or compromise a repository's GitHub Actions workflow directly, producing malicious tarballs with valid Sigstore provenance and mature release age. Conversely, `Phantom Gyp` (`binding.gyp`) attacks achieve install-time native code execution even when `package.json` `"scripts"` is empty.

We needed a policy gate that allows safe patches (including `T+0` CVE fixes) instantaneously while blocking capability escalations regardless of tarball age or Sigstore status.

---

## Decision

`capgate` replaces time-based cooldowns with **Zero-Wait Capability Delta (`ΔCap`) Analysis**:

1. Every inspected package version produces a static `model.Fingerprint` carrying an 8-bit `model.Capability` bitmask (`CapEnvAccess`, `CapSecretPaths`, `CapNetEgress`, `CapCodeExec`, `CapInstallHook`, `CapPhantomGyp`, `CapObfuscation`, `CapMCPRugPull`), pinned `model.Evidence` (`File`, `Line`, `Snippet`, `Reason`), and extracted `model.MCPArtifact` records.
2. On update `v_prev -> v_new`, `ComputeDelta` computes `Added = next.Capabilities.Diff(prev.Capabilities)` (`c &^ prev`) and `BehavioralCoupling`.
3. `policy.Engine.Evaluate` maps the delta deterministically to one of four `model.DecisionKind` states:
   - `ALLOW_APPROVED`: explicit `model.ApprovalRecord` matching exact `next.SHA512`.
   - `QUARANTINE`: `BehavioralCoupling`, newly added `CapInstallHook` / `CapPhantomGyp`, `CapObfuscation` + `CapCodeExec`, any `MCPDiffs` (`CapMCPRugPull`), or high-risk brand-new / slopsquatted packages (`prev == nil`).
   - `ALLOW_WARN`: non-zero `delta.Added` without hard-quarantine coupling (e.g., `CapEnvAccess` alone).
   - `ALLOW_FAST_LANE`: `delta.Added == 0` and no `MCPDiffs` (0-minute instant allow, annotating `CVEList` context if OSV reports CVEs).

---

## Consequences

### Positive
- **0-Minute Latency for Benign Patches & CVE Fixes:** Bug fixes, dependency bumps, and emergency CVE patches that introduce no new capability bits pass immediately (`ALLOW_FAST_LANE`).
- **Age- & Provenance-Independent Blocking:** Sleeper updates (>72h) and valid-Sigstore OIDC hijacks are still quarantined immediately if they escalate capabilities or introduce `binding.gyp` / install hooks / MCP diffs.
- **Exact Digest Pinning:** Human overrides (`capgate approve <pkg>@<ver> --sha512 <hash>`) bind to `SHA512`, preventing version-tag swap attacks.

### Negative / Trade-offs
- **Same-Capability Blind Spot:** If `v_prev` already held both `CapEnvAccess` and `CapNetEgress`, a malicious update that alters *where* env vars are sent without adding a new capability bit results in `delta.Added == 0`.
- **First-Seen Cold Path:** When `prev == nil` (brand-new package or cold store), `capgate` cannot compute a historical delta and must fall back to absolute capability rules (`CapInstallHook`, `CapPhantomGyp`, `CapEnvAccess`+`CapNetEgress`) plus Levenshtein slopsquatting checks.
- **Minified Bundle False Positives:** Legitimate packages that switch bundlers onto single-line >10 KB output alongside existing `CapCodeExec` can trigger `CapObfuscation` and require manual SHA-512 approval.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| --- | --- |
| **Fixed 72h Publish Cooldown** | Blocks legitimate daily AI/MCP updates and `T+0` CVE fixes; bypassed trivially by sleeper releases (>72h). |
| **Sigstore / Provenance-Only Allowlist** | Proves build-pipeline identity, not code intent; compromised GitHub Actions workflows emit valid Sigstore attestations. |
| **Heuristic Risk Scoring (0–100 Points)** | Opaque thresholds make CI debugging painful and encourage arbitrary weight tuning; discrete `Capability` bitmasks + pinned `file:line` `Evidence` yield clear, auditable verdicts. |
