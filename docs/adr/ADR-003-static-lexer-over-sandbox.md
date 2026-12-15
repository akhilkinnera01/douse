# ADR-003: Static Structural Lexer Over Regex Matching or Dynamic Sandboxing

- **Status:** Accepted
- **Date:** 2026-11-27
- **Note:** Written under the project's former name, `capgate`. The command is now `douse` (for example, `douse approve`), and the default data directory is `~/.douse`.
- **Component:** `internal/lexer`, `internal/capability`

---

## Context

Analyzing npm tarballs inline inside an HTTP proxy imposes tight latency and safety constraints:
- An `npm install` of a typical TypeScript/React/MCP project resolves hundreds of tarballs; per-package inspection must complete in **single-digit milliseconds** on a cold cache.
- Executing untrusted package code inside a Node.js sandbox (or V8 isolate / Docker container) during `GET /pkg.tgz` creates severe latency, resource-exhaustion, and sandbox-escape risks, and it still fails if malicious payloads sleep, check `CI=true`, or only trigger on specific OS/API keys.
- Conversely, naive regular-expression scanning over raw `.js`/`.ts` source fails both ways:
  - **False Positives:** Comments (`// do not call child_process or process.env`) and documentation strings trigger alerts.
  - **Trivial Evasions:** Bracket access (`process["env"]`, `globalThis["fetch"]`) and string concatenation (`require("child_" + "process")`) bypass literal regex matches.

---

## Decision

`capgate` implements a **purpose-built, zero-dependency static JS/TS/MJS/CJS lexer (`internal/lexer`) paired with structural capability pattern matching (`internal/capability`)**:

1. **Lexical Hygiene & Exact Line Pinning:** `ExtractTokens` strips `//` line comments and `/* ... */` block comments cleanly without corrupting `'...'`, `"..."`, `` `...` `` (template literal expressions), or `/.../` regex literals, while tracking exact 1-based line numbers for `model.Evidence`.
2. **Adjacent String Constant Folding:** Collapses adjacent string concatenations (`"child_" + "process"` -> `"child_process"`, `"pro" + "cess"`) before capability matching.
3. **Computed Bracket Normalization:** Recognizes computed property accesses (`process["env"]`, `globalThis["fetch"]`, `require("child_" + "process")`) identically to dot-property accesses.
4. **Entropy & Minification Heuristics:** Computes `ShannonEntropy` (`>= 4.5` bits/char for `len >= 40`), detects `Buffer.from(..., "base64")` / `atob(` paired with execution primitives, and flags oversized single-line minified blobs (`> 10KB` on `<= 3` lines) as `CapObfuscation`.

---

## Consequences

### Positive
- **Sub-Millisecond to Low-Millisecond Inline Latency:** Streaming tokenization in pure Go executes in-process with zero container spin-up or V8 startup cost.
- **Zero Execution Risk:** Untrusted package code never executes inside `capgate` during analysis.
- **Eliminates Comment Noise & Trivial String-Split Evasion:** Pinning `Evidence{File, Line, Snippet, Reason}` to real non-comment tokens makes `ForensicLines` directly actionable for developers.

### Negative / Trade-offs
- **Cannot Defeat Full Runtime Obfuscation:** Multi-step array joins, `String.fromCharCode` decoders, `Proxy` traps, or dynamic `global[varName]` lookups where `varName` is computed at runtime are not statically resolved by token folding.
- **No Inter-Procedural Dataflow / Taint Tracking:** `capgate` detects co-occurrence of capability primitives within a package (`BehavioralCoupling`), not whether the exact bytes read from `process.env` flow into `fetch(...)`. A package legitimately reading `process.env.DEBUG` and making an unrelated `fetch()` call triggers `BehavioralCoupling` if one of those two capabilities is newly added.
- **Minification Sensitivity:** Aggressive minifiers can trip `CapObfuscation`, requiring explicit SHA-512 approval when combined with `CapCodeExec`.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| --- | --- |
| **Dynamic Sandboxing (Docker / Firecracker / Node `--experimental-permission`)** | Hundreds of milliseconds to seconds per package cold start; vulnerable to environment-aware sleeper logic (`if (!process.env.AWS_SECRET_ACCESS_KEY) return;`). |
| **Raw `regexp` Search Over File Bytes** | Floods `ForensicLines` with comment/docstring false positives and fails trivially against `process["env"]` or `"child_" + "process"`. |
| **Full Tree-sitter / SWC / Babel AST Dependency** | Requires CGO bindings (`tree-sitter`) or massive third-party Go/WASM AST ports, violating zero-dependency binary goals without solving dynamic `global[x]` runtime evasion either. |
