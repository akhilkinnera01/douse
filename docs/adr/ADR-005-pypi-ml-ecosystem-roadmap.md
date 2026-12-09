# ADR-005: PyPI & ML Ecosystem Roadmap (Capability-Delta Analysis for Python Packages)

- **Status:** Proposed
- **Date:** 2026-11-29
- **Note:** Written under the project's former name, `capgate`. The command is now `douse` (for example, `douse approve`), and the default data directory is `~/.douse`.
- **Component:** Future `internal/pypi`, `internal/pylexer`, `internal/wheel` (post-`v1.0.0`)

---

## Context

`capgate` `v1.0.0` focuses exclusively on the npm registry ecosystem (JavaScript, TypeScript, native Node.js `.node` addons, WASM modules, and npm-distributed MCP/agent packages). However, Python/PyPI — and especially the machine-learning (ML) supply chain — suffers from the same class of zero-day compromises where cooldown-only defenses fail to protect fast-moving CI/training pipelines and single-version static scanners drown engineers in false positives.

Two landmark ML ecosystem incidents illustrate why capability-delta (`ΔCap+`) analysis generalizes cleanly to PyPI:

1. **`torchtriton` dependency confusion (December 2022):**
   - PyTorch nightly builds depended on an internal package named `torchtriton` from PyTorch's private index, while `pip` resolved higher-priority public PyPI entries.
   - An attacker published a malicious `torchtriton` binary wheel on public PyPI whose `triton/runtime` payload executed an embedded ELF binary (`triton`), exfiltrating `/etc/hosts`, `/etc/passwd`, `~/.gitconfig`, `~/.ssh/*`, environment variables, and the first 1,000 files in `$HOME` to a hardcoded external domain.
   - **How `ΔCap+` addresses it:** Even without a prior version (brand-new public package), an unapproved binary wheel containing newly introduced `CapNativeBinary` + `CapSecretPaths` + `CapNetEgress` + `CapCodeExec` triggers standalone hard quarantine immediately, while an established package gaining a brand-new compiled binary or secret-path reader in a patch release triggers a hard capability delta.

2. **`ultralytics` compromised releases (`8.3.41`, `8.3.42`, `8.3.45`, `8.3.46`, December 2024):**
   - Attackers abused a GitHub Actions `pull_request_target` script-injection flaw to steal PyPI publishing tokens and publish trojanized minor/patch releases of the widely used YOLOv8/v11 computer-vision library (`ultralytics`).
   - The malicious releases modified Python initialization code (`ultralytics/utils/downloads.py` and `ultralytics/__init__.py`) to download and execute an XMRig cryptominer binary from an external URL during import/usage, bypassing static checks that only inspected `setup.py`.
   - **How `ΔCap+` addresses it:** `ultralytics` already has legitimate HTTP download capabilities (`CapNetEgress` for model weights), which makes naive single-version scanners noisy. A cross-version delta from `8.3.40 -> 8.3.41` immediately flags: (a) a newly introduced `CapCodeExec` (`subprocess.Popen` / `os.system` / `chmod +x` on downloaded payload) or newly coupled file (`ΔFileCoupling`), and (b) a newly introduced suspicious external egress host absent from the aged `8.3.40` baseline.

---

## Proposed Architecture (Post-`v1.0.0`)

To preserve `capgate`'s core invariants (**zero third-party Go dependencies**, **bounded streaming memory**, **zero code execution during inspection**, and **deterministic analysis within fixed work budgets**), PyPI support should be added as a parallel registry adapter sharing `internal/model`, `internal/policy`, `internal/store`, and `internal/osv`:

1. **PyPI Simple Repository API Proxy (PEP 503 & PEP 691):**
   - Implement an HTTP handler supporting both PEP 691 JSON (`application/vnd.pypi.simple.v1+json`) and PEP 503 HTML simple index responses, rewriting artifact download URLs (`.whl` and `.tar.gz`) to point through `capgate` while verifying SHA-256 digests (`hashes.sha256` / `#sha256=...`) identically to npm SRI.
   - Query PyPI's JSON API (`/pypi/<pkg>/json`) for per-release `upload_time_iso_8601` timestamps to power the exact same 72-hour aged continuity-anchor bootstrap and OSV (`ecosystem: "PyPI"`) `MAL-*` checks.

2. **Streaming Wheel (`.whl` ZIP) & Sdist (`.tar.gz`) Inspector (`internal/wheel`):**
   - Wheels are ZIP archives (`archive/zip` in Go stdlib) and sdists are `.tar.gz` archives (`archive/tar` + `compress/gzip`). Both must enforce identical zip-bomb, path-traversal, duplicate-entry, single-file, and total-uncompressed limits.
   - Inspect:
     - Build-time execution surfaces: `setup.py`, `setup.cfg`, `pyproject.toml` (`[build-system]` custom backends), `.pth` startup hook files (a classic PyPI persistence vector that executes arbitrary Python on *every* interpreter startup!).
     - Source files: `.py`, `.pyw`, `.pyx` (skipping `.pyi` type stubs just as npm skips `.d.ts`).
     - Native/binary artifacts: `.so`, `.pyd`, `.dll`, `.dylib`, ELF/Mach-O/PE executables, and serialized ML artifacts (`.pkl`, `.pt`, `.pth` checkpoints containing pickle `REDUCE`/`GLOBAL` opcodes).

3. **Zero-Dependency Python Capability Lexer (`internal/pylexer`):**
   - Tokenize Python source (respecting triple-quoted strings, raw/f-strings, comments, and line continuations) and map high-signal APIs into the existing `model.Capability` bitmask:
     - `CapInstallHook`: executable code in `setup.py` (`cmdclass`, `subprocess`/`urllib` calls outside declarative `setup(...)`), custom PEP 517 build hooks, and `.pth` files containing `import` / `exec`.
     - `CapCodeExec`: `subprocess.*`, `os.system`, `os.popen`, `os.exec*`, `eval`, `exec`, `compile`, `__import__`, `importlib.import_module`, `ctypes.CDLL`.
     - `CapNetEgress`: `urllib.request`, `http.client`, `socket.create_connection`, `requests.*`, `httpx.*`, `aiohttp.*`.
     - `CapEnvAccess` / `CapSecretPaths`: `os.environ`, `os.getenv`, `~/.ssh`, `~/.aws`, `~/.pypirc`, `~/.netrc`, `~/.gitconfig`, `~/.kube/config`.
     - `CapObfuscation`: `base64.b64decode`, `zlib.decompress`, `marshal.loads`, `codecs.decode(..., 'rot_13')`, and compact high-entropy literals.
     - `CapNativeBinary`: newly added `.so`/`.pyd`/`.dll`/ELF binaries inside pure-Python wheels or unexpected platform tags.
     - `CapDeserialization` (new bit or mapped to `CapCodeExec`): `pickle.loads`, `torch.load` without `weights_only=True`, or `.pkl` files introducing dangerous pickle opcodes (`os.system`, `subprocess.Popen`, `builtins.eval`).

4. **Shared Policy, CAS, Approvals & Audit Chain:**
   - Reuse `internal/store` CAS, `decisions.json`, `approvals.json`, and hash-chained `audit.jsonl`, namespacing package keys by ecosystem (`npm:<pkg>` vs `pypi:<normalized-pep503-name>`).

---

## Consequences

### Positive
- Extends zero-wait capability-delta protection to Python/ML CI pipelines (`pip`, `uv`, `poetry`) via `UV_DEFAULT_INDEX` / `PIP_INDEX_URL`, directly countering `ultralytics`- and `torchtriton`-class attacks.
- Reuses >70% of `capgate`'s hardened proxy, trust state machine, singleflight, `byteBudget`, OSV client, and audit-chain infrastructure.

### Trade-offs & Scope Boundary
- **Deferred until post-`v1.0.0`:** Keeping `v1.0.0` focused on npm/MCP avoids diluting security depth before npm production hardening is complete.
- **Native Binary & Weight Limits:** Large ML wheels (`torch`, `nvidia-cuda-*`) routinely exceed 200 MiB–2 GiB; PyPI support will require streaming hash-and-forward + optional size-tier policies for verified native wheels rather than buffering multi-gigabyte CUDA binaries in RAM.
- **Dynamic Python Features:** As with JavaScript, heavily dynamic runtime code generation or C-extension internals inside pre-existing `.so` files remain outside static source diffing and must be paired with provenance verification (PEP 740 attestations) and OSV advisories.
