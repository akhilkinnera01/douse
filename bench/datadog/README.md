# Reproducible Air-Gapped Datadog Malware & GuardDog Benchmark (`bench/datadog/`)

This harness reproduces the head-to-head evaluation between **`douse`** and **Datadog GuardDog 3.2.0** across:

1. **100 real malicious npm packages** deterministically sampled from `DataDog/malicious-software-packages-dataset` at pinned commit `72c723be547033c558244520524b117c8d71663b` (`samples/npm/malicious_intent/*.zip`).
2. **20 real consecutive benign npm release pairs** (high-churn, capability-rich packages such as `vite`, `axios`, `dotenv`, `fastify`, `esbuild`, `@anthropic-ai/sdk`, `@modelcontextprotocol/sdk`).
3. **22 author-authored red-team evasion regression vectors** (explicitly separated from the external Datadog corpus).

## Zero-Escape Malware Containment Protocol

Malware archives stay **confined to a disposable Docker volume** and **never execute**. On a Linux host, that volume's data lives on the host disk until the harness removes it:

- **Zero JS Runtime:** The evaluator image (`python:3.12-slim` pinned by `@sha256` digest) contains only Python, `guarddog==3.2.0`, `pyzipper==0.3.6`, and the static Go `/usr/local/bin/douse` binary: no `node`, no `npm`, no `sh` execution of package code.
- **Stage A (Isolated Fetcher):** Non-root container (`UID 10001`, `--cap-drop=ALL --security-opt=no-new-privileges:true`) downloads encrypted Datadog research zips (`password=infected`), repacks them **in memory** into standard npm `.tgz` tarballs inside an ephemeral Docker named volume, and writes `corpus_lock.json` with SHA-256 digests of every evaluated archive.
- **Stage B (Air-Gapped Evaluator):** Runs with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid,size=512m` against the read-only volume mount (`/corpus:ro`).
- **Stage C (Guaranteed Teardown):** `run.sh` (`trap cleanup EXIT`) and `run.ps1` (`finally`) destroy both the disposable Docker volume and temporary evaluator image immediately after printing the JSON report.

## Methodology Transparency

- **Evaluation cohorts.** `separate_measurements` reports standalone malware recall with an empty predecessor and quarantines on benign release pairs with a real predecessor. `symmetric_single_version_baseline` evaluates both sets without predecessors. The output includes per-profile timings, decisions, corpus identities and archive hashes.
- **Author-Authored Regression Vectors:** The 22 red-team vectors test targeted evasion primitives (Unicode identifier escapes, array-join assembly, sparse `fromCharCode` + `globalThis[...]`, capability shadowing, Phantom Gyp, MCP schema privilege escalation). Because they were written by the `douse` authors, they are reported strictly as a regression matrix, not an independent third-party adversarial benchmark.

## Running the Benchmark

Linux / macOS:
```bash
make bench-datadog
# or directly:
bash bench/datadog/run.sh
```

Windows (PowerShell):
```powershell
powershell -ExecutionPolicy Bypass -File .\bench\datadog\run.ps1
```
