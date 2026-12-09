# ADR-002: Zero-Dependency Go Binary with Filesystem CAS and JSONL Audit Log

- **Status:** Accepted
- **Date:** 2026-11-27
- **Note:** Written under the project's former name, `capgate`. The command is now `douse` (for example, `douse approve`), and the default data directory is `~/.douse`.
- **Component:** `go.mod`, `internal/store`, `internal/tarball`, `internal/singleflight`

---

## Context

`capgate` targets local developer workstations (macOS/Linux laptops running `npm` and `npx -y <mcp>@latest`) as well as ephemeral CI runners. Supply-chain security tools lose adoption immediately if installation requires running Docker, PostgreSQL, Redis, or compiling CGO-dependent SQLite drivers across heterogeneous developer machines and CI images.

At the same time, `capgate` must:
- Inspect untrusted `.tgz` streams safely without spawning external `tar`/`gzip` processes.
- Persist content-addressed tarballs, static `Fingerprint` records, version-to-digest indices, atomic human approvals, and immutable audit trails concurrently across parallel `npm install` requests.
- Cross-compile cleanly as a single static binary (`go 1.26` stdlib only).

---

## Decision

1. **Strict Zero-Dependency `go.mod`:** `capgate` uses **only the Go standard library** (`net/http`, `compress/gzip`, `archive/tar`, `crypto/sha512`, `encoding/json`, `sync`). No third-party modules and no CGO (`CGO_ENABLED=0` compatible).
2. **In-Memory Streaming Tarball Inspection:** `internal/tarball` decompresses and parses archives via `compress/gzip` + `archive/tar` wrapped in `io.LimitReader` bounds (`MaxCompressedBytes`, `MaxUncompressedBytes`, `MaxFiles`, `MaxSingleFileBytes`), never shelling out to `/usr/bin/tar`.
3. **Content-Addressed Filesystem Store (`~/.capgate`):**
   - `tarballs/sha512/<2hex>/<hex>.tgz` — immutable cached archives keyed by SHA-512 hex.
   - `fingerprints/sha512/<2hex>/<hex>.json` — serialized `model.Fingerprint` JSON.
   - `latest_index.json` — `pkg@version -> sha512` map for fast `v_prev` lookup.
   - `approvals.json` — `model.ApprovalRecord` store written atomically via temp file in the same directory + `Sync()` + `os.Rename`.
   - `audit.jsonl` — append-only newline-delimited `model.AuditEvent` log, guarded with `sync.RWMutex` across store operations.
4. **Stdlib `internal/singleflight.Group`:** Coalesces concurrent requests for the same `pkg@ver` with panic recovery so parallel `npm` workers never duplicate upstream fetches or deadlock waiting goroutines.

---

## Consequences

### Positive
- **Zero-Friction Deployment:** Single binary (`go build -trimpath`), zero runtime daemons, zero CGO cross-compilation failures, and zero third-party supply-chain surface inside `capgate` itself.
- **Crash-Safe Approvals & Immutable Keys:** Content-addressing by SHA-512 eliminates cache poisoning across mutable version tags, and atomic `Sync() + os.Rename` prevents half-written `approvals.json` files.
- **Auditability:** `audit.jsonl` can be inspected with `jq`, `grep`, or shipped directly to SIEM/OpenTelemetry collectors.
- **Clear Enterprise Upgrade Path:** Every store interface (`tarballs`, `fingerprints`, `approvals`, `audit.jsonl`) maps 1:1 to S3/GCS + PostgreSQL + Redis when scaling to an organization-wide CI mirror (see [ARCHITECTURE.md](../ARCHITECTURE.md#4-scaling-path-laptop-daemon-to-organization-wide-ci-mirror)).

### Negative / Trade-offs
- **Single-host concurrency.** Local capgate processes can share a data directory on one host. OS file locks serialize decision, approval and audit writes. Each process keeps its own metadata cache. After another process records a malware mark, cached metadata can advertise the version until its TTL expires (30 seconds by default). Tarball requests consult the durable decision. Replicas on a shared network filesystem require a different storage backend.
- **Linear Index/Audit Growth:** `latest_index.json` and `audit.jsonl` require periodic compaction/rotation on heavily used developer machines over months of installs.
- **Custom Stdlib Implementations:** Building `singleflight` and the JS lexer in-house increases internal maintenance responsibility vs. pulling `golang.org/x/sync` or tree-sitter, though keeps our dependency count at zero.

---

## Alternatives Rejected

| Alternative | Why Rejected |
| --- | --- |
| **SQLite (`mattn/go-sqlite3` or `modernc.org/sqlite`)** | `go-sqlite3` requires CGO (breaking frictionless cross-compilation); pure-Go SQLite drivers pull large third-party dependency trees into `go.mod`, contradicting zero-dependency auditability. |
| **Shelling Out to `tar` / `gzip` CLI** | Exposes the proxy host to OS-level `tar` parser bugs, path/symlink extraction hazards, and subprocess spawn overhead per package. |
| **Docker Compose (Postgres + Redis) by Default** | Unacceptable startup tax and operational burden for developers running `npx -y <mcp>@latest` on a laptop. |
