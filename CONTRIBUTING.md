# Contributing to Douse

Thank you for your interest in contributing to Douse. Whether you are reporting a false-positive quarantine on a real npm package, closing an evasion shape, improving documentation, or proposing a new feature, clear and reproducible contributions are welcome.

Everyone taking part in the project is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Design Principles

Keep these core constraints in mind when changing code:

1. **Zero third-party Go dependencies:** `go.mod` uses the Go standard library only. Do not add external Go module dependencies.
2. **Deterministic, bounded static analysis:** Untrusted archives and packuments must always stream within bounded memory, time, and token limits, failing closed when limits are exceeded.
3. **Honest evidence and regression tests:** Every detection improvement, bug fix, or false-positive fix must include a focused unit or end-to-end proxy test. Never commit live malware samples — construct minimal, harmless synthetic fixtures instead.
4. **Preserve historical evidence:** Do not remove or alter historical benchmark corpora or verification records to make numbers look cleaner.

## Prerequisites

- **Go 1.26** (or Docker with `golang:1.26` if you prefer containerized builds/tests)
- **Git**
- **Node.js 24 / npm** (optional, only for live install smoke tests)

## Building and Running Tests

```bash
# Build the stripped local binary (bin/douse)
make build

# Run the full unit and integration test suite with the race detector
go test -race ./...

# Static analysis
go vet ./...

# Run the built-in offline benchmark and end-to-end proxy replay suites
./bin/douse bench
./bin/douse replay
./bin/douse replay --profile strict
./bin/douse replay --flow-diff enforce
```

### Fuzzing & Security Linters

CI runs `staticcheck`, `govulncheck`, race tests, and native Go fuzz smoke targets across the lexer, tarball inspector, packument rewriter, streaming packument metadata decoder, capability analyzer, flow summarizer, and MCP artifact diff. When modifying parsers or security boundaries, run the matching fuzz target locally:

```bash
go test -run='^$' -fuzz=FuzzDecodePackumentSecurityMeta -fuzztime=30s ./internal/proxy
go test -run='^$' -fuzz=FuzzPackumentRewrite -fuzztime=30s ./internal/proxy
go test -run='^$' -fuzz=FuzzInspectBytes -fuzztime=30s ./internal/tarball
```

## Reporting False Positives

Real-world compatibility is critical for an install-time security gate. If Douse quarantines a legitimate npm package under the `balanced` profile, open an issue using the **False Positive Quarantine** template with:

- The package name and version (`pkg@ver`) and its predecessor version
- Output of `douse explain <pkg>@<ver>`
- Your `douse version` (or the commit you built from) and active `--profile` / `--policy`

## Pull Request Process

1. Fork the repository and create a descriptive feature or fix branch off `main`.
2. Keep commits small, focused, and atomic (we preserve full commit history and avoid squashing distinct changes).
3. Run `gofmt`, `go vet ./...`, `go test -race ./...`, and `douse replay` before opening the PR.
4. Update relevant documentation (`docs/CLI.md`, `docs/CONFIGURATION.md`, `docs/THREAT_MODEL.md`, or `CHANGELOG.md`) when behavior, flags, or analyzer semantics change.
5. Ensure all CI checks pass cleanly.

## Security Issues

If you discover a vulnerability in Douse itself, please follow [SECURITY.md](SECURITY.md) rather than opening a public issue or PR.
