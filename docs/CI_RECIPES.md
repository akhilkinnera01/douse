# CI & Automation Recipes

Ready-to-copy workflows for running Capgate in pull requests, scheduled lockfile monitoring, and developer IDE verification without changing your team's existing `npm` setup upfront.

### Installing `capgate` in CI

Pin an explicit release tag rather than `@latest` so CI always runs a CLI that supports `--markdown`, `--compare-profile`, `scan`, and exit-code separation (`0` clean / `1` blocking findings / `2` operational error).

**Option A — Prebuilt GitHub Release tarball + SHA-256 verification (fastest, no Go toolchain required):**

```bash
VERSION=1.1.1
curl -fsSL "https://github.com/akhilkinnera01/capgate/releases/download/v${VERSION}/capgate_${VERSION}_linux_amd64.tar.gz" -o capgate.tar.gz
curl -fsSL "https://github.com/akhilkinnera01/capgate/releases/download/v${VERSION}/checksums.txt" -o checksums.txt
grep "capgate_${VERSION}_linux_amd64.tar.gz" checksums.txt | sed "s/capgate_${VERSION}_linux_amd64.tar.gz/capgate.tar.gz/" | sha256sum -c -
tar -xzf capgate.tar.gz capgate && sudo mv capgate /usr/local/bin/capgate
```

**Option B — `go install` (requires public repository access or `GOPRIVATE` authentication):**

```bash
go install github.com/akhilkinnera01/capgate/cmd/capgate@v1.1.1
```

**Option C — Build from a pinned source checkout (private forks, air-gapped runners, or pre-tag testing; Go 1.26, zero external Go modules):**

```bash
git clone --depth 1 --branch v1.1.1 https://github.com/akhilkinnera01/capgate.git /tmp/capgate-src
(cd /tmp/capgate-src && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/capgate ./cmd/capgate)
```

---

## 1. Single Updating PR Comment (`capgate lockdiff`)

Runs only when `package-lock.json` changes on a pull request. Posts (or updates in place via `<!-- capgate-lockdiff-comment -->`) one reviewer-first summary showing:

- Blocking capability deltas, OSV `MAL-*` advisories, and deterministic Review IDs (`cg-...`)
- Owning monorepo workspaces and dependency chains (`apps/web -> esbuild@0.25.12 -> ...`)
- Zero-extra-download policy rollout preview (`--compare-profile strict`)
- Clean allowed changes collapsed inside `<details>`

Exit codes:

| Exit code | Meaning | Workflow action |
| :---: | --- | --- |
| `0` | Valid report produced; all dependency changes passed | Create/update PR comment and pass check |
| `1` | Valid report produced; one or more changes quarantined or failed per-package verification | Create/update PR comment and fail check |
| `2` | Operational error (missing lockfile, invalid git ref, invalid flags, parse/config failure, or registry/network/budget failure with no confirmed security findings) | Fail job immediately **without** posting or modifying comments |

Save as `.github/workflows/capgate-pr-review.yml`:

```yaml
name: Capgate Lockfile Review

on:
  pull_request:
    paths:
      - "**/package-lock.json"
      - "package-lock.json"

permissions:
  contents: read
  pull-requests: write

jobs:
  lockdiff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0

      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5
        with:
          go-version: "1.26.x"

      - name: Install capgate
        # Uses `go install` when the repo is public (or authenticated via GOPRIVATE);
        # for private repos without Go auth, use Option A (release tarball + checksums.txt) above.
        run: go install github.com/akhilkinnera01/capgate/cmd/capgate@v1.1.1

      - name: Diff lockfile and render PR comment
        id: lockdiff
        run: |
          set +e
          capgate lockdiff \
            --base "origin/${{ github.base_ref }}" \
            --lockfile package-lock.json \
            --profile balanced \
            --compare-profile strict \
            --markdown > capgate-pr-comment.md
          code=$?
          echo "exit_code=$code" >> "$GITHUB_OUTPUT"
          if [ "$code" != "0" ] && [ "$code" != "1" ]; then
            echo "::error::capgate lockdiff failed operationally (exit $code); skipping PR comment update."
            exit "$code"
          fi
          if [ ! -s capgate-pr-comment.md ] || ! grep -Fq "<!-- capgate-lockdiff-comment -->" capgate-pr-comment.md; then
            echo "::error::capgate lockdiff produced empty or malformed markdown output; skipping PR comment update."
            exit 2
          fi
          cat capgate-pr-comment.md
          exit 0

      - name: Create or update single PR comment
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7
        with:
          script: |
            const fs = require("fs");
            const marker = "<!-- capgate-lockdiff-comment -->";
            const body = fs.readFileSync("capgate-pr-comment.md", "utf8");
            if (!body.trim() || !body.includes(marker)) {
              core.setFailed("Refusing to post PR comment: capgate-pr-comment.md is empty or missing expected marker.");
              return;
            }
            const { owner, repo } = context.repo;
            const issue_number = context.issue.number;
            const comments = await github.paginate(github.rest.issues.listComments, {
              owner,
              repo,
              issue_number,
            });
            const existing = comments.find((c) => c.body && c.body.includes(marker));
            if (existing) {
              await github.rest.issues.updateComment({
                owner,
                repo,
                comment_id: existing.id,
                body,
              });
            } else {
              await github.rest.issues.createComment({
                owner,
                repo,
                issue_number,
                body,
              });
            }

      - name: Fail check when lockdiff blocked an upgrade
        if: steps.lockdiff.outputs.exit_code != '0'
        run: exit "${{ steps.lockdiff.outputs.exit_code }}"
```

> **Tip:** To also upload findings to GitHub Code Scanning, run a second pass with `--sarif > capgate.sarif` and pass it to `github/codeql-action/upload-sarif`.

---

## 2. Scheduled Daily Lockfile Monitor (`capgate scan`)

Packages that were clean at install time can later receive an OpenSSF Malicious Packages (`MAL-*`) disclosure. `capgate scan` queries OSV's `/v1/querybatch` endpoint across your entire `package-lock.json` in a few batched requests (<1s for typical lockfiles), prints explicit source statuses (`osv=checked|unavailable|disabled`, `local_store=checked|not_found|disabled`), refuses to succeed when zero advisory sources are active, and traces any hit back to all affected workspaces and dependency paths.

Exit codes are designed specifically for unattended issue automation:

| Exit code | Meaning | Workflow action |
| :---: | --- | --- |
| `0` | Scan completed cleanly with no blocking findings (valid report emitted) | Close any open monitor issue as resolved |
| `1` | Blocking finding (`MAL-*` malware, local quarantine, or CVE if `--fail-on-cve`) | Open or update one tracking issue in place |
| `2` | Operational error (missing/invalid lockfile, invalid `--data-dir`, zero active sources) or OSV unreachable (`--osv-fail-mode closed`, default) | Fail the workflow run **without** creating, updating, or closing any issue |

Save as `.github/workflows/capgate-lockfile-monitor.yml`:

```yaml
name: Capgate Daily Lockfile Monitor

on:
  schedule:
    - cron: "0 13 * * *" # Daily at 13:00 UTC
  workflow_dispatch:

permissions:
  contents: read
  issues: write

jobs:
  monitor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5
        with:
          go-version: "1.26.x"

      - name: Install capgate
        # Uses `go install` when the repo is public (or authenticated via GOPRIVATE);
        # for private repos without Go auth, use Option A (release tarball + checksums.txt) above.
        run: go install github.com/akhilkinnera01/capgate/cmd/capgate@v1.1.1

      - name: Scan package-lock.json against OSV batch advisories
        id: scan
        run: |
          set +e
          capgate scan \
            --lockfile package-lock.json \
            --markdown > capgate-scan.md
          code=$?
          echo "exit_code=$code" >> "$GITHUB_OUTPUT"
          if [ "$code" != "0" ] && [ "$code" != "1" ]; then
            echo "::error::capgate scan failed operationally or OSV was unreachable (exit $code); skipping issue state changes."
            exit "$code"
          fi
          if [ ! -s capgate-scan.md ] || ! grep -Fq "<!-- capgate-lockfile-scan -->" capgate-scan.md; then
            echo "::error::capgate scan produced empty or malformed markdown output; skipping issue state changes."
            exit 2
          fi
          cat capgate-scan.md
          exit 0

      - name: Open, update, or close tracking issue
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7
        env:
          SCAN_EXIT: ${{ steps.scan.outputs.exit_code }}
        with:
          script: |
            const fs = require("fs");
            const marker = "<!-- capgate-lockfile-scan -->";
            const exitCode = process.env.SCAN_EXIT;
            if (exitCode !== "0" && exitCode !== "1") {
              core.setFailed(`Unexpected capgate scan exit code: ${exitCode}`);
              return;
            }
            const body = fs.readFileSync("capgate-scan.md", "utf8");
            if (!body.trim() || !body.includes(marker)) {
              core.setFailed("Refusing to modify tracking issues: capgate-scan.md is empty or missing expected marker.");
              return;
            }
            const blocking = exitCode === "1";
            const { owner, repo } = context.repo;
            const issues = await github.paginate(github.rest.issues.listForRepo, {
              owner,
              repo,
              state: "open",
              per_page: 100,
            });
            const existing = issues.find((i) => !i.pull_request && i.body && i.body.includes(marker));

            if (blocking) {
              if (existing) {
                await github.rest.issues.update({
                  owner,
                  repo,
                  issue_number: existing.number,
                  body,
                });
              } else {
                await github.rest.issues.create({
                  owner,
                  repo,
                  title: "Security: Capgate lockfile monitor found affected npm dependencies",
                  body,
                });
              }
            } else if (existing) {
              await github.rest.issues.createComment({
                owner,
                repo,
                issue_number: existing.number,
                body: "Closing automatically: the latest `capgate scan` run reported no blocking advisories in `package-lock.json`.",
              });
              await github.rest.issues.update({
                owner,
                repo,
                issue_number: existing.number,
                state: "closed",
              });
            }

      - name: Fail workflow when blocking advisories remain open
        if: steps.scan.outputs.exit_code == '1'
        run: exit 1
```

---

## 3. Verifying IDE & Developer Shell Protection (`capgate doctor`)

IDE-triggered installs (VS Code tasks, JetBrains npm tool windows) sometimes run outside the shell where `NPM_CONFIG_REGISTRY` is exported. Add a one-line verification task or pre-flight check using `capgate doctor`:

```bash
# Human-readable diagnostics (redacts all .npmrc tokens and URL credentials)
capgate doctor

# Machine-readable JSON for editor/CI scripts
capgate doctor --json
```

When running wrapped installs locally or in CI (`capgate run -- npm install ...`), note two developer-controllable guardrails:

- `--fail-on-quarantine=true` (default): exits `1` if Capgate quarantined any package during the run, even if `npm` exited `0` after skipping an optional platform dependency. Pass `--fail-on-quarantine=false` only when you intentionally want to accept an incomplete install.
- `--allow-young-platform-binary=false` (default): in Balanced mode, recompiles of pure platform-binary packages published less than 72 hours ago are quarantined until aged or explicitly approved (`capgate approve <review-id>`). Developers who want to allow same-day platform-binary recompiles can pass `--allow-young-platform-binary` (or set `"allow_young_platform_binary_recompile": true` in `policy.json`).

`capgate doctor` checks:
1. Active `NPM_CONFIG_REGISTRY` and `NPM_CONFIG_IGNORE_SCRIPTS` in the current process environment
2. Project and user `.npmrc` default and `@scope:registry=` routes (redacting secrets)
3. `node`, `npm`, `npx`, `pnpm`, and `yarn` binaries visible on `PATH`
4. Local Capgate store integrity and SHA-256 audit hash chain
5. Live `/healthz` reachability of a configured local proxy (when routing through Capgate)
6. End-to-end in-process loopback proxy self-check (verifying benign `200` and coupled-behavior `403 QUARANTINE`)
7. Live reachability of `api.osv.dev` (disable with `--osv=false` in air-gapped environments)
