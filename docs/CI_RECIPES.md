# CI & Automation Recipes

Ready-to-copy workflows for running Douse in pull requests, scheduled lockfile monitoring, and developer IDE verification without changing your team's existing `npm` setup upfront.

### Installing `douse` in CI

Pin an explicit Douse release rather than `@latest`. The installation examples below use `v1.2.1` to illustrate the syntax; that version is **not compatible with the updated workflows** below. Before enabling either workflow, set the repository's `DOUSE_VERSION` Actions variable to a trusted release tag or full commit SHA that includes these changes. In particular, the PR gate requires `douse lockdiff --osv-fail-mode closed`, and the monitor requires the full-coverage marker in `douse scan --markdown` before closing issues.

**Option A: Prebuilt GitHub Release tarball + SHA-256 verification (fastest, no Go toolchain required)**

```bash
VERSION=1.2.1
curl -fsSL "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/douse_${VERSION}_linux_amd64.tar.gz" -o douse.tar.gz
curl -fsSL "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt" -o checksums.txt
grep " douse_${VERSION}_linux_amd64.tar.gz$" checksums.txt | sed "s/douse_${VERSION}_linux_amd64.tar.gz$/douse.tar.gz/" | sha256sum -c -
tar -xzf douse.tar.gz douse && sudo mv douse /usr/local/bin/douse
```

**Option B: npm (`@akhilkinnera/douse`, Node 18+, zero install scripts, npm SLSA provenance)**

```bash
npm install --global @akhilkinnera/douse@1.2.1
douse version
```

**Option C: `go install` (Go 1.26)**

```bash
go install github.com/akhilkinnera01/douse/cmd/douse@v1.2.1
```

**Option D: Build from a pinned source checkout (Go 1.26, zero external Go modules)**

```bash
git clone --depth 1 --branch v1.2.1 https://github.com/akhilkinnera01/douse.git /tmp/douse-src
(cd /tmp/douse-src && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/douse ./cmd/douse) && sudo mv /tmp/douse /usr/local/bin/douse
```

Options A and D write to `/usr/local/bin`. To install without `sudo`, use the release's install script instead (v1.2.0 and later). It checks the archive against `checksums.txt` in the same way and installs into the directory you name ([INSTALL.md](INSTALL.md)):

```bash
VERSION=1.2.1
echo "$HOME/.local/bin" >> "$GITHUB_PATH" # GitHub Actions: later steps find douse on PATH
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/install.sh"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
grep ' install.sh$' checksums.txt | sha256sum -c - && sh install.sh --version "v${VERSION}" --dir "$HOME/.local/bin"
```

---

## 1. Single Updating PR Comment (`douse lockdiff`)

Runs on every pull request so the required check always reports a status (a fast no-op when no lockfile changed). When `npm-shrinkwrap.json`, `package-lock.json`, or `pnpm-lock.yaml` changes, the job evaluates each changed project directory once, including independent projects nested in a monorepo. `douse lockdiff` selects the active lockfile separately on the base and head (`npm-shrinkwrap.json` over `package-lock.json`, else `pnpm-lock.yaml`), treats a new project's first lockfile as all additions, and generates one combined reviewer summary (`<!-- douse-lockdiff-comment -->`) showing:

- Blocking capability deltas, OSV `MAL-*` advisories, and deterministic Review IDs (`ds-...`)
- Explicit OSV coverage status (`osv: checked|partial|unavailable|skipped|disabled`); the PR gate fails on unavailable required lookups. Privacy exclusions are shown separately and are not retried against public OSV.
- Owning monorepo workspaces and dependency chains (`apps/web -> esbuild@0.25.12 -> ...`)
- Zero-extra-download policy rollout preview (`--compare-profile strict`)
- Clean allowed changes collapsed inside `<details>`

The required **verdict job** runs with `contents: read` only, so fork pull requests evaluate cleanly without failing on read-only tokens. Optional PR comment writes run in a separate job gated on same-repository pull requests (never switch to `pull_request_target` with untrusted contributor code).

Exit codes:

| Exit code | Meaning | Workflow action |
| :---: | --- | --- |
| `0` | Valid report produced; all dependency changes passed | Upload summary (optional PR comment on same-repo PRs) and pass check |
| `1` | Valid report produced; one or more changes quarantined or failed per-package verification | Upload summary (optional PR comment on same-repo PRs) and fail check |
| `2` | Operational error (no active head lockfile, shadowed `package-lock.json`, invalid git ref, invalid flags, parse/config failure, OSV outage under `--osv-fail-mode closed`, or registry/network/budget failure with no confirmed security findings) | Fail job immediately **without** posting or modifying comments |

Save as `.github/workflows/douse-pr-review.yml`:

```yaml
name: Douse Lockfile Review

on:
  pull_request:

permissions:
  contents: read

jobs:
  lockdiff:
    runs-on: ubuntu-latest
    outputs:
      has_comment: ${{ steps.lockdiff.outputs.has_comment }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Check whether any supported lockfile changed
        id: changes
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          changed="$RUNNER_TEMP/douse-changed-lockfiles"
          git diff --name-only --no-renames -z "$BASE_SHA" HEAD -- \
            'npm-shrinkwrap.json' '**/npm-shrinkwrap.json' \
            'package-lock.json' '**/package-lock.json' \
            'pnpm-lock.yaml' '**/pnpm-lock.yaml' > "$changed"
          if [ -s "$changed" ]; then
            echo "changed=true" >> "$GITHUB_OUTPUT"
          else
            echo "changed=false" >> "$GITHUB_OUTPUT"
            echo "No supported lockfile changed."
          fi

      - uses: actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff # v5
        if: steps.changes.outputs.changed == 'true'
        with:
          go-version: "1.26.x"

      - name: Install compatible Douse build
        if: steps.changes.outputs.changed == 'true'
        env:
          DOUSE_VERSION: ${{ vars.DOUSE_VERSION }}
        run: |
          if [[ ! $DOUSE_VERSION =~ ^(v[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]{40})$ ]]; then
            echo "::error::Set DOUSE_VERSION to a compatible release tag or trusted commit SHA."
            exit 2
          fi
          go install "github.com/akhilkinnera01/douse/cmd/douse@$DOUSE_VERSION"
          help=$(douse lockdiff -h 2>&1 || true)
          if ! grep -Fq -- '-osv-fail-mode' <<< "$help"; then
            echo "::error::Pinned Douse build does not support lockdiff --osv-fail-mode."
            exit 2
          fi

      - name: Diff every changed project and render combined summary
        id: lockdiff
        if: steps.changes.outputs.changed == 'true'
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
        run: |
          root=$PWD
          summary="$RUNNER_TEMP/douse-pr-comment.md"
          report="$RUNNER_TEMP/douse-project-report.md"
          : > "$summary"
          declare -A reviewed=()
          result=0
          while IFS= read -r -d '' lockfile; do
            project=.
            if [[ $lockfile == */* ]]; then project=${lockfile%/*}; fi
            if [[ -n ${reviewed[$project]+x} ]]; then continue; fi
            reviewed[$project]=1
            code=0
            (cd -- "$root/$project" && douse lockdiff \
              --base "$BASE_SHA" --head HEAD \
              --profile balanced --compare-profile strict --osv-fail-mode closed \
              --markdown) > "$report" || code=$?
            if [[ $code != 0 && $code != 1 ]] || ! grep -Fxq '<!-- douse-lockdiff-comment -->' "$report"; then
              echo "has_comment=false" >> "$GITHUB_OUTPUT"
              echo "::error::A project lockfile review failed operationally; not posting a partial report."
              exit 2
            fi
            if [[ $code == 1 ]]; then result=1; fi
            { cat "$report"; printf '\n'; } >> "$summary"
          done < "$RUNNER_TEMP/douse-changed-lockfiles"
          echo "exit_code=$result" >> "$GITHUB_OUTPUT"
          echo "has_comment=true" >> "$GITHUB_OUTPUT"
          cat "$summary" >> "$GITHUB_STEP_SUMMARY"

      - name: Upload PR comment markdown for same-repo PRs
        if: steps.lockdiff.outputs.has_comment == 'true' && github.event.pull_request.head.repo.full_name == github.repository
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          name: douse-pr-comment
          path: ${{ runner.temp }}/douse-pr-comment.md
          retention-days: 1

      - name: Fail check when lockdiff blocked an upgrade
        if: steps.changes.outputs.changed == 'true' && steps.lockdiff.outputs.exit_code != '0'
        run: exit "${{ steps.lockdiff.outputs.exit_code }}"

  comment:
    needs: lockdiff
    if: always() && needs.lockdiff.outputs.has_comment == 'true' && github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4
        with:
          name: douse-pr-comment
      - name: Create or update single PR comment
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7
        with:
          script: |
            const fs = require("fs");
            const marker = "<!-- douse-lockdiff-comment -->";
            const body = fs.readFileSync("douse-pr-comment.md", "utf8");
            if (!body.trim() || !body.includes(marker)) {
              core.setFailed("Refusing to post PR comment: douse-pr-comment.md is empty or missing expected marker.");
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
```

> **Tip:** To also upload findings to GitHub Code Scanning, run a second pass with `--sarif > douse.sarif` and pass it to `github/codeql-action/upload-sarif`.

> **Project approvals:** This workflow already honors the approvals in `douse-approvals.json` as the PR's base commit holds it, because `--base` is also the revision `douse lockdiff` reads approvals from. An approval that the pull request itself adds is listed in the comment but not honored. See [section 4](#4-sharing-approvals-through-the-repository-douse-approvalsjson).

---

## 2. Scheduled Daily Lockfile Monitor (`douse scan`)

Packages that were clean at install time can later receive an OpenSSF Malicious Packages (`MAL-*`) disclosure. `douse scan` batches eligible entries from the active lockfile against OSV and traces findings to affected workspaces and dependency paths. It reports `osv=checked|partial|unavailable|skipped|disabled` and `local_store=checked|not_found|disabled`. To keep non-public inventory private, missing or private origin is excluded from public OSV by default. A mixed-source scan can still produce blocking findings, but an incomplete or local-only scan never auto-closes a monitoring issue.

Exit codes are designed specifically for unattended issue automation:

| Exit code | Meaning | Workflow action |
| :---: | --- | --- |
| `0` | No blocking findings in the sources checked | Close the monitor issue only if the report confirms complete live OSV coverage |
| `1` | Blocking finding (`MAL-*` malware, integrity conflict, local quarantine, or CVE if `--fail-on-cve`) | Open or update one tracking issue in place |
| `2` | Operational error (missing/invalid lockfile, invalid `--data-dir`, zero active sources) or OSV unreachable (`--osv-fail-mode closed`, default) | Fail the workflow run **without** creating, updating, or closing any issue |

Save as `.github/workflows/douse-lockfile-monitor.yml`:

```yaml
name: Douse Daily Lockfile Monitor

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

      - name: Install compatible Douse build
        env:
          DOUSE_VERSION: ${{ vars.DOUSE_VERSION }}
        run: |
          if [[ ! $DOUSE_VERSION =~ ^(v[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]{40})$ ]]; then
            echo "::error::Set DOUSE_VERSION to a compatible release tag or trusted commit SHA."
            exit 2
          fi
          go install "github.com/akhilkinnera01/douse/cmd/douse@$DOUSE_VERSION"
          help=$(douse scan -h 2>&1 || true)
          if ! grep -Fq -- '-osv-include-private' <<< "$help"; then
            echo "::error::Pinned Douse build does not support public OSV origin exclusions."
            exit 2
          fi

      - name: Scan active lockfile against OSV batch advisories
        id: scan
        run: |
          set +e
          douse scan \
            --markdown > douse-scan.md
          code=$?
          echo "exit_code=$code" >> "$GITHUB_OUTPUT"
          if [ "$code" != "0" ] && [ "$code" != "1" ]; then
            echo "::error::douse scan could not complete (exit $code); skipping issue state changes."
            exit "$code"
          fi
          if [ ! -s douse-scan.md ] || ! grep -Fq "<!-- douse-lockfile-scan -->" douse-scan.md; then
            echo "::error::douse scan produced empty or malformed markdown output; skipping issue state changes."
            exit 2
          fi
          cat douse-scan.md
          exit 0

      - name: Open, update, or close tracking issue
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7
        env:
          SCAN_EXIT: ${{ steps.scan.outputs.exit_code }}
        with:
          script: |
            const fs = require("fs");
            const marker = "<!-- douse-lockfile-scan -->";
            const exitCode = process.env.SCAN_EXIT;
            if (exitCode !== "0" && exitCode !== "1") {
              core.setFailed(`Unexpected douse scan exit code: ${exitCode}`);
              return;
            }
            const body = fs.readFileSync("douse-scan.md", "utf8");
            if (!body.trim() || !body.includes(marker)) {
              core.setFailed("Refusing to modify tracking issues: douse-scan.md is empty or missing expected marker.");
              return;
            }
            const blocking = exitCode === "1";
            const completeCoverage = body.split(/\r?\n/, 2)[1] === "<!-- douse-lockfile-scan-osv: checked -->";
            if (!blocking && !completeCoverage) {
              core.notice("No confirmed blocking findings, but live OSV coverage was not complete. Leaving issue state unchanged.");
              return;
            }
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
                  title: "Security: Douse lockfile monitor found affected npm dependencies",
                  body,
                });
              }
            } else if (existing) {
              await github.rest.issues.createComment({
                owner,
                repo,
                issue_number: existing.number,
                body: "Closing automatically: the latest `douse scan` run completed live advisory coverage with no blocking findings in the active lockfile.",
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

## 3. Verifying IDE & Developer Shell Protection (`douse doctor`)

IDE-triggered installs (VS Code tasks, JetBrains npm tool windows) sometimes run outside the shell where `NPM_CONFIG_REGISTRY` is exported. Add a one-line verification task or pre-flight check using `douse doctor`:

```bash
# Human-readable diagnostics (redacts all .npmrc tokens and URL credentials)
douse doctor

# Machine-readable JSON for editor/CI scripts
douse doctor --json
```

When running wrapped installs locally or in CI (`douse run -- npm install ...`), note two developer-controllable guardrails:

- `--fail-on-quarantine=true` (default): exits `1` if Douse quarantined any package during the run, even if `npm` exited `0` after skipping an optional platform dependency. Pass `--fail-on-quarantine=false` only when you intentionally want to accept an incomplete install.
- `--allow-young-platform-binary=false` (default): in Balanced mode, recompiles of pure platform-binary packages published less than 72 hours ago are quarantined until aged or explicitly approved (`douse approve <review-id>`). Developers who want to allow same-day platform-binary recompiles can pass `--allow-young-platform-binary` (or set `"allow_young_platform_binary_recompile": true` in `policy.json`).

To introduce wrapped installs into an existing GitHub Actions workflow (shadow mode first, caching the data directory, approvals, and routing an authenticated scope without logging its token), follow the pilot [CI checklist](pilot/CI_CHECKLIST.md).

`douse doctor` checks:
1. Active `NPM_CONFIG_REGISTRY` and `NPM_CONFIG_IGNORE_SCRIPTS` in the current process environment
2. Project and user `.npmrc` default and `@scope:registry=` routes (redacting secrets)
3. `node`, `npm`, `npx`, `pnpm`, and `yarn` binaries visible on `PATH`
4. Local Douse store integrity and SHA-256 audit hash chain
5. Live `/healthz` reachability of a configured local proxy (when routing through Douse)
6. End-to-end in-process loopback proxy self-check (verifying benign `200` and coupled-behavior `403 QUARANTINE`)
7. Live reachability of `api.osv.dev` (disable with `--osv=false` in air-gapped environments)

---

## 4. Sharing Approvals Through the Repository (`douse-approvals.json`)

A release approved with `douse approve` is allowed on one workstation only. To allow it for every developer and CI job, record the approval in the project approvals file and merge it like code. Douse honors the file only as a trusted revision holds it (the base branch in pull requests, or the `--approvals-ref` you name), so a pull request cannot approve its own dependencies. See [CONFIGURATION.md](CONFIGURATION.md#8-project-approvals-douse-approvalsjson) for the format and precedence and [THREAT_MODEL.md](THREAT_MODEL.md) for the trust model.

**1. Approve the reviewed release in a change of its own.** For each quarantined release that an approval can allow, the lockfile review comment gives the command to run, with the SHA-512 that the lockfile pins. After reviewing the release, run it on a branch of its own:

```bash
git switch -c approve-color-pad origin/main
douse approvals add color-pad@1.0.1 \
  --sha512 "<SHA-512 from the lockfile review comment>" \
  --reason "Reviewed the new postinstall script: it only builds the native addon" \
  --reference "https://github.com/example/app/pull/1234"
git add douse-approvals.json
git commit -m "Approve color-pad 1.0.1"
```

The approval expires after 90 days unless you pass `--ttl` or `--expires`. Open the branch as its own pull request.

**2. Merge it, then re-run the dependency check.** Once the approval is on the base branch, re-run the lockfile review of the dependency pull request (re-run the job, or push to the pull request): `douse lockdiff --base "origin/${{ github.base_ref }}"` now reads the approval from the base branch and allows that exact tarball. If the dependency pull request carries the approval itself, its comment lists the approval under **Project Approvals** as not yet honored and the release stays quarantined until the approval is merged on its own.

**3. Require review of the file and of the workflow.** The approval is only as strong as the review of the change that adds it, and a `pull_request` workflow runs the workflow file of the pull request itself. Give both owners, and turn on **Require review from Code Owners** in the branch protection or ruleset of the base branch:

```text
# .github/CODEOWNERS
/douse-approvals.json   @your-org/dependency-reviewers
/.github/workflows/     @your-org/dependency-reviewers
```

**4. Use the same approvals on workstations.** On a developer machine, even with an empty `~/.douse`:

```bash
git fetch origin
douse run --approvals-ref origin/main -- npm ci
```

`douse run` reads the file from `origin/main` once at startup and prints what it honors; an approval only in your working tree is listed but not honored. A persistent `douse start --approvals-ref origin/main` reads the file at startup too, so restart it after approvals change.

**Notes:**
- Reading approvals needs no secret and no extra permission: they come from the git history that `actions/checkout` fetched with `fetch-depth: 0`.
- To withdraw an approval, run `douse approvals revoke color-pad@1.0.1` and merge the change; `douse revoke` edits only one workstation's data directory.
- A job that checks each push to the default branch with `douse lockdiff --base HEAD~1 --head HEAD` reads approvals from `HEAD~1`. Merging the approval before the dependency change, as above, keeps that check passing too.

## Packaged npm smoke tests

Cross-platform packaged validation runs in `.github/workflows/release-validation.yml`
on pull requests targeting `main` and via manual `workflow_dispatch` on release
candidates (while `.github/workflows/ci.yml` runs Go race/fuzz/staticcheck/govulncheck,
hardened Docker smoke, and Linux live benign `npm install` + `scan` + `doctor`
gates on every PR and `main` push).

The release validation matrix builds GoReleaser snapshot archives, verifies
SHA-256 checksums and CycloneDX SBOMs, extracts the matching archive on fresh
`ubuntu-latest`, `macos-latest`, and `windows-latest` runners, pins and reports
Node (`24.12.0`) and npm (`11.17.0`), and runs three packaged suites with
platform-labeled diagnostics:

| Suite | Scope | Runs on PRs | Runs on Release Candidates |
| --- | --- | :---: | :---: |
| `scripts/ci/packaged-npm-smoke.mjs` | Protected public install, installed CLI run, portable lockfile check, independent ordinary & protected `npm ci` (with Douse audit routing assertions), and protected `npx` (via `cmd.exe` shims on Windows) | Yes (Linux, macOS, Windows) | Yes (Linux, macOS, Windows) |
| `TestPackagedMixedRegistries` | Mixed public + authenticated `@scope:registry` routing with disposable per-runner credentials, zero credential leaks in logs/lockfiles, offline lockfile preservation, and default-proxy isolation on scoped-only installs | Yes (Linux, macOS, Windows) | Yes (Linux, macOS, Windows) |
| `TestPackagedOutageAndRecovery` | Pre-run effective npm config rejection (`.npmrc`, `NPM_CONFIG_REGISTRY`, CLI `--registry`, custom `--upstream`), OSV advisory outage & recovery under `--osv-fail-mode closed` (required + optional deps exiting `2`) and `open` (`osv_status: unavailable`), and registry outage & recovery (scoped registry, packaged `douse run` upstream `502` -> exit `2` -> recovery, and packaged `douse start` + `npm` `503` -> recovery) | Yes (Linux, macOS, Windows) | Yes (Linux, macOS, Windows) |

Local equivalents after unpacking the appropriate archive and selecting the Node
and npm versions in the workflow:

```sh
node scripts/ci/packaged-npm-smoke.mjs ./douse
DOUSE_TEST_PACKAGED_BINARY="$PWD/douse" go test -v -count=1 -run '^(TestPackagedMixedRegistries|TestPackagedOutageAndRecovery)$' ./cmd/douse
```

On Windows, supply the absolute path to `douse.exe` instead.

PR validation and tagged releases each pack one npm tarball from their verified
GoReleaser archives. Linux, macOS, and Windows install that same SHA-256-pinned
tarball and use its npm shim to run `version`, `doctor`, and a wrapped npm
install against a local benign fixture. The test verifies the installed result,
the Douse audit digest, and temp cleanup. The local fixture uses Douse's generic
command mode; the public-registry smoke above still covers direct npm/npx mode.
The tagged workflow publishes only the tarball that passed all three runners.

## Install script tests

The `installer` job in the same workflow checks `install.sh` and `install.ps1` on `ubuntu-latest`, `macos-latest`, and `windows-latest` runners. It runs `go test ./scripts/install`, which runs both scripts offline against a release server that the test starts. Then `scripts/ci/installer-smoke.sh` (`installer-smoke.ps1` on Windows) serves the snapshot release from a local web server and follows [INSTALL.md](INSTALL.md): it checks the script against `checksums.txt`, installs Douse, opens a new terminal that must find `douse` on `PATH` and run `douse version`, runs a protected `douse run -- npm install semver@7.7.2` with scripts ignored, upgrades to a newer build while `douse start` is running, and uninstalls.

Local equivalent on Linux or macOS, with `goreleaser`, `node`, `npm`, `python3`, `jq`, and `curl` installed. The smoke test works under a temporary `HOME`, so it leaves your shell startup files, `~/.local/bin`, and `~/.douse` alone:

```sh
go test -count=1 ./scripts/install
tag=$(go run ./cmd/douse version | awk '{print $2}')
GORELEASER_CURRENT_TAG=$tag goreleaser release --snapshot --clean --skip=sbom,sign
cp scripts/install/install.sh scripts/install/install.ps1 dist/
bash scripts/ci/installer-smoke.sh dist "$tag"
```

`installer-smoke.ps1` changes the user `PATH` of the account that runs it, so it runs only where `CI=true`, such as a disposable GitHub Actions runner.

---

## Rolling Out One Policy Across Many Repositories

To make Douse a required check in many repositories, keep the policy in a central repository, pin it in every repository by commit and SHA-256 (`--policy-ref`, `--policy-sha256`), honor each repository's project approvals from its base branch, and move repositories through audit, warn and enforce stages. [ORGANIZATION_ROLLOUT.md](ORGANIZATION_ROLLOUT.md) describes the roles and procedures, and `scripts/org-rollout/` holds a reference organization job and a check for the policy repository. It is a proposal that has been rehearsed in a sandbox and not yet piloted.
