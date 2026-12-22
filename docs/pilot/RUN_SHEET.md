# Douse `v1.2.2` Pilot Run Sheet (Issues #96 and #161)

This run sheet turns [PROTOCOL.md](PROTOCOL.md) and [CI_CHECKLIST.md](CI_CHECKLIST.md) into a step-by-step operator checklist for running the first real npm repository pilots on **Douse `v1.2.2` (Analyzer 26)** and recording apples-to-apples plain `npm` vs. Douse timings, approval handoffs, and first-use quarantines on long-used packages ([#96](https://github.com/akhilkinnera01/douse/issues/96), [#161](https://github.com/akhilkinnera01/douse/issues/161)).

Do not run this sheet against an external project until a maintainer signs [templates/participant-information.md](templates/participant-information.md). Never record private package names, private registry hosts, tokens, or unredacted logs.

---

## 1. First-Wave Candidate Matrix (Target: 2 Real npm Projects)

Start with two consenting npm projects (one single-package application and one npm workspaces monorepo). Add a third project with an authenticated private scope only when a participating team already uses one.

| Pilot slot | Project shape | Required criteria | Out of scope / defer |
|---|---|---|---|
| `app-a` | Single-package npm app or CLI | Committed `package-lock.json` or `npm-shrinkwrap.json`; ~50 to 300 resolved packages; commits in the last 90 days; clean `npm ci --ignore-scripts`; GitHub Actions CI; 2 participating contributors (A and B) | Projects requiring postinstall native builds for basic install verification, or git dependencies that run `prepare` |
| `workspace-b` | npm workspaces monorepo | Root `package-lock.json` with 2+ workspace packages; ~150 to 600 resolved packages; commits in the last 90 days; clean `npm ci --ignore-scripts`; GitHub Actions CI; 2 participating contributors (A and B) | Yarn 2+ workspaces (do not read `NPM_CONFIG_REGISTRY`); repos requiring branch-protection changes just to pilot |
| `scoped-c` *(optional)* | npm project with 1 authenticated scope (GitHub Packages, Artifactory, or Verdaccio) | Same as `app-a` plus existing scoped `.npmrc` auth via env var (e.g. `NODE_AUTH_TOKEN`); team keeps tokens strictly in env vars | Never create throwaway paid/org accounts just for the pilot; note `--osv-include-private=false` (default in `v1.2.2`) keeps private package names out of public `api.osv.dev` |

### Pre-pilot intake record (keep private until anonymized into `outcome.md`)

- [ ] Signed [participant-information.md](templates/participant-information.md) on file for each project
- [ ] Two contributors assigned (`A` and `B`) per project
- [ ] One realistic `--add` command chosen with the team (a dependency the team would actually add or update)
- [ ] Known intentional blocks checked against `v1.2.2` behavior (for example young `<72h` platform binary recompiles unless `--allow-young-platform-binary` is configured)

---

## 2. Pinned `v1.2.2` Machine Setup (Contributors A and B)

Both contributors pin the exact same **`v1.2.2`** release (Analyzer 26) and verify the installation before measuring.

### Option A: Verified GitHub Release installer (recommended for workstations and CI)

Linux / macOS:
```bash
curl -fsSL https://github.com/akhilkinnera01/douse/releases/download/v1.2.2/install.sh -o /tmp/douse-install.sh
bash /tmp/douse-install.sh --version v1.2.2
```

Windows (PowerShell):
```powershell
Invoke-WebRequest -Uri https://github.com/akhilkinnera01/douse/releases/download/v1.2.2/install.ps1 -OutFile $env:TEMP\douse-install.ps1
& $env:TEMP\douse-install.ps1 -Version v1.2.2
```

### Option B: npm package with SLSA provenance

```bash
npm install -g @akhilkinnera/douse@1.2.2
```

### Pre-flight verification

```bash
douse version
douse doctor
node scripts/pilot/pilot.mjs help
```

Record `douse version` (`v1.2.2`), Node.js version, npm version, and whether `douse doctor` flagged any `.npmrc` scoped registries or proxy issues (do not paste raw `.npmrc` paths or secrets).

---

## 3. Apples-to-Apples Measurement (`npm` vs. Douse `v1.2.2`)

Run from a checkout of the Douse repository (or a copy of `scripts/pilot/`), pointing `--repo` at the participating project's local checkout. Each trial alternates plain `npm` and `douse run` on fresh clones of the same commit with install scripts off on both sides.

### 3.1 Default `balanced` run (cold, warm, CI-shaped, add, churn, removal)

```bash
node scripts/pilot/pilot.mjs measure \
  --repo ~/src/<project> \
  --label app-a \
  --repeat 3 \
  --add "npm install --save-exact <chosen-package>" \
  --out app-a-v1.2.2-balanced.json
```

Verify redaction immediately before sharing any record:
```bash
node scripts/pilot/pilot.mjs check app-a-v1.2.2-balanced.json
```

### 3.2 Shadow-mode comparison (when cold `balanced` hits first-use quarantines)

If `douse-cold` blocks on first use (expected for some long-used packages under `#161`), run a second measurement in `audit-only` so you capture full install timings alongside the quarantine list:

```bash
node scripts/pilot/pilot.mjs measure \
  --repo ~/src/<project> \
  --label app-a \
  --repeat 3 \
  --douse-arg=--profile=audit-only \
  --add "npm install --save-exact <chosen-package>" \
  --out app-a-v1.2.2-audit-only.json
node scripts/pilot/pilot.mjs check app-a-v1.2.2-audit-only.json
```

### 3.3 Optional lockfile review check (`douse lockdiff` and `douse scan`)

Record `douse scan` on the project's active lockfile (Douse automatically prefers `npm-shrinkwrap.json` over `package-lock.json` to match npm):

```bash
douse scan --osv-fail-mode closed --json > app-a-scan.json
```

If the project uses a private registry scope, keep the default `--osv-include-private=false` and note how many private/unknown packages were excluded from public OSV in the JSON summary.

---

## 4. First-Use Quarantine Accounting (Issue #161)

Every time a cold install (`douse-cold` with an empty `--data-dir` and `--profile balanced`) quarantines a package the project has already used in production, capture **all** of these fields in [templates/triage-log.md](templates/triage-log.md):

1. **Package and version:** exact public `name@version` (or `@<scope-N>/<pkg-N>` if private).
2. **Long-used status:** how long the lockfile has carried this package/version (e.g. `>6 months`, `new in last 30d`).
3. **Selected predecessor baseline:** exact previous version Douse compared against (from `douse explain --last`), or `none` / `unverified`.
4. **Rule fired and `file:line` evidence:** copy the rule summary and `file:line` paths shown by `douse explain --last` (never paste private source snippets or secrets).
5. **Machine time vs. decision time:** time the blocked command with `pilot.mjs step`, and time the human review separately with a clock.
6. **Resolution path:** one of:
   - `project-approval`: added to `douse-approvals.json` via `douse approvals add` and merged via PR
   - `false-positive`: filed a public reproduction issue using [templates/defect-issue.md](templates/defect-issue.md)
   - `upgrade-or-replace`: updated/replaced the dependency
   - `real-finding`: left blocked after review

> **Reminder on `douse seed`:** `douse seed --lockfile <reviewed-lockfile>` records reviewed lockfile versions as trusted baselines for *future upgrades*. It does **not** admit or skip first-use evaluation of the seeded versions themselves. Do not tell participants that `douse seed` bypasses first-use quarantines.

---

## 5. Two-Contributor Approval Handoff (`douse-approvals.json`)

Perform once per project on the first real block (or first warning if nothing blocks in week 1):

1. **Contributor A** hits the block and records machine time:
   ```bash
   node scripts/pilot/pilot.mjs step --label a-first-attempt --out a-first-attempt.json -- \
     douse run --data-dir /tmp/douse-pilot-a -- npm ci
   ```
2. **Contributor A** inspects the finding using the exact `--data-dir` printed in the failure hint:
   ```bash
   douse explain --last --data-dir /tmp/douse-pilot-a
   ```
3. **Contributor A** opens a PR adding the SHA-512-bound approval to `douse-approvals.json`:
   ```bash
   douse approvals add <pkg>@<ver> --sha512 <128-hex-from-explain> \
     --reason "<what was reviewed and why it is safe>" \
     --ttl 90d --data-dir /tmp/douse-pilot-a
   ```
4. **Reviewer / Contributor B** reviews and merges the PR to the default branch.
5. **Contributor B**, from a fresh clone and a brand-new empty `--data-dir`, runs:
   ```bash
   git fetch origin
   node scripts/pilot/pilot.mjs step --label b-handoff --out b-handoff.json -- \
     douse run --approvals-ref origin/main --data-dir /tmp/douse-pilot-b -- npm ci
   ```
6. Record total elapsed time (A block to B clean install) and whether B needed any explanation outside the repository, `douse-approvals.json`, and Douse's own CLI output (disruption `D8`).

---

## 6. CI Pilot, Clean Removal, and Publication Gate

1. **CI introduction:** Follow [CI_CHECKLIST.md](CI_CHECKLIST.md) on a branch first (`DOUSE_VERSION: "1.2.2"`, shadow mode `audit-only` first, then `balanced` with `--approvals-ref`, caching `${{ runner.temp }}/douse` on default-branch pushes only, and fork-safe read-only permissions on PR checks).
2. **Clean removal (week 3):** Remove Douse from local aliases and CI, run:
   ```bash
   node scripts/pilot/pilot.mjs residue --project .
   node scripts/pilot/pilot.mjs residue --npm-cache "$(npm config get cache)"
   ```
   Verify a fresh clone installs cleanly with plain `npm ci` and leaves `git status` clean. Uninstall Douse (`install.sh --uninstall`, `install.ps1 -Uninstall`, or `npm uninstall -g @akhilkinnera/douse`).
3. **Redaction & sign-off:** Run `node scripts/pilot/pilot.mjs check` on every JSON record and `pilot.mjs redact` on every shared CI log excerpt. Draft [templates/outcome.md](templates/outcome.md) (including the `#161` first-use quarantine summary), share it with the project maintainers for approval before publishing, and file public defect issues for any `D1` to `D8` disruption.
