# CI checklist for Douse pilots (GitHub Actions)

Use this list when a pilot team introduces Douse in its GitHub Actions workflows (section 10 of [PROTOCOL.md](PROTOCOL.md)). Work on a branch first. For every item, record in the outcome: done or not applicable, the minutes it took, what had to change that the item did not say, and whether a secret had to be handled anywhere new. A "no" is a result, not a failure of the pilot.

The workflow at the end puts the items together. It was written for the pilot and has **not** been run in GitHub Actions; the rehearsal ran the same commands in a shell (see [REHEARSAL.md](REHEARSAL.md)). Treat the first pilot run of it as part of the measurement.

## Before changing anything

- [ ] **C1. Baseline.** Note the jobs that install dependencies, their install commands, Node.js and npm versions, any `setup-node` `cache:` setting, and the median duration of the install step over the last ten successful runs on the default branch.
- [ ] **C2. Credentials today.** Note how registry credentials reach npm: `setup-node` with `registry-url` (and `scope`), an `.npmrc` in the repository that reads `${ENV_VAR}`, or `npm config set` in a step. Note the secret's name, never its value.

## Installing Douse

- [ ] **C3. Pinned binary.** Install pinned `v1.2.2` via the verified release archive + `checksums.txt` ([CI_RECIPES.md](../CI_RECIPES.md#installing-douse-in-ci)) or `install.sh --version v1.2.2` ([INSTALL.md](../INSTALL.md)). Print `douse version` in the log.
- [ ] **C4. History for approvals.** Check out with `fetch-depth: 0` so `origin/<base branch>`, where `--approvals-ref` reads `douse-approvals.json` from, exists locally (C9).

## Wrapping installs

- [ ] **C5. Wrap each install.** Replace `npm ci` with `douse run --profile "$DOUSE_PROFILE" --data-dir "$RUNNER_TEMP/douse" --log-format json -- npm ci`, in every job and directory that installs. `douse run` exits `0` when the install passed, `1` when a package stayed quarantined (or npm itself exited `1`), and `2` for refusals and configuration errors; the `run_summary` line on standard error says which (`unresolved_quarantines`, `unresolved_refusals`, `child_exit_code`). Record every non-zero exit in the triage log.
- [ ] **C6. Shadow mode first.** With an empty data directory, Douse evaluates every package it has not seen and, with the default `balanced` profile, may quarantine packages the project has used for months (the rehearsal hit one in a single-package application and four in a workspace). Start with `DOUSE_PROFILE: audit-only`, which turns capability quarantines into warnings (blocklist matches and OSV malware advisories still block), and change it to `balanced` in a reviewed commit once the job can read the approvals it needs. Record how long shadow mode lasted and how many warnings it showed. `douse seed` does not replace this step: it records baselines for later upgrades and does not admit the seeded versions themselves.
- [ ] **C7. Project approvals (recommended) or workflow fallback.** Prefer `douse-approvals.json` read from the trusted base branch via `--approvals-ref "origin/${GITHUB_BASE_REF:-main}"` (C9). Only if the team opts out of `douse-approvals.json`, add reviewed `douse approve <package>@<version> --sha512 <digest> --reason "..." --data-dir "$RUNNER_TEMP/douse"` lines before the install step.
- [ ] **C8. Cache the data directory.** Restore it in every run with `actions/cache/restore`, and save it with `actions/cache/save` only from pushes to the default branch, so that pull requests start from what the default branch recorded and never write a cache that the default branch reads. Key it on the runner OS, the Douse version, and the lockfile hash (`**/npm-shrinkwrap.json`, `**/package-lock.json`). Record the cache size and the install step's time with and without the cache. A cache saved during shadow mode can be restored after the switch to `balanced`: Douse records warnings as warned, never as trusted baselines, so the switch still blocks what `balanced` blocks.
- [ ] **C9. Project approvals review gate.** Pass `--approvals-ref "origin/${GITHUB_BASE_REF:-main}"` to `douse run` (and `--require-full-coverage` when enforcing zero unobserved installs). Give `/douse-approvals.json` and `/.github/workflows/` code owners and require their review ([CI_RECIPES.md](../CI_RECIPES.md)).
- [ ] **C10. npm's own cache.** In `v1.2.2`, each `douse run` automatically gives npm an empty temporary cache under `<data-dir>/npm-cache/` so `setup-node` `cache: npm` no longer bypasses Douse. You can remove `cache: npm` from Douse-wrapped jobs and rely on caching `${{ runner.temp }}/douse` instead; verify `installed_npm_fulfilled` is `0` on fresh checkouts in the JSON `run_summary`.
- [ ] **C11. Install scripts.** `douse run` turns install scripts off. Record whether anything in the job needed them (for example a native module) and how the team ran them afterwards, if it did.

## Authenticated scoped registries

- [ ] **C12. Default registry stays public.** `douse run` refuses to run (exit `2`) when npm's default registry is not `https://registry.npmjs.org`. `setup-node` with `registry-url` and no `scope` makes that registry the default one, except for GitHub Packages, where it uses the repository owner as the scope. Set `scope:` so that only the scope is routed.
- [ ] **C13. Pick a setup and record it** (section 10.2 of the protocol). For `npm ci`, the choice makes no difference in CI: npm takes locked private tarballs from the URL in the lockfile, so `douse run` alone leaves the scope as it was, and a scope-only `douse start` sees nothing. A scope-only endpoint matters only in jobs that resolve versions, such as `npm install` or `npm update` in a dependency update job; the snippet after the workflow shows one. Record the scope as not inspected on `npm ci`.
- [ ] **C14. Tokens stay in variables.** Put tokens only in environment variables that npm expands (`//host/:_authToken=${NODE_AUTH_TOKEN}`), never in arguments, files you print, or cache paths. Never `cat` an `.npmrc` or print `npm config` output. GitHub masks secret values in logs, but not values derived from them (for example a base64 `_auth`).
- [ ] **C15. Share only redacted logs.** Before a log leaves the team, pass it through `node scripts/pilot/pilot.mjs redact --secret-env NODE_AUTH_TOKEN < job.log > job.redacted.log`, read the result, and send only that.
- [ ] **C16. Forks.** Pull requests from forks get a read-only `GITHUB_TOKEN` and no secrets. Keep the required Douse verdict job read-only (`contents: read`), never switch to `pull_request_target` over contributor code, and skip optional PR comments on fork PRs (`github.event.pull_request.head.repo.full_name == github.repository`). Record whether anything changed on fork PRs.

## Measuring and removing

- [ ] **C17. Duration.** Compare the install step's duration over at least five runs before and five after, on the same runner type, and attach the `run_summary` lines.
- [ ] **C18. Removal.** Restore the original install step, delete the Douse steps, the approval lines, the scope endpoint lines and any CODEOWNERS entries the pilot added, delete the cache entries (`gh cache list` and `gh cache delete <key>`, or the repository's Caches page), and confirm that the original workflow passes on a fresh run of the default branch.

## Example workflow

A pull request and default-branch job for a single npm project that also installs one private scope. Replace `@your-scope`, the registry URL, the secret name and the approval line with the team's own, and drop `registry-url` and `scope` if the project has no private scope. Pins follow this repository's workflows; check them when you copy.

```yaml
name: test
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      DOUSE_VERSION: "1.2.2"
      # Shadow mode first; change to balanced in a reviewed commit (C6).
      DOUSE_PROFILE: audit-only
      NODE_AUTH_TOKEN: ${{ secrets.PACKAGES_READ_TOKEN }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4
        with:
          node-version: 22
          registry-url: https://npm.pkg.github.com/
          scope: "@your-scope"
      - name: Install douse
        run: |
          base="https://github.com/akhilkinnera01/douse/releases/download/v${DOUSE_VERSION}"
          curl -fsSL "$base/douse_${DOUSE_VERSION}_linux_amd64.tar.gz" -o "$RUNNER_TEMP/douse.tar.gz"
          curl -fsSL "$base/checksums.txt" -o "$RUNNER_TEMP/checksums.txt"
          (cd "$RUNNER_TEMP" && grep " douse_${DOUSE_VERSION}_linux_amd64.tar.gz\$" checksums.txt | sed "s/douse_${DOUSE_VERSION}_linux_amd64.tar.gz/douse.tar.gz/" | sha256sum -c -)
          mkdir -p "$RUNNER_TEMP/bin" && tar -xzf "$RUNNER_TEMP/douse.tar.gz" -C "$RUNNER_TEMP/bin" douse
          echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
          douse version
      - name: Restore the Douse data directory
        uses: actions/cache/restore@0057852bfaa89a56745cba8c7296529d2fc39830 # v4
        with:
          path: ${{ runner.temp }}/douse
          key: douse-${{ runner.os }}-${{ env.DOUSE_VERSION }}-${{ hashFiles('**/npm-shrinkwrap.json', '**/package-lock.json') }}
          restore-keys: douse-${{ runner.os }}-${{ env.DOUSE_VERSION }}-
      - name: Install dependencies through Douse
        run: |
          douse run \
            --profile "$DOUSE_PROFILE" \
            --approvals-ref "origin/${GITHUB_BASE_REF:-main}" \
            --data-dir "$RUNNER_TEMP/douse" \
            --log-format json \
            -- npm ci
      - name: Save the Douse data directory
        if: github.event_name == 'push'
        uses: actions/cache/save@0057852bfaa89a56745cba8c7296529d2fc39830 # v4
        with:
          path: ${{ runner.temp }}/douse
          key: douse-${{ runner.os }}-${{ env.DOUSE_VERSION }}-${{ hashFiles('**/npm-shrinkwrap.json', '**/package-lock.json') }}
      # ...the project's own build and test steps
```

Notes on the example:

- `setup-node` writes `//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}` and `@your-scope:registry=https://npm.pkg.github.com/` to a user configuration file of its own; the default registry stays public, so `douse run` accepts the configuration, and `npm ci` takes the locked `@your-scope` tarballs from GitHub Packages with that token, as before.
- `--approvals-ref "origin/${GITHUB_BASE_REF:-main}"` reads reviewed SHA-512 approvals from `douse-approvals.json` on the trusted base branch (no-op if the file does not exist yet).
- Saving only on pushes means the first pull requests after the change run with an empty data directory; expect cold first-use times until a push to `main` saves a warm cache.

### A job that resolves private-scope versions

Only a step that resolves versions (`npm install <package>`, `npm update`) sends a private scope through a scope-only endpoint. In such a job, after `setup-node` and the Douse install step above, start the endpoint and point the scope at it:

```yaml
      - name: Route @your-scope through a scope-only Douse endpoint
        run: |
          douse start --addr 127.0.0.1:4874 --upstream https://npm.pkg.github.com/ \
            --data-dir "$RUNNER_TEMP/douse-scope" --log-format json > "$RUNNER_TEMP/douse-scope.log" 2>&1 &
          for i in $(seq 1 50); do curl -fsS http://127.0.0.1:4874/healthz > /dev/null && break; sleep 0.2; done
          npm config set --location=user "@your-scope:registry" "http://127.0.0.1:4874/"
          npm config set --location=user "//127.0.0.1:4874/:_authToken" '${NODE_AUTH_TOKEN}'
      - name: Update dependencies through Douse
        run: douse run --profile "$DOUSE_PROFILE" --data-dir "$RUNNER_TEMP/douse" --log-format json -- npm update
```

- The single quotes around `${NODE_AUTH_TOKEN}` keep the shell from expanding it: npm stores the reference and reads the variable when it sends the request, and `douse start` forwards the header upstream.
- Entries the update adds for `@your-scope` record `http://127.0.0.1:4874/` as their `resolved` URL, which no other machine can reach. Remove those `resolved` fields before the job commits or opens a pull request (section 10.2 of the protocol), and record it.
- For a registry on a private network address (an internal Artifactory or Verdaccio), add `--allow-private-upstream` to `douse start`, and `--require-publish-timestamps=false` if its metadata has no `time` map. The rehearsal's stub registry ran on `127.0.0.1` and needed the first.
