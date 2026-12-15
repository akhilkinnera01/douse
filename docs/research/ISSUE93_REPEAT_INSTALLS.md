# Issue 93: repeat installs, inspection coverage and the warm data-directory path

This note answers the three acceptance points of [#93](https://github.com/akhilkinnera01/douse/issues/93) with measurements of the code after Phase 2 pull requests 1 to 3 (#105, #106, #107) and the commits of `fix/repeat-install-coverage`. The Phase 1 baseline and the Phase 2 plan are in [ISSUE93_PERF_BASELINE.md](ISSUE93_PERF_BASELINE.md). [BENCHMARKS.md](../BENCHMARKS.md#repeat-installs) summarizes the same result files.

| Acceptance point | Answered in |
| --- | --- |
| Repeat-install measurements for realistic project and CI workloads, by npm cache, Douse CAS and lockfile state, with raw measurements, runner metadata and request counts | Sections 2 and 4, [repeat_install_matrix.json](../../bench/results/repeat_install_matrix.json) |
| Which packages were checked under the current policy, which reused a prior verdict and which npm fulfilled without a Douse request, including policy and advisory changes | Sections 5 to 7, and the `coverage` object of every `run_summary` |
| A profile of the slow path, improvements measured on the same workloads, and the assurance each mode provides | Sections 3, 6 and 8 to 10 |

## 1. Findings

1. **The 1.23 s and 7.02 s in the issue measure different installs.** Both ran `npm install` without a lockfile. Plain npm had its packuments and package archives (tarballs) in a warm npm cache, while the Douse run started with an empty npm cache ([run_install_latency.cjs](../../bench/results/run_install_latency.cjs)). Here the same Vite + React install takes 1.68 s with plain npm and a warm npm cache, and 5.62 s through `douse run` with a restored data directory. Without a lockfile npm 10 asks for the full packument of every package it resolves: 70 documents here for 14 installed packages, most of them for optional packages that npm resolves but does not install. Under `douse run` npm never finds them in its own cache, because Douse listens on a new port on every run and npm keys cached documents by URL. Douse keeps no full documents on disk, so every such run downloads them again: 70 documents, 84.4 MB and 1935 ms of Douse CPU time for Vite + React, whatever either cache holds (5.28 s with both restored). That is the slow path. Plain npm with an empty cache takes 4.39 s for the same install.

2. **With a lockfile, a restored data directory removes most of what Douse adds.** For Vite + React, plain `npm ci` with an empty npm cache takes 0.96 s. Through `douse run`, also with an empty npm cache, it takes 2.50 s with an empty data directory and 1.17 s with the data directory restored: Douse adds 0.21 s instead of 1.53 s, and every archive is still judged in the run (sections 5 and 6). For the CLI project the same three figures are 0.60, 1.07 and 0.75 s. Plain `npm ci` with a warm npm cache takes 0.62 s for the web app and 0.42 s for the CLI project.

3. **A restored npm cache keeps archives away from Douse, and the run summary now says so.** With both caches restored, `douse run npm ci` sends Douse no request (0.78 s): npm takes every archive from its own cache by integrity. The run summary counts all 15 packages as `npm_fulfilled` and gives the standing of Douse's verdict on record for each. The same holds for `npm install` over an existing `node_modules`, and for the archives of an install without a lockfile. A lockfile written by `douse run`, which leaves `resolved` out, sends every packument and archive through Douse whatever npm's cache holds, because npm reads an archive from its cache by integrity only when the lockfile names its URL.

4. **Policy and advisory changes show up.** After a policy change, a run that reaches Douse judges every artifact again under the new policy, and a run that npm serves itself reports every verdict on record as `stale`. After OSV flags a package, a run from the restored data directory with an empty npm cache quarantines it and `npm ci` fails. An install that npm serves itself is not told, unless an earlier run through Douse recorded the advisory (the artifact then reads `refused` and the run prints a warning) or `douse scan` checks the lockfile (exit 1).

5. **One fix, measured.** The registry sends a weak ETag with a compressed 200 and the strong form of the same tag with the 304 for it, and Douse rewrote a cached packument on disk whenever the two differed as strings. A data directory restored from a CI cache holds the tags of the 200s, so every run rewrote every entry it revalidated. Comparing tags the way `If-None-Match` does (commit `f85f323`) cut Douse's CPU time by 18 to 41% and its Go allocations by 46 to 73% on installs from a canonical lockfile with a restored data directory, `douse start` included. Wall-clock medians moved within the run-to-run spread (section 9).

6. **What is left on the warm path** (section 8). With a lockfile, the largest costs are reading the cached packument metadata back from disk, ordering previous versions for the predecessor check, and TLS handshakes to the registry. Without a lockfile, parsing, validating and rewriting full packuments dominates, with the gzip and garbage collection work that comes with them. With OSV latency, the waits of finding 8 outweigh all of these.

7. **The unmerged branches** (section 10). `fix/run-npx-cache` closes the gap in finding 3 for `douse run`: with npm's cache restored, every archive is judged in the run, from the data directory when it is restored (0.88 s for the web app's `npm ci` on the merge, against 0.50 s for plain `npm ci` with a warm npm cache in the same rounds) and from the network when it is not (2.16 s). An existing `node_modules` still sends Douse nothing. `perf/osv-microbatching-v2` leaves the lookups of a single install unbatched by design, so it changed neither the OSV requests nor the times here, with or without a delay on OSV answers.

8. **With OSV latency, OSV round trips set the pace of the warm path.** With a 250 ms delay on every stub answer, each archive judged from the restored data directory waited about 251 ms for the lookup of its baseline release; the lookup for the requested version runs alongside the other checks and added about 4 ms. npm fetches archives over at most 15 connections, so the waits add up in waves: `douse run npm ci` took 2.05 s for the server app's 66 archives against 0.79 s for plain `npm ci` in the same rounds, and 1.13 s against 0.77 s for the web app (section 10.3). CPU work on the warm path is small next to that.

## 2. How this was measured

- **Where:** a sandbox VM, not a GitHub-hosted runner: linux 6.18.44-fc-v1607 x64, Intel(R) Xeon(R) Processor @ 2.10GHz (4 logical CPUs), 15.7 GiB RAM, Node v22.23.5, npm 10.9.9, go1.26.0. Each result file says so in `environment.runner_label`. The result files were recorded one after another on 2026-12-14, and the runs within each file in sequence.
- **Registry:** the public npm registry over the internet. Times include its latency and CDN behavior. With a warm cache, plain npm answered every packument and archive from its cache without a request in every run (no `http fetch` line), so its warm rows include no registry round trip.
- **OSV:** api.osv.dev was not reachable, so a stub in the harness process answered `/v1/query` and `/v1/querybatch` through `--osv-url`: an empty answer, or a `MAL-` advisory for the package an advisory cell flags. The stub answers at once except in one comparison (section 10), where it waits 250 ms before each answer, about what the Phase 1 baseline measured per OSV request (35.4 s over 135 overlapping requests). Real OSV latency differs by place and load.
- **Builds** (all `go build -buildvcs=false ./cmd/douse`):
  - this branch at `1cc26f3` (`fix/repeat-install-coverage` on `origin/main` `6dbdcf8`). The commits after it on the branch change only documentation, result files and the report generator;
  - before the ETag fix: `175176f`, the same branch without `f85f323`;
  - the merge: local commit `1e843d8`, which merges `fix/run-npx-cache` (`65cd638`) and then `perf/osv-microbatching-v2` (`f3b62dd`) into this branch at `1cc26f3`. Both merges have no conflicts. The commit was not pushed; merging the same commits in the same order gives tree `f0e609295776`;
  - profiles: the first two built with `-tags profile`.
- **Workloads:** a CLI project (commander 12.1.0, yargs 17.7.2, chalk 5.3.0, semver 7.6.3; 19 packages), a web app (vite 6.3.5 and react 19.1.0 with rollup pinned to 4.40.0; 15 packages from the lockfile, 14 when npm resolves without one, which leaves out `@rollup/rollup-linux-x64-musl`) and, for the before and after comparisons and the profiles, a server app (express 5.1.0; 68 packages, 66 distinct archives).
- **States:** each cell changes one thing at a time.

  | Dimension | Values |
  | --- | --- |
  | npm cache | empty, or warm (holds every archive any cell installs) |
  | Douse data directory | empty, or restored (left by `douse run npm ci` on the lockfile, `douse run npm install` without one, and `douse run npm ci` on the lockfile that install wrote, each with an empty npm cache) |
  | Project | no lockfile; npm's lockfile (`resolved` URLs on registry.npmjs.org); the lockfile `douse run` writes (no `resolved`); npm's lockfile with an installed `node_modules` |
  | Command | `npm install` or `npm ci` |
  | Douse | none (plain npm), `douse run`, `douse start` (npm pointed at the daemon) or `douse scan` |
  | Change after the data directory was saved | none, a policy change (one more allowed egress host), or an OSV advisory for one installed package |

- **Method:** 5 runs per cell, cells interleaved and their order rotated each round. Every cell starts from fresh copies of the seeded npm cache, Douse CAS and node_modules, and every successful install is checked to have the same SHA-256 over the sorted (path, package, version, integrity) records of node_modules/.package-lock.json as plain npm installs for the same command, lockfile and node_modules state (recorded package identity, not file contents). The warm npm cache holds every archive any cell installs. The warm Douse CAS is the data directory left by douse run npm ci on the canonical lockfile, douse run npm install without a lockfile and douse run npm ci on the lockfile that install wrote, each with an empty npm cache. The npm cache is chosen with NPM_CONFIG_CACHE and install scripts are off. Request counts come from npm's own "http fetch" log lines, the OSV stub's counters and Douse's run_summary or proxy_shutdown telemetry. Absolute times move between result files with the registry's latency, plain npm included, so compare cells within one file. The harness is [run_repeat_install_matrix.cjs](../../bench/results/run_repeat_install_matrix.cjs); each result file records the source commit, the SHA-256 of the harness, the runner and the tool versions.

## 3. Status of the Phase 2 plan

[ISSUE93_PERF_BASELINE.md](ISSUE93_PERF_BASELINE.md) planned eight pull requests in its section 6.

| Plan item | State | Where |
| --- | --- | --- |
| 1. Anonymous `Npm-Auth-Type` classification | Merged | #105, `e6c1cee` |
| 2. Incremental fingerprint accounting and durable group commit | Merged | #106, `368fdad` |
| 3. Conditional disk packument cache (`ETag`, `If-None-Match`) | Merged; one defect fixed on this branch (section 9) | #107, `6dbdcf8`; `f85f323` |
| 4. Live OSV `/v1/querybatch` micro-batching | Open, reworked | #108, now `perf/osv-microbatching-v2` (`f3b62dd`); measured in section 10 |
| 5. Lockfile pre-warming | Not started | only in the closed draft #104 (`e43741f`) |
| 6. Predecessor and baseline OSV pipelining | Not started | only in #104; the baseline OSV lookup still waits for the predecessor check on every warm hit |
| 7. Analyzer, allocation and semver work | Not started | only in #104; `listPreviousVersions` and `compareSemver` still show in the profile (section 8) |
| 8. npm configuration probe | Not started | only in #104; the probes took a median 158 ms of each `douse run` of the web app here |

## 4. Repeat-install matrix

Each table has 5 runs per cell. "npm requests" counts npm's own `http fetch` lines. In the second table of each project, "Sent upstream" counts the packument requests Douse forwarded to the registry, conditional ones included, and "MB downloaded" only the full answers; "Revalidated" counts 304 answers, both for documents npm asked for and for the version metadata Douse reads to judge an archive; "Data directory hits" counts archive requests Douse judged from its data directory and answered from there, a quarantine included. The last column reads the run summary of the last run (`douse run`), the daemon's shutdown telemetry (`douse start`) or the stub's counters (`douse scan`). Plain npm rows have no Douse.

### 4.1 CLI project

| Cell | State | Median (s) | Range (s) | npm requests: packuments / archives | What Douse judged, what npm supplied (last run) | Exit |
| --- | --- | ---: | --- | ---: | --- | --- |
| `npm.install.nolock.npm_cold` | plain npm install, no lockfile, empty npm cache | 1.29 | 1.11 to 1.42 | 20 / 19 | no Douse | 0 |
| `npm.install.nolock.npm_warm` | plain npm install, no lockfile, warm npm cache | 0.54 | 0.50 to 0.60 | 0 / 0 | no Douse | 0 |
| `npm.ci.lock.npm_cold` | plain npm ci, empty npm cache | 0.60 | 0.59 to 0.64 | 0 / 19 | no Douse | 0 |
| `npm.ci.lock.npm_warm` | plain npm ci, warm npm cache | 0.42 | 0.37 to 0.52 | 0 / 0 | no Douse | 0 |
| `npm.install.lock.npm_warm` | plain npm install from the lockfile, warm npm cache | 0.42 | 0.38 to 0.60 | 0 / 0 | no Douse | 0 |
| `npm.install.existing_nm` | plain npm install over an installed tree | 0.31 | 0.29 to 0.45 | 0 / 0 | no Douse | 0 |
| `run.install.nolock.npm_cold.cas_cold` | no lockfile; npm cache empty, data directory empty | 1.56 | 1.43 to 1.78 | 21 / 19 | 19 judged after download | 0 |
| `run.install.nolock.npm_cold.cas_warm` | no lockfile; npm cache empty, data directory restored | 1.47 | 1.29 to 1.53 | 21 / 19 | 19 judged from the data directory | 0 |
| `run.install.nolock.npm_warm.cas_cold` | no lockfile; npm cache restored, data directory empty | 1.35 | 1.28 to 1.39 | 21 / 0 | 19 supplied by npm (verdict on record: 19 none) | 0 |
| `run.install.nolock.npm_warm.cas_warm` | no lockfile; both restored | 1.39 | 1.20 to 1.48 | 21 / 0 | 19 supplied by npm (verdict on record: 19 current) | 0 |
| `run.ci.lock.npm_cold.cas_cold` | npm ci; both empty | 1.07 | 0.90 to 1.30 | 0 / 19 | 19 judged after download | 0 |
| `run.ci.lock.npm_cold.cas_warm` | npm ci; data directory restored | 0.75 | 0.71 to 0.81 | 0 / 19 | 19 judged from the data directory | 0 |
| `run.ci.lock.npm_warm.cas_cold` | npm ci; npm cache restored | 0.61 | 0.55 to 0.66 | 0 / 0 | 19 supplied by npm (verdict on record: 19 none) | 0 |
| `run.ci.lock.npm_warm.cas_warm` | npm ci; both restored | 0.58 | 0.55 to 0.65 | 0 / 0 | 19 supplied by npm (verdict on record: 19 current) | 0 |
| `run.install.lock.npm_cold.cas_warm` | npm install from the lockfile; data directory restored | 0.81 | 0.71 to 0.84 | 0 / 19 | 19 judged from the data directory | 0 |
| `run.install.lock.npm_warm.cas_warm` | npm install from the lockfile; both restored | 0.55 | 0.51 to 0.69 | 0 / 0 | 19 supplied by npm (verdict on record: 19 current) | 0 |
| `run.ci.douse_lock.npm_cold.cas_warm` | npm ci, lockfile written by douse run; data directory restored | 0.87 | 0.81 to 0.93 | 19 / 19 | 19 judged from the data directory | 0 |
| `run.ci.douse_lock.npm_warm.cas_warm` | npm ci, lockfile written by douse run; both restored | 0.84 | 0.81 to 0.96 | 19 / 19 | 19 judged from the data directory | 0 |
| `run.install.existing_nm.cas_cold` | npm install over a tree installed without Douse | 0.51 | 0.43 to 0.54 | 0 / 0 | 19 supplied by npm (verdict on record: 19 none) | 0 |
| `run.install.existing_nm.cas_warm` | npm install over a tree Douse judged before | 0.46 | 0.44 to 0.48 | 0 / 0 | 19 supplied by npm (verdict on record: 19 current) | 0 |
| `start.ci.lock.npm_cold.cas_warm` | `douse start`, npm ci; data directory restored | 0.65 | 0.58 to 0.70 | 0 / 19 | 19 archive requests reached the daemon, 19 served from the data directory | 0 |
| `start.ci.lock.npm_warm.cas_warm` | `douse start`, npm ci; both restored | 0.45 | 0.40 to 0.64 | 0 / 0 | no request reached the daemon | 0 |
| `run.ci.lock.npm_cold.cas_warm.policy_changed` | npm ci; data directory restored; policy changed | 0.81 | 0.74 to 0.90 | 0 / 19 | 19 judged from the data directory | 0 |
| `run.install.existing_nm.cas_warm.policy_changed` | npm install over a judged tree; policy changed | 0.52 | 0.45 to 0.56 | 0 / 0 | 19 supplied by npm (verdict on record: 19 stale) | 0 |
| `run.ci.lock.npm_cold.cas_warm.advisory` | npm ci; data directory restored; OSV flags one package | 0.82 | 0.76 to 0.88 | 0 / 19 | 18 judged and served from the data directory, 1 quarantined (y18n@5.0.8); npm failed, nothing installed | 1 |
| `run.install.existing_nm.cas_warm.advisory_unrecorded` | npm install over a judged tree; OSV flags one package | 0.57 | 0.42 to 0.63 | 0 / 0 | 19 supplied by npm (verdict on record: 19 current) | 0 |
| `run.install.existing_nm.cas_warm.advisory_recorded` | as above, after a run through Douse recorded the advisory | 0.47 | 0.42 to 0.51 | 0 / 0 | 19 supplied by npm (verdict on record: 18 current, 1 refused) | 0 |
| `scan.lock.cas_warm` | `douse scan` on the lockfile | 0.01 | 0.01 to 0.01 | n/a | no archives read; one OSV batch of 19 packages | 0 |
| `scan.lock.cas_warm.advisory` | `douse scan`; OSV flags one package | 0.01 | 0.01 to 0.01 | n/a | no archives read; one OSV batch of 19 packages; malware found | 1 |

What reached Douse in each `douse run` cell (medians):

| Cell | Packument requests from npm | Sent upstream (MB downloaded) | Revalidated (304) | Archive requests | Data directory hits | OSV requests | Douse CPU (ms) | Go allocations (MiB) | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `run.install.nolock.npm_cold.cas_cold` | 21 | 20 (2.5) | 0 | 19 | 0 | 40 | 513 | 64.5 | 34 |
| `run.install.nolock.npm_cold.cas_warm` | 21 | 20 (2.5) | 0 | 19 | 19 | 38 | 206 | 45.5 | 24 |
| `run.install.nolock.npm_warm.cas_cold` | 21 | 20 (2.5) | 0 | 0 | 0 | 0 | 179 | 41.2 | 23 |
| `run.install.nolock.npm_warm.cas_warm` | 21 | 20 (2.5) | 0 | 0 | 0 | 0 | 167 | 42.1 | 23 |
| `run.ci.lock.npm_cold.cas_cold` | 0 | 0 (0.0) | 0 | 19 | 0 | 40 | 536 | 59.3 | 27 |
| `run.ci.lock.npm_cold.cas_warm` | 0 | 0 (0.0) | 19 | 19 | 19 | 38 | 128 | 14.3 | 20 |
| `run.ci.lock.npm_warm.cas_cold` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 18 | 1.1 | 13 |
| `run.ci.lock.npm_warm.cas_warm` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 19 | 2.0 | 14 |
| `run.install.lock.npm_cold.cas_warm` | 0 | 0 (0.0) | 19 | 19 | 19 | 38 | 130 | 14.2 | 20 |
| `run.install.lock.npm_warm.cas_warm` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 22 | 2.0 | 14 |
| `run.ci.douse_lock.npm_cold.cas_warm` | 19 | 19 (0.0) | 38 | 19 | 19 | 38 | 204 | 23.2 | 21 |
| `run.ci.douse_lock.npm_warm.cas_warm` | 19 | 19 (0.0) | 38 | 19 | 19 | 38 | 191 | 23.1 | 21 |
| `run.install.existing_nm.cas_cold` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 13 | 1.1 | 13 |
| `run.install.existing_nm.cas_warm` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 17 | 2.0 | 14 |
| `run.ci.lock.npm_cold.cas_warm.policy_changed` | 0 | 0 (0.0) | 19 | 19 | 19 | 38 | 129 | 14.5 | 20 |
| `run.install.existing_nm.cas_warm.policy_changed` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 17 | 2.0 | 14 |
| `run.ci.lock.npm_cold.cas_warm.advisory` | 0 | 0 (0.0) | 19 | 19 | 19 | 38 | 121 | 14.1 | 20 |
| `run.install.existing_nm.cas_warm.advisory_unrecorded` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 20 | 2.0 | 14 |
| `run.install.existing_nm.cas_warm.advisory_recorded` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 20 | 2.2 | 14 |

### 4.2 Web app

| Cell | State | Median (s) | Range (s) | npm requests: packuments / archives | What Douse judged, what npm supplied (last run) | Exit |
| --- | --- | ---: | --- | ---: | --- | --- |
| `npm.install.nolock.npm_cold` | plain npm install, no lockfile, empty npm cache | 4.39 | 4.21 to 4.77 | 70 / 14 | no Douse | 0 |
| `npm.install.nolock.npm_warm` | plain npm install, no lockfile, warm npm cache | 1.68 | 1.60 to 1.80 | 0 / 0 | no Douse | 0 |
| `npm.ci.lock.npm_cold` | plain npm ci, empty npm cache | 0.96 | 0.93 to 1.03 | 0 / 15 | no Douse | 0 |
| `npm.ci.lock.npm_warm` | plain npm ci, warm npm cache | 0.62 | 0.55 to 0.70 | 0 / 0 | no Douse | 0 |
| `npm.install.lock.npm_warm` | plain npm install from the lockfile, warm npm cache | 0.62 | 0.54 to 0.67 | 0 / 0 | no Douse | 0 |
| `npm.install.existing_nm` | plain npm install over an installed tree | 0.41 | 0.30 to 0.46 | 0 / 0 | no Douse | 0 |
| `run.install.nolock.npm_cold.cas_cold` | no lockfile; npm cache empty, data directory empty | 6.58 | 6.13 to 7.03 | 71 / 14 | 14 judged after download | 0 |
| `run.install.nolock.npm_cold.cas_warm` | no lockfile; npm cache empty, data directory restored | 5.62 | 5.41 to 5.84 | 71 / 14 | 14 judged from the data directory | 0 |
| `run.install.nolock.npm_warm.cas_cold` | no lockfile; npm cache restored, data directory empty | 5.31 | 5.08 to 5.51 | 71 / 0 | 14 supplied by npm (verdict on record: 14 none) | 0 |
| `run.install.nolock.npm_warm.cas_warm` | no lockfile; both restored | 5.28 | 5.12 to 5.58 | 71 / 0 | 14 supplied by npm (verdict on record: 14 current) | 0 |
| `run.ci.lock.npm_cold.cas_cold` | npm ci; both empty | 2.50 | 2.42 to 2.89 | 0 / 15 | 15 judged after download | 0 |
| `run.ci.lock.npm_cold.cas_warm` | npm ci; data directory restored | 1.17 | 1.06 to 1.25 | 0 / 15 | 15 judged from the data directory | 0 |
| `run.ci.lock.npm_warm.cas_cold` | npm ci; npm cache restored | 0.81 | 0.70 to 0.87 | 0 / 0 | 15 supplied by npm (verdict on record: 15 none) | 0 |
| `run.ci.lock.npm_warm.cas_warm` | npm ci; both restored | 0.78 | 0.66 to 0.81 | 0 / 0 | 15 supplied by npm (verdict on record: 15 current) | 0 |
| `run.install.lock.npm_cold.cas_warm` | npm install from the lockfile; data directory restored | 1.14 | 0.99 to 1.36 | 0 / 15 | 15 judged from the data directory | 0 |
| `run.install.lock.npm_warm.cas_warm` | npm install from the lockfile; both restored | 0.77 | 0.74 to 0.90 | 0 / 0 | 15 supplied by npm (verdict on record: 15 current) | 0 |
| `run.ci.douse_lock.npm_cold.cas_warm` | npm ci, lockfile written by douse run; data directory restored | 1.43 | 1.37 to 1.49 | 15 / 15 | 15 judged from the data directory | 0 |
| `run.ci.douse_lock.npm_warm.cas_warm` | npm ci, lockfile written by douse run; both restored | 1.35 | 1.31 to 1.48 | 15 / 15 | 15 judged from the data directory | 0 |
| `run.install.existing_nm.cas_cold` | npm install over a tree installed without Douse | 0.56 | 0.49 to 0.67 | 0 / 0 | 15 supplied by npm (verdict on record: 15 none) | 0 |
| `run.install.existing_nm.cas_warm` | npm install over a tree Douse judged before | 0.58 | 0.54 to 0.64 | 0 / 0 | 15 supplied by npm (verdict on record: 15 current) | 0 |
| `start.ci.lock.npm_cold.cas_warm` | `douse start`, npm ci; data directory restored | 0.85 | 0.83 to 0.94 | 0 / 15 | 15 archive requests reached the daemon, 15 served from the data directory | 0 |
| `start.ci.lock.npm_warm.cas_warm` | `douse start`, npm ci; both restored | 0.57 | 0.51 to 0.66 | 0 / 0 | no request reached the daemon | 0 |
| `run.ci.lock.npm_cold.cas_warm.policy_changed` | npm ci; data directory restored; policy changed | 1.11 | 1.01 to 1.20 | 0 / 15 | 15 judged from the data directory | 0 |
| `run.install.existing_nm.cas_warm.policy_changed` | npm install over a judged tree; policy changed | 0.56 | 0.54 to 0.69 | 0 / 0 | 15 supplied by npm (verdict on record: 15 stale) | 0 |
| `run.ci.lock.npm_cold.cas_warm.advisory` | npm ci; data directory restored; OSV flags one package | 1.17 | 1.11 to 1.37 | 0 / 15 | 14 judged and served from the data directory, 1 quarantined (picocolors@1.1.1); npm failed, nothing installed | 1 |
| `run.install.existing_nm.cas_warm.advisory_unrecorded` | npm install over a judged tree; OSV flags one package | 0.52 | 0.50 to 0.59 | 0 / 0 | 15 supplied by npm (verdict on record: 15 current) | 0 |
| `run.install.existing_nm.cas_warm.advisory_recorded` | as above, after a run through Douse recorded the advisory | 0.56 | 0.53 to 0.61 | 0 / 0 | 15 supplied by npm (verdict on record: 14 current, 1 refused) | 0 |
| `scan.lock.cas_warm` | `douse scan` on the lockfile | 0.01 | 0.01 to 0.01 | n/a | no archives read; one OSV batch of 59 packages | 0 |
| `scan.lock.cas_warm.advisory` | `douse scan`; OSV flags one package | 0.01 | 0.01 to 0.01 | n/a | no archives read; one OSV batch of 59 packages; malware found | 1 |

What reached Douse in each `douse run` cell (medians):

| Cell | Packument requests from npm | Sent upstream (MB downloaded) | Revalidated (304) | Archive requests | Data directory hits | OSV requests | Douse CPU (ms) | Go allocations (MiB) | Peak RSS (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `run.install.nolock.npm_cold.cas_cold` | 71 | 70 (84.4) | 0 | 14 | 0 | 33 | 4972 | 890.8 | 202 |
| `run.install.nolock.npm_cold.cas_warm` | 71 | 70 (84.4) | 0 | 14 | 14 | 28 | 1935 | 494.1 | 167 |
| `run.install.nolock.npm_warm.cas_cold` | 71 | 70 (84.4) | 0 | 0 | 0 | 0 | 1897 | 481.5 | 166 |
| `run.install.nolock.npm_warm.cas_warm` | 71 | 70 (84.4) | 0 | 0 | 0 | 0 | 1771 | 481.8 | 167 |
| `run.ci.lock.npm_cold.cas_cold` | 0 | 0 (0.0) | 0 | 15 | 0 | 36 | 4449 | 466.1 | 119 |
| `run.ci.lock.npm_cold.cas_warm` | 0 | 0 (0.0) | 15 | 15 | 15 | 30 | 237 | 32.2 | 27 |
| `run.ci.lock.npm_warm.cas_cold` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 15 | 1.2 | 13 |
| `run.ci.lock.npm_warm.cas_warm` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 18 | 1.9 | 14 |
| `run.install.lock.npm_cold.cas_warm` | 0 | 0 (0.0) | 15 | 15 | 15 | 30 | 222 | 32.2 | 27 |
| `run.install.lock.npm_warm.cas_warm` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 20 | 1.9 | 14 |
| `run.ci.douse_lock.npm_cold.cas_warm` | 15 | 15 (0.0) | 30 | 15 | 15 | 30 | 561 | 97.6 | 45 |
| `run.ci.douse_lock.npm_warm.cas_warm` | 15 | 15 (0.0) | 30 | 15 | 15 | 30 | 547 | 97.5 | 46 |
| `run.install.existing_nm.cas_cold` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 15 | 1.2 | 13 |
| `run.install.existing_nm.cas_warm` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 18 | 2.0 | 14 |
| `run.ci.lock.npm_cold.cas_warm.policy_changed` | 0 | 0 (0.0) | 15 | 15 | 15 | 30 | 257 | 32.6 | 27 |
| `run.install.existing_nm.cas_warm.policy_changed` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 19 | 2.0 | 14 |
| `run.ci.lock.npm_cold.cas_warm.advisory` | 0 | 0 (0.0) | 15 | 15 | 15 | 30 | 236 | 32.3 | 26 |
| `run.install.existing_nm.cas_warm.advisory_unrecorded` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 19 | 2.0 | 14 |
| `run.install.existing_nm.cas_warm.advisory_recorded` | 0 | 0 (0.0) | 0 | 0 | 0 | 0 | 18 | 2.1 | 14 |

`douse start` ran with the data directory restored. With an empty npm cache the daemon used 210 ms of CPU for the web app (110 ms for the CLI project), from its start until just before it was stopped; with npm's cache restored, a median 0 ms for both, below the 10 ms resolution of the kernel's counters, since no request reached it.

## 5. What the run summary reports

After npm exits, `douse run` compares the artifacts in `node_modules/.package-lock.json` with the archive requests it answered, and reports them in the `coverage` object of the `run_summary` event (`--log-format json`) and in its text summary:

| Field | Meaning |
| --- | --- |
| `installed_evaluated_current_policy` | Artifacts Douse judged in this run under this run's policy, approvals and OSV answers: `installed_evaluated_fresh` (downloaded and analyzed) plus `installed_evaluated_warm_cas` (served from the data directory after the SHA-512 check; the stored fingerprint is reused unless an older analyzer revision wrote it, and the policy, approvals, predecessor check and OSV lookups run again) |
| `installed_prior_verdict_reused` | Always 0: Douse never serves an archive on an earlier verdict |
| `installed_npm_fulfilled` | No archive request for the version reached Douse: npm took the bytes from its own cache or kept them in `node_modules` |
| `installed_other_registry`, `installed_unattributed` | The lockfile entry belongs to another registry, or Douse cannot tie what it saw to these bytes |
| `npm_fulfilled_verdict_current` | Douse let these exact bytes through under this run's verdict settings and analyzer, with an OSV answer when OSV is on, and nothing on record refuses them since |
| `npm_fulfilled_verdict_stale` | The verdict on record does not speak for this run: another policy, `--fail-mode` or `--require-publish-timestamps`, another analyzer or admission rules revision, no OSV answer, a lockfile seed, an approval that is gone, or a verdict recorded before Douse stored its settings; or the bytes were refused and approved since |
| `npm_fulfilled_verdict_refused` | Refused on record: quarantined, approval revoked, a malware advisory on record, or the version is on this run's blocklist |
| `npm_fulfilled_verdict_none` | Douse never judged these bytes |
| `npm_fulfilled_not_current_sample` | Up to 10 npm-fulfilled artifacts whose verdict is not current, each with its standing, trust state, reason and when it was recorded |
| `policy_digest` | SHA-256 of this run's verdict settings; every verdict now records the digest it was reached under, with the analyzer revision and whether OSV answered |
| `observed_*` | The same counts over the requests Douse answered, including requests for packages npm did not install (for example when the install failed) |

The verdict settings digest covers the policy file (everything except the blocklist, which is checked against this run's policy directly), `--fail-mode` and `--require-publish-timestamps`. It leaves out the OSV fail mode, since each verdict records whether OSV answered, and the archive size limits, which bound a download but not a judgment from the data directory. Verdicts recorded before this branch carry no settings and read as `stale` until a run through Douse judges the version again.

Douse does not ask OSV about artifacts npm supplied, so an advisory published after the verdict on record is not seen by that run. A `refused` standing prints a warning; none of these counts changes the exit code.

## 6. What each mode inspects

| Mode and state | What reaches Douse | What Douse checks in that run | What reports it |
| --- | --- | --- | --- |
| `douse run`, both caches empty | Every archive; without a lockfile, every packument too | Download, SHA-512 against the registry's integrity, full analysis, predecessor check, policy, approvals, OSV for the version and its baseline | Run summary: `installed_evaluated_fresh` |
| `douse run`, data directory restored, npm cache empty | Every archive; without a lockfile, every packument too | The cached bytes against the packument's SHA-512 (the packument is revalidated with the registry), the stored fingerprint, predecessor check, policy, approvals, OSV for the version and its baseline | Run summary: `installed_evaluated_warm_cas` |
| `douse run`, npm cache restored, npm's lockfile | Nothing: npm reads every archive from its cache by integrity | Nothing | Run summary: `installed_npm_fulfilled` and the standing of each verdict on record |
| `douse run`, npm cache restored, no lockfile | Every packument (full documents), no archive | Packuments are validated and rewritten (archive URLs point at Douse, and `latest` moves off a quarantined version); no archive is judged | As above |
| `douse run`, lockfile written by `douse run`, any npm cache | Every packument (abbreviated documents) and every archive | As in the first two rows | Run summary: `installed_evaluated_*` |
| `douse run`, existing `node_modules` | Nothing | Nothing | Run summary: `installed_npm_fulfilled` and the standing of each verdict on record |
| `douse start` | What npm asks for; npm keeps using its own cache | Requests that arrive are judged as in the first two rows | Shutdown telemetry counts requests; nothing reports what npm served itself |
| `douse scan` | No archive | One OSV batch over every lockfile entry (59 for the web app, optional platform packages included); no analysis, no policy | Exit 1 on a malware advisory |
| `douse run` with `fix/run-npx-cache` (unmerged), npm cache restored | npm gets an empty cache of its own, so what reaches Douse is as in the first two rows; an existing `node_modules` still sends nothing | As in the first two rows | Run summary: `installed_evaluated_*` |

## 7. Policy and advisory changes

The policy change adds one allowed egress host, so it lets more through but changes the verdict settings digest. The advisory cells make the OSV stub report `MAL-2026-9393` for one installed package: `y18n@5.0.8` in the CLI project, `picocolors@1.1.1` in the web app.

| Change | Cell | CLI project | Web app |
| --- | --- | --- | --- |
| Policy | Data directory restored, empty npm cache (`run.ci.lock.npm_cold.cas_warm.policy_changed`) | 19 judged from the data directory | 15 judged from the data directory |
| Policy | Existing `node_modules` (`run.install.existing_nm.cas_warm.policy_changed`) | 19 supplied by npm (verdict on record: 19 stale) | 15 supplied by npm (verdict on record: 15 stale) |
| Advisory | Data directory restored, empty npm cache (`run.ci.lock.npm_cold.cas_warm.advisory`) | 18 judged and served from the data directory, 1 quarantined (y18n@5.0.8); npm failed, nothing installed; exit 1 | 14 judged and served from the data directory, 1 quarantined (picocolors@1.1.1); npm failed, nothing installed; exit 1 |
| Advisory | Existing `node_modules`, nothing recorded the advisory (`..._unrecorded`) | 19 supplied by npm (verdict on record: 19 current); exit 0 | 15 supplied by npm (verdict on record: 15 current); exit 0 |
| Advisory | Existing `node_modules` after a run through Douse recorded it (`..._recorded`) | 19 supplied by npm (verdict on record: 18 current, 1 refused); exit 0 | 15 supplied by npm (verdict on record: 14 current, 1 refused); exit 0 |
| Advisory | `douse scan` on the lockfile | exit 1 | exit 1 |

The unrecorded case is the gap that remains: npm keeps the flagged package in `node_modules`, and nothing in that run asks OSV about it. A run that sends the archive request to Douse catches it: `npm ci`, which removes `node_modules`, with an empty npm cache, with a lockfile `douse run` wrote, or on the `fix/run-npx-cache` merge. `douse scan` catches it without an install.

## 8. Profile of the warm data-directory path

CPU and allocation profiles of `douse run` with the data directory restored and an empty npm cache, before and after the ETag fix (section 9), from the same seeds, the two builds interleaved, 3 runs each, built with `-tags profile` and written through `DOUSE_PROFILE_DIR`. Figures are per run. They are cumulative, so a function's time includes what it calls and rows overlap; the shares are of the whole process. The CPU profiler takes a sample every 10 ms and the allocation profiler about every 512 KiB, so a CPU figure under about 30 ms, or an allocation figure under a few MiB, rests on a few samples.

**Web app (vite + react), `douse run npm ci`, data directory restored, empty npm cache** (3 runs before, 3 after; per run)

| Where the time goes (cumulative) | CPU before (ms) | CPU after (ms) | Allocated before (MiB) | Allocated after (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Whole process | 250 | 207 | 66.3 | 34.3 |
| Warm hit, whole (`tryServeFromCAS`) | 47 (19%) | 57 (27%) | 12.6 (19%) | 11.1 (32%) |
| Security packument (`fetchSecurityPackumentStream`) | 130 (52%) | 77 (37%) | 40.9 (62%) | 11.2 (33%) |
| Read cached packument metadata (`GetPackumentMeta`) | 60 (24%) | 70 (34%) | 8.1 (12%) | 9.4 (27%) |
| Write packument metadata (`PutPackumentMeta`) | 60 (24%) | 0 (0%) | 30.5 (46%) | 0.0 (0%) |
| Predecessor check (`ensurePrevFingerprint`) | 27 (11%) | 30 (15%) | 10.8 (16%) | 9.7 (28%) |
| Version list and ordering (`listPreviousVersions`) | 23 (9%) | 23 (11%) | 10.3 (15%) | 9.6 (28%) |
| Semver comparison (`compareSemver`) | 17 (7%) | 7 (3%) | 5.0 (8%) | 5.2 (15%) |
| Gzip decompression (`flate` reads) | 17 (7%) | 13 (6%) | 0.0 (0%) | 0.0 (0%) |
| TLS handshakes | 23 (9%) | 20 (10%) | 4.6 (7%) | 5.4 (16%) |
| Garbage collector marking | 10 (4%) | 13 (6%) | 0.0 (0%) | 0.0 (0%) |
| System calls | 17 (7%) | 17 (8%) | 0.0 (0%) | 0.0 (0%) |

**Web app (vite + react), `douse run npm install` without a lockfile, data directory restored, empty npm cache** (3 runs before, 3 after; per run)

| Where the time goes (cumulative) | CPU before (ms) | CPU after (ms) | Allocated before (MiB) | Allocated after (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Whole process | 1780 | 1797 | 500.7 | 492.2 |
| Warm hit, whole (`tryServeFromCAS`) | 50 (3%) | 47 (3%) | 11.8 (2%) | 10.3 (2%) |
| Write packument metadata (`PutPackumentMeta`) | 177 (10%) | 157 (9%) | 109.2 (22%) | 102.4 (21%) |
| Predecessor check (`ensurePrevFingerprint`) | 27 (1%) | 20 (1%) | 10.7 (2%) | 9.3 (2%) |
| Version list and ordering (`listPreviousVersions`) | 27 (1%) | 20 (1%) | 10.3 (2%) | 9.1 (2%) |
| Semver comparison (`compareSemver`) | 17 (1%) | 0 (0%) | 6.7 (1%) | 4.5 (1%) |
| Client packument (`handlePackument`) | 1390 (78%) | 1400 (78%) | 475.5 (95%) | 467.9 (95%) |
| Parse and rewrite (`parseAndRewritePackumentWithLimit`) | 523 (29%) | 550 (31%) | 109.3 (22%) | 110.0 (22%) |
| JSON validation (`encoding/json.Valid`) | 283 (16%) | 300 (17%) | 0.0 (0%) | 0.0 (0%) |
| Gzip decompression (`flate` reads) | 277 (16%) | 300 (17%) | 0.0 (0%) | 0.0 (0%) |
| TLS handshakes | 0 (0%) | 0 (0%) | 3.0 (1%) | 3.3 (1%) |
| Garbage collector marking | 257 (14%) | 223 (12%) | 0.0 (0%) | 0.0 (0%) |
| System calls | 143 (8%) | 130 (7%) | 0.0 (0%) | 0.0 (0%) |

**Server app (express), `douse run npm ci`, data directory restored, empty npm cache** (3 runs before, 3 after; per run)

| Where the time goes (cumulative) | CPU before (ms) | CPU after (ms) | Allocated before (MiB) | Allocated after (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Whole process | 330 | 220 | 112.5 | 29.9 |
| Warm hit, whole (`tryServeFromCAS`) | 40 (12%) | 40 (18%) | 7.9 (7%) | 7.9 (26%) |
| Security packument (`fetchSecurityPackumentStream`) | 103 (31%) | 40 (18%) | 89.9 (80%) | 7.8 (26%) |
| Read cached packument metadata (`GetPackumentMeta`) | 20 (6%) | 30 (14%) | 5.1 (5%) | 4.4 (15%) |
| Write packument metadata (`PutPackumentMeta`) | 77 (23%) | 0 (0%) | 80.2 (71%) | 0.0 (0%) |
| Predecessor check (`ensurePrevFingerprint`) | 30 (9%) | 13 (6%) | 2.8 (3%) | 4.2 (14%) |
| Version list and ordering (`listPreviousVersions`) | 7 (2%) | 7 (3%) | 2.0 (2%) | 3.2 (11%) |
| Semver comparison (`compareSemver`) | 3 (1%) | 3 (2%) | 0.7 (1%) | 2.0 (7%) |
| Gzip decompression (`flate` reads) | 7 (2%) | 17 (8%) | 0.0 (0%) | 0.0 (0%) |
| TLS handshakes | 17 (5%) | 23 (11%) | 2.6 (2%) | 3.8 (13%) |
| Garbage collector marking | 53 (16%) | 30 (14%) | 0.0 (0%) | 0.0 (0%) |
| System calls | 53 (16%) | 37 (17%) | 0.0 (0%) | 0.0 (0%) |

**Server app (express), `douse run npm install` without a lockfile, data directory restored, empty npm cache** (3 runs before, 3 after; per run)

| Where the time goes (cumulative) | CPU before (ms) | CPU after (ms) | Allocated before (MiB) | Allocated after (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Whole process | 357 | 367 | 119.2 | 118.6 |
| Warm hit, whole (`tryServeFromCAS`) | 33 (9%) | 17 (5%) | 6.2 (5%) | 6.2 (5%) |
| Write packument metadata (`PutPackumentMeta`) | 40 (11%) | 83 (23%) | 79.3 (67%) | 78.4 (66%) |
| Predecessor check (`ensurePrevFingerprint`) | 7 (2%) | 3 (1%) | 2.7 (2%) | 3.5 (3%) |
| Version list and ordering (`listPreviousVersions`) | 3 (1%) | 3 (1%) | 2.5 (2%) | 2.5 (2%) |
| Semver comparison (`compareSemver`) | 3 (1%) | 3 (1%) | 0.8 (1%) | 1.7 (1%) |
| Client packument (`handlePackument`) | 130 (36%) | 187 (51%) | 98.7 (83%) | 96.1 (81%) |
| Parse and rewrite (`parseAndRewritePackumentWithLimit`) | 33 (9%) | 60 (16%) | 7.2 (6%) | 5.5 (5%) |
| JSON validation (`encoding/json.Valid`) | 17 (5%) | 20 (5%) | 0.0 (0%) | 0.0 (0%) |
| Gzip decompression (`flate` reads) | 20 (6%) | 13 (4%) | 0.0 (0%) | 0.0 (0%) |
| TLS handshakes | 7 (2%) | 7 (2%) | 2.0 (2%) | 3.1 (3%) |
| Garbage collector marking | 37 (10%) | 23 (6%) | 0.0 (0%) | 0.0 (0%) |
| System calls | 50 (14%) | 63 (17%) | 0.0 (0%) | 0.0 (0%) |

Before the fix, writing packument metadata back (`PutPackumentMeta`) took 60 ms and 30.5 MiB per web app run and 77 ms and 80.2 MiB per server app run with a lockfile; after it, nothing. With a lockfile, after the fix:

- **Revalidating the version metadata** (`fetchSecurityPackumentStream`) is the largest part: each warm hit sends a conditional request for the package's packument, and a 304 means reading the stored metadata back (`GetPackumentMeta`): decompressing it and decoding its JSON twice, the envelope and then the embedded document. For the web app that read alone took 70 ms of 207 ms. A form that decodes once, or keeps only the fields the checks read, would save part of it.
- **The predecessor check** (`ensurePrevFingerprint`, through `listPreviousVersions` and `compareSemver`) lists and orders the package's earlier versions to find the baseline, allocating as it compares: 9.6 of the web app's 34.3 MiB. This is Phase 2 item 7.
- **TLS handshakes and system calls**: every run is a new process with new connections to the registry.

Without a lockfile, the client packument path (`handlePackument`) takes 78% of the CPU for the web app and 51% for the server app: decompressing, validating, parsing and rewriting 84.4 MB of full documents per web app run, with the garbage collection that follows, and `PutPackumentMeta` storing their metadata again. A disk cache of full documents would replace the downloads with revalidations, but parsing and rewriting would remain unless the rewritten documents were cached too, and it would cost disk space; section 12 lists it as a decision.

None of these is a change as contained as the ETag fix, and section 10.3 shows that with OSV latency the warm path waits on OSV far longer than it computes, so this branch changes nothing else.

## 9. Packument revalidation: before and after

The registry answers a compressed 200 with `ETag: W/"x"` and the 304 for it with `ETag: "x"`. Both packument paths compared the two as strings, so a revalidation of an entry stored from a 200 rewrote it on disk under the cache's exclusive lock: gzip, a temporary file, a rename and the usage file. The rewritten entry carried the strong tag, so a data directory that stays in place paid once for each entry. One restored from a CI cache paid on every run: `actions/cache` does not save a cache again after restoring it by its exact key, so every run starts from the directory saved after the first run, whose entries carry the tags of their 200s. Commit `f85f323` compares tags the way `If-None-Match` does (RFC 9110 weak comparison); a 304 that names another tag is still stored.

Measured with 7 interleaved runs per cell, the binary at `175176f` (before) and at `1cc26f3` (after), from the same seeds. The seeds were written by the after binary, so their entries keep the tags of the 200s, as such a cache does:

| Workload | Cell | Median wall (s), before / after | Douse CPU (ms), before / after | Change | Go allocations (MiB), before / after | Change |
| --- | --- | --- | --- | ---: | --- | ---: |
| CLI tool (commander, yargs, chalk, semver) | `run.install.nolock.npm_cold.cas_warm` | 1.43 / 1.37 | 219 / 211 | -3% | 45.5 / 45.5 | 0% |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.lock.npm_cold.cas_warm` | 0.83 / 0.81 | 197 / 126 | -36% | 38.0 / 14.1 | -63% |
| CLI tool (commander, yargs, chalk, semver) | `run.install.lock.npm_cold.cas_warm` | 0.78 / 0.80 | 183 / 127 | -31% | 37.9 / 14.2 | -62% |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.douse_lock.npm_cold.cas_warm` | 0.95 / 0.90 | 314 / 212 | -33% | 74.8 / 23.1 | -69% |
| CLI tool (commander, yargs, chalk, semver) | `start.ci.lock.npm_cold.cas_warm` | 0.62 / 0.62 | 170 / 110 | -35% | not recorded | n/a |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.lock.npm_cold.cas_warm.policy_changed` | 0.80 / 0.79 | 193 / 141 | -27% | 38.1 / 14.4 | -62% |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.lock.npm_cold.cas_warm.advisory` | 0.87 / 0.79 | 185 / 132 | -29% | 37.8 / 14.1 | -63% |
| Web app (vite@6.3.5 + react@19.1.0) | `run.install.nolock.npm_cold.cas_warm` | 5.19 / 5.27 | 1815 / 1894 | +4% | 494.1 / 494.0 | 0% |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.lock.npm_cold.cas_warm` | 1.02 / 1.05 | 307 / 248 | -19% | 60.5 / 32.2 | -47% |
| Web app (vite@6.3.5 + react@19.1.0) | `run.install.lock.npm_cold.cas_warm` | 1.00 / 1.02 | 317 / 239 | -25% | 60.3 / 32.3 | -46% |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.douse_lock.npm_cold.cas_warm` | 1.24 / 1.21 | 731 / 529 | -28% | 191.9 / 97.6 | -49% |
| Web app (vite@6.3.5 + react@19.1.0) | `start.ci.lock.npm_cold.cas_warm` | 0.85 / 0.88 | 280 / 230 | -18% | not recorded | n/a |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.lock.npm_cold.cas_warm.policy_changed` | 1.00 / 0.99 | 287 / 232 | -19% | 61.1 / 32.6 | -47% |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.lock.npm_cold.cas_warm.advisory` | 0.93 / 0.97 | 285 / 219 | -23% | 61.0 / 32.2 | -47% |
| Server app (express@5.1.0) | `run.install.nolock.npm_cold.cas_warm` | 2.33 / 2.34 | 485 / 476 | -2% | 120.1 / 119.9 | 0% |
| Server app (express@5.1.0) | `run.ci.lock.npm_cold.cas_warm` | 1.15 / 1.13 | 447 / 283 | -37% | 109.6 / 29.6 | -73% |
| Server app (express@5.1.0) | `run.install.lock.npm_cold.cas_warm` | 1.12 / 1.10 | 426 / 277 | -35% | 109.4 / 29.4 | -73% |
| Server app (express@5.1.0) | `run.ci.douse_lock.npm_cold.cas_warm` | 1.43 / 1.49 | 701 / 423 | -40% | 212.1 / 47.7 | -78% |
| Server app (express@5.1.0) | `start.ci.lock.npm_cold.cas_warm` | 0.94 / 0.87 | 410 / 240 | -41% | not recorded | n/a |
| Server app (express@5.1.0) | `run.ci.lock.npm_cold.cas_warm.policy_changed` | 1.08 / 1.19 | 460 / 310 | -33% | 113.6 / 33.7 | -70% |
| Server app (express@5.1.0) | `run.ci.lock.npm_cold.cas_warm.advisory` | 1.12 / 1.09 | 456 / 277 | -39% | 109.2 / 29.2 | -73% |

In the 18 cells that revalidate packuments (lockfile installs from a restored data directory, `douse start` and the lockfile `douse run` writes), Douse's CPU time fell by 18 to 41% and its Go allocations fell by 46 to 78% (`douse start` reports no allocations). In the 3 installs without a lockfile, CPU time changed by -3% to +4% and allocations changed by less than 1%: their cost is the full documents, which are not cached on disk. Of the 21 Douse cells, 11 had a lower median wall time after the fix and 10 a higher one, by -0.08 to +0.10 s; in every pair the before and after ranges overlap, so the change in wall time is within the run-to-run spread here. Plain `npm ci` with an empty npm cache took 0.59, 0.84 and 0.99 s in the same rounds.

## 10. The unmerged branches together

The same matrix on the merge described in section 2, with 5 runs per cell. `fix/run-npx-cache` gives npm an empty cache of its own on every `douse run`, so a restored npm cache no longer keeps archives away from Douse: every cell that npm served from its own cache on this branch is judged in the run on the merge. An existing `node_modules` still sends Douse nothing.

The two result files were recorded one after the other, and plain npm's own times moved between them (the web app's `npm ci` with an empty npm cache took 0.96 s, then 0.75 s), so compare each Douse cell with the plain npm rows of the same file.

### 10.1 CLI project

| Cell | This branch: median (s) | This branch: Douse coverage | Merge: median (s) | Merge: Douse coverage |
| --- | ---: | --- | ---: | --- |
| `npm.install.nolock.npm_cold` | 1.29 | no Douse | 1.24 | no Douse |
| `npm.install.nolock.npm_warm` | 0.54 | no Douse | 0.53 | no Douse |
| `npm.ci.lock.npm_cold` | 0.60 | no Douse | 0.63 | no Douse |
| `npm.ci.lock.npm_warm` | 0.42 | no Douse | 0.44 | no Douse |
| `npm.install.lock.npm_warm` | 0.42 | no Douse | 0.42 | no Douse |
| `npm.install.existing_nm` | 0.31 | no Douse | 0.28 | no Douse |
| `run.install.nolock.npm_cold.cas_cold` | 1.56 | 19 judged after download | 1.57 | 19 judged after download |
| `run.install.nolock.npm_cold.cas_warm` | 1.47 | 19 judged from the data directory | 1.41 | 19 judged from the data directory |
| `run.install.nolock.npm_warm.cas_cold` | 1.35 | 19 supplied by npm (verdict on record: 19 none) | 1.64 | 19 judged after download |
| `run.install.nolock.npm_warm.cas_warm` | 1.39 | 19 supplied by npm (verdict on record: 19 current) | 1.40 | 19 judged from the data directory |
| `run.ci.lock.npm_cold.cas_cold` | 1.07 | 19 judged after download | 1.04 | 19 judged after download |
| `run.ci.lock.npm_cold.cas_warm` | 0.75 | 19 judged from the data directory | 0.75 | 19 judged from the data directory |
| `run.ci.lock.npm_warm.cas_cold` | 0.61 | 19 supplied by npm (verdict on record: 19 none) | 1.10 | 19 judged after download |
| `run.ci.lock.npm_warm.cas_warm` | 0.58 | 19 supplied by npm (verdict on record: 19 current) | 0.74 | 19 judged from the data directory |
| `run.install.lock.npm_cold.cas_warm` | 0.81 | 19 judged from the data directory | 0.81 | 19 judged from the data directory |
| `run.install.lock.npm_warm.cas_warm` | 0.55 | 19 supplied by npm (verdict on record: 19 current) | 0.76 | 19 judged from the data directory |
| `run.ci.douse_lock.npm_cold.cas_warm` | 0.87 | 19 judged from the data directory | 0.91 | 19 judged from the data directory |
| `run.ci.douse_lock.npm_warm.cas_warm` | 0.84 | 19 judged from the data directory | 0.92 | 19 judged from the data directory |
| `run.install.existing_nm.cas_cold` | 0.51 | 19 supplied by npm (verdict on record: 19 none) | 0.51 | 19 supplied by npm (verdict on record: 19 none) |
| `run.install.existing_nm.cas_warm` | 0.46 | 19 supplied by npm (verdict on record: 19 current) | 0.46 | 19 supplied by npm (verdict on record: 19 current) |
| `start.ci.lock.npm_cold.cas_warm` | 0.65 | 19 archive requests reached the daemon, 19 served from the data directory | 0.64 | 19 archive requests reached the daemon, 19 served from the data directory |
| `start.ci.lock.npm_warm.cas_warm` | 0.45 | no request reached the daemon | 0.40 | no request reached the daemon |
| `run.ci.lock.npm_cold.cas_warm.policy_changed` | 0.81 | 19 judged from the data directory | 0.83 | 19 judged from the data directory |
| `run.install.existing_nm.cas_warm.policy_changed` | 0.52 | 19 supplied by npm (verdict on record: 19 stale) | 0.52 | 19 supplied by npm (verdict on record: 19 stale) |
| `run.ci.lock.npm_cold.cas_warm.advisory` | 0.82 | 18 judged and served from the data directory, 1 quarantined (y18n@5.0.8); npm failed, nothing installed | 0.73 | 18 judged and served from the data directory, 1 quarantined (y18n@5.0.8); npm failed, nothing installed |
| `run.install.existing_nm.cas_warm.advisory_unrecorded` | 0.57 | 19 supplied by npm (verdict on record: 19 current) | 0.47 | 19 supplied by npm (verdict on record: 19 current) |
| `run.install.existing_nm.cas_warm.advisory_recorded` | 0.47 | 19 supplied by npm (verdict on record: 18 current, 1 refused) | 0.49 | 19 supplied by npm (verdict on record: 18 current, 1 refused) |
| `scan.lock.cas_warm` | 0.01 | no archives read; one OSV batch of 19 packages | 0.01 | no archives read; one OSV batch of 19 packages |
| `scan.lock.cas_warm.advisory` | 0.01 | no archives read; one OSV batch of 19 packages; malware found | 0.01 | no archives read; one OSV batch of 19 packages; malware found |

### 10.2 Web app

| Cell | This branch: median (s) | This branch: Douse coverage | Merge: median (s) | Merge: Douse coverage |
| --- | ---: | --- | ---: | --- |
| `npm.install.nolock.npm_cold` | 4.39 | no Douse | 3.90 | no Douse |
| `npm.install.nolock.npm_warm` | 1.68 | no Douse | 1.38 | no Douse |
| `npm.ci.lock.npm_cold` | 0.96 | no Douse | 0.75 | no Douse |
| `npm.ci.lock.npm_warm` | 0.62 | no Douse | 0.50 | no Douse |
| `npm.install.lock.npm_warm` | 0.62 | no Douse | 0.53 | no Douse |
| `npm.install.existing_nm` | 0.41 | no Douse | 0.31 | no Douse |
| `run.install.nolock.npm_cold.cas_cold` | 6.58 | 14 judged after download | 5.97 | 14 judged after download |
| `run.install.nolock.npm_cold.cas_warm` | 5.62 | 14 judged from the data directory | 4.89 | 14 judged from the data directory |
| `run.install.nolock.npm_warm.cas_cold` | 5.31 | 14 supplied by npm (verdict on record: 14 none) | 5.94 | 14 judged after download |
| `run.install.nolock.npm_warm.cas_warm` | 5.28 | 14 supplied by npm (verdict on record: 14 current) | 5.03 | 14 judged from the data directory |
| `run.ci.lock.npm_cold.cas_cold` | 2.50 | 15 judged after download | 2.22 | 15 judged after download |
| `run.ci.lock.npm_cold.cas_warm` | 1.17 | 15 judged from the data directory | 0.87 | 15 judged from the data directory |
| `run.ci.lock.npm_warm.cas_cold` | 0.81 | 15 supplied by npm (verdict on record: 15 none) | 2.16 | 15 judged after download |
| `run.ci.lock.npm_warm.cas_warm` | 0.78 | 15 supplied by npm (verdict on record: 15 current) | 0.88 | 15 judged from the data directory |
| `run.install.lock.npm_cold.cas_warm` | 1.14 | 15 judged from the data directory | 0.85 | 15 judged from the data directory |
| `run.install.lock.npm_warm.cas_warm` | 0.77 | 15 supplied by npm (verdict on record: 15 current) | 0.87 | 15 judged from the data directory |
| `run.ci.douse_lock.npm_cold.cas_warm` | 1.43 | 15 judged from the data directory | 1.14 | 15 judged from the data directory |
| `run.ci.douse_lock.npm_warm.cas_warm` | 1.35 | 15 judged from the data directory | 1.08 | 15 judged from the data directory |
| `run.install.existing_nm.cas_cold` | 0.56 | 15 supplied by npm (verdict on record: 15 none) | 0.43 | 15 supplied by npm (verdict on record: 15 none) |
| `run.install.existing_nm.cas_warm` | 0.58 | 15 supplied by npm (verdict on record: 15 current) | 0.44 | 15 supplied by npm (verdict on record: 15 current) |
| `start.ci.lock.npm_cold.cas_warm` | 0.85 | 15 archive requests reached the daemon, 15 served from the data directory | 0.74 | 15 archive requests reached the daemon, 15 served from the data directory |
| `start.ci.lock.npm_warm.cas_warm` | 0.57 | no request reached the daemon | 0.46 | no request reached the daemon |
| `run.ci.lock.npm_cold.cas_warm.policy_changed` | 1.11 | 15 judged from the data directory | 0.87 | 15 judged from the data directory |
| `run.install.existing_nm.cas_warm.policy_changed` | 0.56 | 15 supplied by npm (verdict on record: 15 stale) | 0.42 | 15 supplied by npm (verdict on record: 15 stale) |
| `run.ci.lock.npm_cold.cas_warm.advisory` | 1.17 | 14 judged and served from the data directory, 1 quarantined (picocolors@1.1.1); npm failed, nothing installed | 0.86 | 14 judged and served from the data directory, 1 quarantined (picocolors@1.1.1); npm failed, nothing installed |
| `run.install.existing_nm.cas_warm.advisory_unrecorded` | 0.52 | 15 supplied by npm (verdict on record: 15 current) | 0.43 | 15 supplied by npm (verdict on record: 15 current) |
| `run.install.existing_nm.cas_warm.advisory_recorded` | 0.56 | 15 supplied by npm (verdict on record: 14 current, 1 refused) | 0.45 | 15 supplied by npm (verdict on record: 14 current, 1 refused) |
| `scan.lock.cas_warm` | 0.01 | no archives read; one OSV batch of 59 packages | 0.01 | no archives read; one OSV batch of 59 packages |
| `scan.lock.cas_warm.advisory` | 0.01 | no archives read; one OSV batch of 59 packages; malware found | 0.01 | no archives read; one OSV batch of 59 packages; malware found |

### 10.3 OSV latency

With an instant stub, OSV lookups cost almost nothing. This comparison delays every stub answer by 250 ms and runs this branch against the merge in the same rounds (5 runs per cell). "OSV wait" is the time evaluations spent blocked on OSV answers, summed over evaluations, so overlapping waits count more than once.

| Workload | Cell | Median (s), this branch / merge | Range (s), this branch / merge | OSV requests, this branch / merge | OSV wait in Douse (ms, summed), this branch / merge |
| --- | --- | --- | --- | --- | --- |
| CLI tool (commander, yargs, chalk, semver) | `npm.ci.lock.npm_cold` (plain npm) | 0.52 | 0.47 to 0.55 | n/a | n/a |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.lock.npm_cold.cas_cold` | 1.36 / 1.26 | 1.31 to 1.50 / 1.25 to 1.32 | 40 / 40 | 5274 / 5275 |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.lock.npm_cold.cas_warm` | 1.09 / 1.12 | 1.06 to 1.09 / 1.09 to 1.14 | 38 / 38 | 4798 / 4798 |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.lock.npm_cold.cas_warm.policy_changed` | 1.09 / 1.10 | 1.05 to 1.13 / 1.08 to 1.15 | 38 / 38 | 4791 / 4788 |
| CLI tool (commander, yargs, chalk, semver) | `run.ci.lock.npm_cold.cas_warm.advisory` | 1.11 / 1.11 | 1.08 to 1.12 / 1.06 to 1.15 | 38 / 38 | 4805 / 4803 |
| Web app (vite@6.3.5 + react@19.1.0) | `npm.ci.lock.npm_cold` (plain npm) | 0.77 | 0.71 to 0.80 | n/a | n/a |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.lock.npm_cold.cas_cold` | 2.72 / 2.78 | 2.69 to 3.13 / 2.63 to 2.88 | 36 / 36 | 5328 / 5299 |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.lock.npm_cold.cas_warm` | 1.13 / 1.16 | 1.04 to 1.14 / 1.12 to 1.24 | 30 / 30 | 3807 / 3813 |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.lock.npm_cold.cas_warm.policy_changed` | 1.14 / 1.20 | 1.09 to 1.19 / 1.10 to 1.25 | 30 / 30 | 3789 / 3808 |
| Web app (vite@6.3.5 + react@19.1.0) | `run.ci.lock.npm_cold.cas_warm.advisory` | 1.12 / 1.18 | 1.09 to 1.15 / 1.10 to 1.21 | 30 / 30 | 3792 / 3826 |
| Server app (express@5.1.0) | `npm.ci.lock.npm_cold` (plain npm) | 0.79 | 0.74 to 0.82 | n/a | n/a |
| Server app (express@5.1.0) | `run.ci.lock.npm_cold.cas_cold` | 2.74 / 2.58 | 2.43 to 2.92 / 2.48 to 2.71 | 135 / 135 | 17509 / 17531 |
| Server app (express@5.1.0) | `run.ci.lock.npm_cold.cas_warm` | 2.05 / 2.10 | 2.02 to 2.10 / 2.05 to 2.16 | 135 / 135 | 17087 / 17081 |
| Server app (express@5.1.0) | `run.ci.lock.npm_cold.cas_warm.policy_changed` | 2.07 / 2.12 | 2.03 to 2.10 / 2.10 to 2.15 | 135 / 135 | 17085 / 17077 |
| Server app (express@5.1.0) | `run.ci.lock.npm_cold.cas_warm.advisory` | 2.09 / 2.13 | 2.04 to 2.19 / 2.11 to 2.21 | 135 / 135 | 17078 / 17079 |

`perf/osv-microbatching-v2` sends each lookup on its own until 32 are in flight and batches only the lookups past that. One `npm ci` stays below the limit, since npm opens at most 15 connections and each archive needs one lookup for its version and one for its baseline release. Both builds sent only single `/v1/query` requests (38, 30 and 135 per run from a restored data directory) and no batch, and the ranges of the two builds overlap in 12 of the 12 Douse cells.

The delay shows where the time goes with real OSV latency. Each archive waits for the lookup of its baseline release in full, since that lookup starts only once the predecessor check has picked the release, while the lookup for the requested version starts with the evaluation and is mostly over by the time it is needed. From a restored data directory, Douse added 0.57, 0.37 and 1.25 s to plain `npm ci` for the CLI project (19 archives), the web app (15) and the server app (66): roughly one 250 ms round trip for every 15 archives, the number npm fetches at once (2, 1 and 5 such groups). Phase 2 item 5 (one OSV batch for the lockfile at the start of a run) targets these round trips; section 12 lists it.

## 11. Not measured here

- **GitHub-hosted runners.** Every number above comes from the sandbox VM described in section 2. The harness needs only Node, npm and a built `douse`; running it with `RUNNER_LABEL` set on Linux, macOS and Windows runners would give the runner numbers the issue asks for.
- **Live OSV.** api.osv.dev was not reachable. `OSV_MODE=live` runs the same cells against it (the advisory cells are skipped, since only the stub can flag a package).
- **npm 11 and Node 24.** The issue's figures came from npm 11.19.1 on Node 24; these runs used npm 10.9.9 on Node v22.23.5.
- **pnpm, Yarn, private registries and large monorepos** (thousands of packages).
- **Windows and macOS** file system costs for the data directory.

## 12. Decisions for the maintainer

1. **Exit code for refused npm-fulfilled artifacts.** `douse run` warns when npm installed an artifact Douse refuses on record, and keeps npm's exit code. Failing the run would turn the warning into a gate.
2. **Asking OSV about npm-fulfilled artifacts.** One batch query per run over the installed tree would close the unrecorded advisory gap in section 7 without a separate `douse scan`, at the cost of one OSV round trip per run (and a policy for when OSV is unavailable).
3. **`fix/run-npx-cache`.** It makes every `douse run` judge every archive, also when npm's cache is restored. For the web app's `npm ci` with both caches restored, Douse added 0.38 s to plain `npm ci` with a warm cache on the merge, against 0.15 s on this branch, where npm served every archive itself (section 10). With an empty data directory as well, it adds a full first run.
4. **A disk cache for full packuments.** It would remove the 84.4 MB download per web-app install without a lockfile (section 8), at a disk cost and with the same revalidation rules as the abbreviated cache.
5. **Verdict settings.** The blocklist is left out of the digest and checked directly; verdicts recorded before this branch read as `stale` until judged again. Both are choices that could go the other way.
6. **`installed_prior_verdict_reused`.** It is always 0 because Douse never serves on an earlier verdict. Keep it as an explicit zero, or remove it.
7. **The rest of Phase 2.** One OSV batch per run over the lockfile (item 5) targets the largest cost left on the warm path once OSV has latency: the per-archive round trips of section 10.3, 1.25 s over plain `npm ci` for the server app with a 250 ms delay. A batch answers with advisory IDs only, so each release it flags needs a second request, and its answers must keep the fail-closed handling each lookup has now. The npm configuration probe (item 8) takes about 158 ms of every `douse run`. Overlapping the predecessor work with the download and inspection of the requested version (item 6) is a cold-path change that these measurements do not isolate. The semver and allocation work (item 7) would reduce the predecessor check's allocations (section 8).
8. **Runner numbers.** A manual workflow that runs the harness on GitHub-hosted runners and uploads the JSON would replace the sandbox numbers.
9. **Result file size.** The four result files keep every raw run and take 6.6 MB together, up to 2.1 MB each. They could be trimmed to medians plus a sample, at the cost of the raw evidence the issue asks to retain.
