# Phase 3 registry upgrade evaluation

On December 1, 2026, we compared the final phase 1 analyzer (12, `582cced`) with analyzer 14 (`89d6ddf`) on 510 successive stable-version upgrades from 102 npm packages. All 510 decisions matched phase 1, pair by pair, in balanced and strict profiles with flow diff in shadow and enforce modes. All flow comparisons completed, with zero findings at any tier.

| Profile | Flow modes tested | Fast lane | Warnings | Quarantines |
| --- | --- | ---: | ---: | ---: |
| Balanced | Shadow and enforce | 500 | 7 | 3 |
| Strict | Shadow and enforce | 500 | 3 | 7 |

The three balanced quarantines were `content-disposition@1.1.0` and `event-target-shim@6.0.0` for runtime reflection, and `lilconfig@3.1.0` for a new combination of capabilities within a file. These already occurred under phase 1. Ground-truth labels for these upgrades are unavailable. The table measures changes in decisions on registry releases. Incident recall, false-positive rate and same-package controls require separate evidence. [Per-upgrade decisions and flow results](outcomes.tsv)

## Sample selection

The [candidate pool](candidates.txt) consists of public npm libraries and tooling. We excluded every package in the repository's calibration list and 95-pair flow regression manifest. This establishes separation from those two lists. Other historical evaluations may include some of these packages.

Before scoring, we ordered the remaining candidate names by the SHA-256 digest of the UTF-8 string `capgate-phase3-v1/` followed by the name (the prefix predates the rename to Douse). For each package we sorted stable, three-component numeric versions by semantic version and selected the six highest published before November 1, 2026 at 00:00 UTC. Packages needed six releases with registry SHA-512 integrity values. We took the first 102 eligible packages, froze all 612 releases and verified their archive digests. No pair was removed for its outcome. This convenience sample favors JavaScript utilities and tooling.

Each row of the [release manifest](releases.tsv) records package, version, UTC publish time, registry tarball URL and SHA-512 integrity. The snapshot's HTTP registry exposes exactly those releases. Calibration compares adjacent versions in that snapshot, without executing package code. The live proxy additionally evaluates release history, advisory state and operator policy.

## Reproduce the decisions

From the repository root, run the snapshot server with Python 3.11 or later. Give it a dedicated cache directory. The first run downloads and verifies the archived bytes, and subsequent runs verify the cached copies. The server binds to loopback.

```sh
python bench/phase3/serve_snapshot.py /tmp/douse-phase3
```

In a second terminal in the same network namespace, build the revision being evaluated and run each profile and flow mode. Both evaluated revisions predate the rename to Douse, so build them from `./cmd/capgate`; current revisions build from `./cmd/douse`, as below. The phase 1 binary takes the same calibration arguments with the flow option omitted.

```sh
go build -o /tmp/douse ./cmd/douse
for profile in balanced strict; do
  for mode in shadow enforce; do
    /tmp/douse calibrate --registry http://127.0.0.1:8975 \
      --packages-file /tmp/douse-phase3/packages.txt --pairs 5 --concurrency 3 \
      --profile "$profile" --flow-diff "$mode" --json > "$profile-$mode.json"
  done
done
```

Each output must contain the same 510 unique package/previous/current keys, 102 evaluated packages and zero errors. Compare decisions by key. In the results TSV, tier zero means the run produced no flow finding for that pair.


## Fingerprint cost

We timed the newest selected release from each of the 102 packages. The first measurement exceeded the project's 50% p90 overhead target. The repeat fell just below it. Both runs fit the same fingerprints on the same bytes. This sample does not establish a stable pass for enabling enforce by default.

| Run | Median per-package overhead | p90 | Packages above 50% |
| --- | ---: | ---: | ---: |
| [First](timings.tsv) | 39.2% | 52.7% | 14/102 |
| [Repeat, reversed order](timings-repeat.tsv) | 37.4% | 49.5% | 9/102 |

Each measurement used Go 1.26.11 in Linux Docker, one pinned logical CPU and `GOMAXPROCS=1`. Phase 1 was A and current was B. We ran ABBABAAB in the first measurement and BAABABBA in the repeat. In each process we parsed the archive before timing, warmed the fingerprint builder once, then measured at least three builds and 25 milliseconds per package. For each package we divided the median time per build under B by the corresponding median under A. The p90 uses the nearest rank across the 102 resulting percentage increases. This measures fingerprint building. Registry access, extraction and end-to-end proxy latency are outside the timed region.

The [timing harness](timing_test.go) can run against both revisions. Copy this benchmark directory into each checkout (in the two evaluated revisions, change its `github.com/akhilkinnera01/douse` import paths to `github.com/akhilkinnera01/capgate`), point `DOUSE_PHASE3_CACHE` (or the older `CAPGATE_PHASE3_CACHE`) to the verified registry directory and use the same pinned CPU. The timing TSVs list nanoseconds per build for each of the four processes per revision.

```sh
DOUSE_PHASE3_CACHE=/tmp/douse-phase3 GOMAXPROCS=1 \
  go test -tags phase3bench -count=1 -v ./bench/phase3
```
