# Flow diff

Flow diff is an experimental check for **capability reuse**: a release that
starts sending data somewhere new through a capability its package already
had. The capability diff cannot see this. When a package that already calls
`fetch` adds a `fetch` to an attacker's host, or a mail tool that already
sends mail gains a hardcoded `Bcc`, no capability is added and the release
is served on the fast lane. That is the shape of the `@solana/web3.js`
1.95.7, `xrpl` 4.2.1 and `postmark-mcp` 1.0.16 compromises.

It ships in **shadow mode**: it computes and records findings for every
release and changes no decision until you turn it on.

## How it works

1. Every fingerprint carries a compact **flow summary**
   (`internal/flowdiff`, stored as `Fingerprint.Flow`):
   - the constant destinations, recipients and remote code sources at the
     destination slots of known sinks (`fetch`, `http.request`, `axios`,
     `sendBeacon`, `child_process`, `eval`, `script.src`, `sendEmail`,
     `eth_sendTransaction` and similar);
   - email literals under recipient keys (`to`, `cc`, `bcc`, ...);
   - a package-wide inventory of host and email literals (the first 256
     keys by name, up to 4,096 in all with the rest as 8-byte hashes), and
     hashes of wallet address literals;
   - global APIs the package replaces (`window.fetch`,
     `XMLHttpRequest.prototype.open`, `ethereum.request`, `Module._load`).

   Each file path is stored once per summary. Extraction runs under a deterministic linear step budget (`65,536 + 32` steps per token) backed by precomputed $O(N)$ bracket pairing shared from `capability`, so deeply nested calls cannot exhaust analysis time; a summary that stops early emits Tier 1 `FLOW_SUMMARY_INCOMPLETE` and is marked `Partial`. When `flow_diff` is set to `off`, flow summarization is skipped completely (`FlowSkipped: true`) and rebuilt automatically if re-enabled later.
2. The policy engine diffs the release's summary against its **trusted
   predecessor's** (including warned `ALLOW_WARN` predecessors for destination comparison without relaxing capability baselines) and attaches the findings to the decision's delta. Continuity checks that run the policy engine also apply the configured flow mode.

Current analyzer revision **21** automatically recomputes cached target and predecessor fingerprints from earlier analyzer versions on use. Enforcement compares an upgrade with its trusted predecessor; a first publish has no comparison. Changing modes does not retrospectively revoke approvals or admissions.

A comparison whose summary hits the step budget has status `partial`. The other policy checks still run, and the audit event records the incomplete comparison.

## Modes

Set with the `flow_diff` key in a policy file, or `douse diff --flow-diff`.

| Mode | Effect on the decision |
| --- | --- |
| `off` | No flow diff is computed. |
| `shadow` (default in every profile) | Findings are computed, shown and audited; no decision changes. |
| `warn` | Tier 1 and Tier 2 findings make a decision at least `ALLOW_WARN`. |
| `enforce` | Tier 1 findings `QUARANTINE`; Tier 2 findings make it at least `ALLOW_WARN`. |

In every mode a flow finding can only make a decision stricter: it never
turns a quarantine into an allow, never lifts a block that another rule
raised, and Tier 3 never changes a decision. When findings shape the
decision, their reasons and evidence lines come first. Hosts in
`allowed_egress_hosts` lower a new sink destination to Tier 3.

## Tiers and rules

| Tier | Rule | Meaning |
| --- | --- | --- |
| 1 | `NEW_CONST_DESTINATION` | A network or exec sink slot gained a constant destination the predecessor never used at any sink. |
| 1 | `NEW_CONST_RECIPIENT` | A mail or value-transfer sink gained a constant recipient the predecessor never named. |
| 1 | `NEW_REMOTE_CODE_SOURCE` | A code sink (`import()`, a script element, a worker, `eval` of fetched text) gained a constant remote source. |
| 1 | `NEW_WALLET_ADDRESSES` | A burst of new checksum-valid wallet addresses in a package that had almost none. |
| 1 | `FLOW_SUMMARY_OVERFLOW` | The summary overflowed where the predecessor's did not, so new destinations may be hidden. |
| 1 | `FLOW_SUMMARY_INCOMPLETE` | The release's flow summary hit the deterministic step budget before finishing. |
| 2 | `NEW_RECIPIENT_LITERAL` | A new email literal under a recipient key outside a recognized mail sink. |
| 3 | `NEW_INVENTORY_LITERAL` | A new host, email or wallet literal outside any recognized sink. |
| 3 | `NEW_GLOBAL_HOOK` | The release replaces a global API its predecessor did not. Capped at Tier 3 until calibrated. |

Baseline status (`flow_baseline`): `ok` (compared), `none` (no predecessor
summary; no findings), `unavailable` (no summary for the release, or a
different summary format) and `partial` (one summary hit the time valve).

## Where findings show up

- `douse diff`: a `Flow Baseline` line and a `Flow Findings` list;
  `--json` carries `delta.flow_findings` and `delta.flow_baseline`.
- SARIF: Tier 1 and Tier 2 findings as rule `DOUSE016`.
- The audit log: an optional `flow_findings` list per event, in every mode
  including shadow. Incomplete comparisons record `flow_baseline` as `partial` or `unavailable`. Ordinary events without either condition or findings retain the earlier audit format.

## Evidence in the repository

- `internal/flowdiff/testdata/golden`: hand-written mirrors of the incident
  shapes and of benign changes.
- `internal/eval/flowreplay.go`: `@solana/web3.js`, `xrpl` and
  `postmark-mcp` mirrors through the real proxy. They are quarantined only
  under `enforce`.
- `internal/flowdiff/testdata/probe_outcomes.txt`: what this code reports
  for the 27 evasion and 16 false-positive probes of the design review,
  plus four variants of `E19` and `E20`. Of the 27, 11 are caught (Tier 1
  or 2), 14 are known misses, and 2 (`E19`, `E20`) are not counted: their
  address is mixed case with an invalid EIP-55 checksum, which the
  classifier drops entirely, not even at Tier 3. The same probes with a
  valid checksum or in lower case are caught at Tier 1. 10 false-positive
  probes stay quiet and 6 are known false positives, two of which (`F11`,
  `F12`, a script loader and an `import()` from a public CDN) are intended
  detections.
- `internal/eval/testdata/flowregress_manifest.tsv` with the `flowregress`
  build tag: 95 real corpus pairs pinned by sha256, run from a local
  directory named by `DOUSE_FLOW_CORPUS`. Under `enforce`, 8 of the 9
  analyzable capability-reuse pairs get a Tier 1 finding. Seven of them
  (`@solana/web3.js`, five `xrpl` releases from one incident, and the
  `postmark-mcp` reconstruction) are served on the fast lane today and
  quarantined only by the flow diff; `nx` is already quarantined. The
  obfuscated `@coveops/abi` drainer gets only a Tier 3 hook finding. None
  of the 38 benign pairs gets a Tier 1 or Tier 2 finding, and no decision
  on the new-capability pairs changes. Tarballs are not committed.

## Historical Evaluations

> The measurements below are preserved verbatim from the Phase 2 (`AnalyzerVersion = 13`) and Phase 3 (`AnalyzerVersion = 14`) calibration snapshots. Subsequent releases (`AnalyzerVersion = 21`) replaced the wall-clock valve with a deterministic linear step budget, shared precomputed bracket tables from `capability`, and reduced flow-summarizer allocations by 97%–99% in microbenchmarks.

### Summary Size Sample (Analyzer 13–14)

On 104 real benign package versions, the stored summary was `247 B` at the median, `1,617 B` at p90, and `28,883 B` at the maximum (`viem`, ~1,600 inventory identities and 380 wallet addresses, mostly as hashes). Only `viem` exceeded 256 inventory identities among the 873 benign versions measured.

### Phase 2 Integration Results (Analyzer 13)

Local Docker calibration compared analyzer 13 with the [phase 1 snapshot](research/VERIFICATION_HISTORY.md#phase-1-verification) of 1,110 archives from 185 packages. Each run evaluated the same 925 successive release pairs with zero errors. A partial comparison can report findings from a partially scanned target. A partial predecessor cannot establish which destinations are new.

| Profile | Mode | Decisions changed from phase 1 | Pairs with Tier 1 or 2 | Pairs with Tier 3 | Partial comparisons |
| --- | --- | ---: | ---: | ---: | ---: |
| Balanced | Shadow | 0 | 0 | 18 | 5 |
| Balanced | Enforce | 0 | 0 | 18 | 0 |
| Strict | Shadow | 0 | 0 | 18 | 0 |
| Strict | Enforce | 0 | 0 | 18 | 1 |

Reproduce with `douse calibrate --registry <snapshot-url> --packages-file bench/calibration/packages.txt --pairs 5 --concurrency 3 --profile balanced --flow-diff shadow --json`. The time budget makes partial counts load-dependent. These counts describe observed policy decisions. They do not measure overall detection recall. To run the offline proxy scenarios, use `douse replay --flow-diff shadow` or `douse replay --flow-diff enforce`.

**Rollback.** The phase 1 binary verified a log containing ordinary events. After analyzer 13 wrote a flow finding, analyzer 13 verified the chain and the phase 1 binary refused fail-closed startup against that directory. Preserve the original snapshot and follow the [rollback procedure](../CHANGELOG.md#upgrade-and-rollback).

## Gates before `enforce` becomes a default

From the design review, all of these must hold first:

- Tier 1 on at most 3 of the 905-pair calibration set plus the 510 fresh
  pairs, each justified by hand; Tier 2 on at most 5.
- No package with Tier 1 on 2 or more of its last 12 releases.
- Quiet on every same-package control (the benign neighbours of each
  malicious release).
- Fingerprint overhead at most 50% at p90.
- `NEW_GLOBAL_HOOK` is raised above Tier 3 only after its alias and guard
  handling passes the `axios` and `postmark-mcp` controls on real releases.

Use `douse calibrate --flow-diff shadow --json` to record per-pair coverage and findings. The
email classifier accepts made-up top-level domains (Tier 3 noise only);
the original fingerprint benchmark measured 39% overhead at p90 with shared tokens.
On the phase 3 sample, two runs measured 52.7% and 49.5% at p90. Shadow remains the default while performance varies around the 50% gate. [Phase 3 results and measurements](../bench/phase3/README.md)

## What flow diff does not claim

- It is not a data-flow analysis in the sound sense, and not the first
  differential analysis of npm releases. It reads the token stream with
  local heuristics: a sink is recognized by its callee chain, a destination
  by the literal in its argument slot, and an object argument is resolved
  one hop through a declaration in the same file and scope.
- Diffing URLs or destinations between versions is not new
  (`quarantine_new_egress_hosts` already diffs hosts). What flow diff adds
  is restricting the comparison to sink slots, with typed destinations.
- It does not beat the simple alternative on recall. Quarantining every new
  host, email and wallet literal catches as much or more, at a higher
  benign quarantine rate; flow diff trades recall for fewer false positives.
- It does not have zero false positives. No benign pair in the measured
  sets produced a Tier 1 or 2 finding, but most of those pairs had no
  recognized sink to test, and the probes show known false-positive shapes
  (a new first-party telemetry host, a shipped test file, a new third-party
  webhook).
- It is not robust to an adaptive attacker. One-line restructurings evade
  it: a destination built across files, read from JSON, assembled at run
  time, passed through a new wrapper function, or sent through an
  unrecognized API. See the known misses in the probe table.
- It does not detect obfuscated payloads; the existing obfuscation and
  capability rules remain the backstop.
- It is not validated on many attacks. The evidence is three independent
  real incidents that can be analyzed, plus two reconstructions; the five
  `xrpl` pairs are one incident. The `postmark-mcp` and `nx` samples are
  reconstructions, not the shipped tarballs, and the benign corpus pairs
  were seen while tuning.
- It is not free. The summary reads the capability analyzer's own token
  stream, so files are lexed once, but the walk over the tokens still
  costs time: on 64 real versions, measured serially, fingerprint time
  rises by 28% at the median and 39% at p90 (36% at p90 on versions whose
  fingerprint takes at least 20 ms), mostly in the hook and sink scans.
- It does not cover mail SDKs generally. Only a fixed list of mail calls
  (`sendEmail`, `sendMail`, `sendTransacEmail`, `emails.send` and close
  variants) counts as a mail sink; other SDKs are covered only by the
  recipient-key rule.
- Organization knowledge (same registrable domain) is not validated by real
  data.

## Compatibility

- Older binaries reject a policy file that sets `flow_diff` (the decoder
  disallows unknown keys).
- Older binaries re-hash audit events without the `flow_findings` key, so
  their `douse audit --verify` reports a log with flow findings as
  tampered. Verify with this release or later.
