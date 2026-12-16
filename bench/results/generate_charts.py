"""Generate docs/BENCHMARKS.md and the six SVGs from checked-in evidence."""
import argparse
from collections import Counter
import hashlib
from html import escape
import json
import math
from pathlib import Path
import re
from statistics import median

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
COLORS = ["#5eead4", "#93b9fa", "#ffac83", "#c8a7ff"]
OUTPUT = {}


def load(name):
    return json.loads((HERE / (name + ".json")).read_text(encoding="utf-8"))


def require(value, message):
    if not value:
        raise ValueError(message)


def table(columns, rows):
    return "\n".join("| " + " | ".join(map(str, row)) + " |"
                     for row in [columns, ["---"] * len(columns), *rows])


def raw(name):
    return f"[{name}.json](../bench/results/{name}.json)"


def runner(data):
    r = data["runner"]
    head = []
    if r.get("douse"):
        az = r.get("analyzer_version")
        head.append(f"`{r['douse']}`" + (f" (Analyzer {az})" if az else ""))
    if r.get("source_commit"):
        head.append(f"commit `{r['source_commit'][:12]}`")
    if r.get("timestamp_utc"):
        head.append(f"measured {r['timestamp_utc'][:10]}")
    measured = ("Measured on " + ", ".join(head) + ". ") if head else ""
    return (f"{measured}{r['os']} {r['arch']}, {r['cpu']} ({r['logical_cpus']} logical CPUs), "
            f"{r['go']}. [Measurement run {r['run_id']}]"
            f"(https://github.com/akhilkinnera01/douse/actions/runs/{r['run_id']})")


def chart(name, title, subtitle, groups, unit, maximum=None):
    """Grouped horizontal bars share a zero baseline and scale across the figure."""
    width = 900
    scale = maximum or max(val for _, rows in groups for _, val, _, _ in rows)
    height = 99 + sum(47 + 29 * len(rows) for _, rows in groups)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
             f'<title id="title">{escape(title)}</title><desc id="desc">{escape(subtitle)}</desc>',
             '<style>text{font-family:system-ui, sans-serif;fill:#f4f4f5}.muted{fill:#bdc3ce}.val{font-variant-numeric:tabular-nums}</style>',
             f'<rect width="900" height="{height}" rx="12" fill="#15161a"/>',
             f'<text x="30" y="40" font-size="25" font-weight="700">{escape(title)}</text>',
             f'<text x="30" y="67" font-size="15" class="muted">{escape(subtitle)}</text>']
    y = 104
    for label, rows in groups:
        parts.append(f'<text x="30" y="{y}" font-size="16" font-weight="650">{escape(label)}</text>')
        for series, value, display, color in rows:
            y += 29
            require(0 <= value <= scale, f"{name}: invalid bar value")
            parts.extend([f'<text x="30" y="{y}" font-size="15" class="muted">{escape(series)}</text>',
                          f'<rect x="240" y="{y-12}" width="440" height="12" rx="3" fill="#2d3139"/>',
                          f'<rect x="240" y="{y-12}" width="{440*value/scale:.2f}" height="12" rx="3" fill="{color}"/>',
                          f'<text x="700" y="{y}" font-size="15" class="val">{escape(display + unit)}</text>'])
        y += 47
    OUTPUT[ROOT / "assets/charts" / (name + ".svg")] = "\n".join([*parts, "</svg>", ""])
    return f"![{title}](../assets/charts/{name}.svg)"


def detection():
    name = "analyzer22_datadog_eval"
    data = load(name)
    lock = data["corpus_lock"]
    malware, benign = data["malware_details"], data["benign_details"]
    require({r["sample"] for r in malware} == {r["sample_id"] for r in lock["malicious"]}, "malware identities")
    require({(r["pkg"], r["prev"], r["next"]) for r in benign} ==
            {(r["pkg"], r["prev"], r["next"]) for r in lock["benign"]}, "benign identities")
    for group, hashes in [("malicious", ["zip_sha256", "tgz_sha256"]), ("benign", ["prev_sha256", "next_sha256"])]:
        require(all(re.fullmatch("[0-9a-f]{64}", r[k]) for r in lock[group] for k in hashes), "missing corpus digest")
    require(len(malware) == len(lock["malicious"]) == data["dataset_sizes"]["datadog_malware"] and
            len(benign) == len(lock["benign"]) == data["dataset_sizes"]["benign_pairs"], "corpus counts")
    rows, groups = [], []
    measurements = data["separate_measurements"]
    for label, key, samples, suffix in [
        ("Standalone malware", "standalone_malware_recall", malware, "det"),
        ("Benign release pairs", "differential_benign_upgrade_quarantines", benign, "fp"),
    ]:
        bars = []
        for i, (scanner, m) in enumerate(measurements[key].items()):
            field = scanner.replace("guarddog_all_rules", "guarddog").replace("guarddog_threat_only", "guarddog_threat")
            count = sum(r[field + "_" + suffix] for r in samples)
            require((count, len(samples)) == (m["count"], m["total"]), f"{label}/{scanner}: count")
            title = scanner.replace("douse_", "Douse ").replace("guarddog_", "GuardDog ").replace("_", " ")
            interval = "–".join(f"{x:.1f}%" for x in m["cp95"])
            fraction = f"{count}/{len(samples)}"
            rows.append([label, title, fraction, interval, f"{m['p50_ms']:.1f} / {m['p95_ms']:.1f}"])
            bars.append((title, 100 * count / len(samples), f"{fraction}  ·  {100*count/len(samples):.0f}%", COLORS[i]))
        groups.append((label, bars))
    img = chart("detection_effectiveness", "Detection and upgrade decisions", "Share flagged within each evaluation cohort", groups, "", 100)
    report = [img, f"Datadog malware was scanned against an empty predecessor (dataset commit `{lock['datadog_commit'][:12]}`). "
              f"The {len(benign)} benign upgrades use real predecessors: the latest two releases of {len(benign)} hand-picked packages, a convenience sample "
              "with no label record. [Labeled release pairs](#labeled-release-pairs) measures independently selected, labeled upgrades. "
              "Malware recall on genuine compromised release pairs remains unmeasured. "
              "The intervals below are exact 95% Clopper–Pearson intervals. With this small benign sample, even zero quarantines leaves substantial uncertainty.",
              table(["Cohort", "Scanner / profile", "Flagged", "95% interval", "Median / p95 (ms)"], rows),
              "GuardDog uses single archives. Its two rule filters share one scanner invocation. Douse records time separately for each profile and evaluation condition.",
              "### Single-version controls",
              table(["Scanner", "Benign flagged", "Malware flagged", "Median / p95 (ms)"],
                    [[k.replace("_", " "), f"{v['benign_fp']}/{v['benign_n']}", f"{v['malicious_tp']}/{v['malicious_n']}",
                      f"{v['p50_ms']:.1f} / {v['p95_ms']:.1f}"] for k, v in data["symmetric_single_version_baseline"].items() if isinstance(v, dict)]),
              f"Scanner version {data['versions']['guarddog']} (GuardDog). {runner(data)}. Per-sample decisions, errors, timings, source paths and archive digests are included in {raw(name)}."]
    rt = data["author_redteam_regression_suite"]
    report += ["### Synthetic regression fixtures",
               f"The author-built regression suite quarantined {rt['douse_balanced_detected']}/{rt['total']} in balanced and {rt['douse_strict_detected']}/{rt['total']} in strict. "
               f"GuardDog flagged {rt['guarddog_all_detected']}/{rt['total']} with all rules. The proxy replay below uses synthetic incident reconstructions and benign controls."]
    replay = []
    for mode in ("balanced", "strict", "enforce"):
        file = "analyzer22_replay_" + mode
        r = load(file)
        require(r["all_passed"] and r["error_count"] == 0 and all(x["passed"] for x in r["cases"]), file)
        replay.append([mode, f"{r['incident_detected']}/{r['incident_total']}", f"{r['benign_allowed']}/{r['benign_total']}", raw(file)])
    report.append(table(["Replay", "Reconstructions blocked", "Controls allowed", "Evidence"], replay))
    b = load("analyzer22_bench")
    report.append(f"Offline fixtures detected {b['MaliciousDetected']}/{b['TotalMalicious']} and flagged {b['BenignFalsePositives']}/{b['TotalBenign']} benign cases. {runner(b)}. {raw('analyzer22_bench')}")
    return report


def tsv(path):
    """Rows of a tab-separated file whose comment lines start with #. Cells are split on tabs only, with no quoting."""
    lines = [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    require(all(len(cells) == len(lines[0]) for cells in lines), f"{path.name}: ragged rows")
    return [dict(zip(lines[0], cells)) for cells in lines[1:]]


def wilson(k, n):
    z = 1.959963984540054
    p, den = k / n, 1 + z * z / n
    centre, half = (p + z * z / (2 * n)) / den, z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def rate(k, interval):
    return f"{100 * k:.1f}% ({100 * interval[0]:.1f}% to {100 * interval[1]:.1f}%)"


def some(n):
    return str(n) if n else "none"


def labeled_pairs():
    name = "analyzer22_labeled_pairs"
    data = load(name)
    pairs_dir = ROOT / "bench/pairs"
    manifest = tsv(pairs_dir / "pairs.tsv")
    require(data["manifest"]["sha256"] == hashlib.sha256((pairs_dir / "pairs.tsv").read_bytes()).hexdigest(), "pairs.tsv changed after the run")
    require([(p["id"], p["package"], p["prev"], p["next"], p["split"], ",".join(p["buckets"]), p["label"]) for p in data["pairs"]] ==
            [(m["id"], m["package"], m["prev"], m["next"], m["split"], m["buckets"], m["label_a"]) for m in manifest], "pairs differ from pairs.tsv")
    kinds = {"QUARANTINE": "false_quarantine", "ALLOW_WARN": "warned", "ALLOW_FAST_LANE": "allowed", "ALLOW_APPROVED": "allowed"}
    for p in data["pairs"]:
        for path, prof in [(a, b) for a in ("lockdiff", "diff") for b in ("balanced", "strict")]:
            r = p[path]
            failed = r.get("operational_error") if path == "lockdiff" else bool(r[prof]["error"])
            decision = (r.get(prof) or {}).get("decision")
            require(p["verdicts"][path][prof] == ("inconclusive" if failed or decision not in kinds else kinds[decision]), f"{p['id']}: verdict")

    def counts(path, prof, keep):
        c = Counter(p["verdicts"][path][prof] for p in data["pairs"] if keep(p))
        n = c["false_quarantine"] + c["warned"] + c["allowed"]
        return c, n

    def check(path, prof, group, keep):
        c, n = counts(path, prof, keep)
        require(n > 0, f"{path}/{prof}/{group}: no conclusive pairs")
        stored = data["aggregates"][path][prof][group]
        require([stored[k] for k in ("false_quarantine", "warned", "allowed", "inconclusive", "conclusive")] ==
                [c["false_quarantine"], c["warned"], c["allowed"], c["inconclusive"], n], f"{path}/{prof}/{group}: counts")
        require(stored["false_quarantine_wilson95"] == wilson(c["false_quarantine"], n), f"{path}/{prof}/{group}: interval")
        lo, hi = stored["false_quarantine_clopper_pearson95"]
        require(0 <= lo <= c["false_quarantine"] / n <= hi <= 1, f"{path}/{prof}/{group}: exact interval")
        return c, n, stored

    scopes = [("Held-out, random bucket (primary)", "held-out/random", lambda p: p["split"] == "held-out" and "random" in p["buckets"]),
              ("Held-out, all buckets", "held-out", lambda p: p["split"] == "held-out"),
              ("Calibration, all buckets", "calibration", lambda p: p["split"] == "calibration"),
              ("All pairs", "all", lambda p: True)]

    def scope_rows(path):
        rows = []
        for label, group, keep in scopes:
            for prof in ("balanced", "strict"):
                c, n, stored = check(path, prof, group, keep)
                fq = c["false_quarantine"]
                fail_closed = fq + c["inconclusive"]
                rows.append([label, prof, n + c["inconclusive"], f"{fq} / {c['warned']} / {c['allowed']} / {c['inconclusive']}",
                             rate(fq / n, stored["false_quarantine_wilson95"]),
                             f"{100 * stored['false_quarantine_clopper_pearson95'][0]:.1f}% to {100 * stored['false_quarantine_clopper_pearson95'][1]:.1f}%",
                             rate(fail_closed / (n + c["inconclusive"]), wilson(fail_closed, n + c["inconclusive"]))])
        return rows

    columns = ["Scope", "Profile", "Pairs", "Quarantined / warned / allowed / inconclusive", "False quarantine rate (Wilson 95%)",
               "Exact 95% (Clopper-Pearson)", "Counting inconclusive as quarantined"]
    primary = {prof: check("lockdiff", prof, "held-out/random", scopes[0][2]) for prof in ("balanced", "strict")}
    bucket_rows = []
    for bucket in ("random", "major", "install-script", "native", "module-format", "bundled", "new-dependency", "long-tail", "popular"):
        keep = lambda p, b=bucket: b in p["buckets"]
        cells = []
        for prof in ("balanced", "strict"):
            c, n, stored = check("lockdiff", prof, "all/" + bucket, keep)
            cells.append(f"{c['false_quarantine']} / {c['warned']} / {c['allowed']} / {c['inconclusive']}")
        bucket_rows.append([bucket, sum(1 for p in data["pairs"] if keep(p)), *cells])

    review = tsv(pairs_dir / "quarantine_review.tsv")
    quarantined = {p["id"]: "; ".join(f"{a} {b}" for a in ("lockdiff", "diff") for b in ("balanced", "strict") if p["verdicts"][a][b] == "false_quarantine")
                   for p in data["pairs"]}
    require({r["id"]: r["quarantined_by"] for r in review} == {k: v for k, v in quarantined.items() if v}, "quarantine review does not match the run")
    require(all(r["class"] in ("designed-to-block", "analyzer-artifact", "suspicious") for r in review), "review class")
    disagreements = tsv(pairs_dir / "disagreements.tsv")
    require(all(any(d["cohort"] == "benign" and d["id"] == r["id"] for d in disagreements) for r in review if r["class"] == "suspicious"),
            "a suspicious pair has no disagreement row")
    reason_kinds = [("native or WebAssembly binary", "Changed native or WebAssembly binary"), ("install lifecycle", "New or changed install script"),
                    ("strict policy: newly added capability", "Capability added (strict only)"),
                    ("strict policy: new registry dependency without a static import", "New dependency without static import (strict only)"),
                    ("MCP rug-pull", "MCP tool description change"),
                    ("intra-file capability shadowing coupling", "New coupling of capabilities in one file")]
    review_rows = []
    for prefix, label in reason_kinds:
        rows = [r for r in review if r["reason"].startswith(prefix)]
        by_class = Counter(r["class"] for r in rows)
        review_rows.append([label, len(rows), by_class["designed-to-block"], by_class["analyzer-artifact"], by_class["suspicious"],
                            ", ".join(f"`{r['package']}`" for r in rows if r["class"] != "designed-to-block") or "none"])
    require(sum(r[1] for r in review_rows) == len(review), "review reason kinds")
    classes = Counter(r["class"] for r in review)

    inconclusive = [p for p in data["pairs"] if any("inconclusive" in v.values() for v in p["verdicts"].values())]
    require(all(set(p["verdicts"][a][b] for a in ("lockdiff", "diff") for b in ("balanced", "strict")) == {"inconclusive"} for p in inconclusive) and
            all(re.search("limit|exceeds max", p["lockdiff"]["error"]) for p in inconclusive), "inconclusive pairs")

    incidents = tsv(pairs_dir / "incidents.tsv")
    labels = Counter(r["label"] for r in incidents)
    require(set(labels) == {"malicious", "excluded: predecessor also malicious", "unconfirmed"}, "incident labels")
    require(all(r["static_replay"].startswith("unavailable here") for r in incidents), "an incident was replayed")
    dev = sum(1 for r in incidents if r["dev_set"] != "-")
    reconstructed = sum(1 for r in incidents if r["reconstruction"] != "-" and "(models another version)" not in r["reconstruction"])
    benign_disagreements = sum(1 for d in disagreements if d["cohort"] == "benign")
    compromised_disagreements = sum(1 for d in disagreements if d["cohort"] == "compromised")
    reconstruction_disagreements = sum(1 for d in disagreements if d["cohort"] == "synthetic")
    require(all(d["source_1"].startswith("flow regression manifest") for d in disagreements if d["cohort"] == "compromised") and
            benign_disagreements + compromised_disagreements + reconstruction_disagreements == len(disagreements), "disagreement cohorts")
    bundled = sum(1 for p in data["pairs"] if "bundled" in p["buckets"])
    split = Counter(p["split"] for p in data["pairs"])
    upgrades = Counter(m["upgrade"] for m in manifest)
    pending = sum(1 for m in manifest if m["label_b"] == "pending")
    r, d = data["runner"], data["douse"]
    b, s = primary["balanced"], primary["strict"]

    return [f"A pre-registered evaluation on independently selected npm release pairs, run under [protocol `{data['protocol_version']}`](research/EVALUATION_PROTOCOL.md) "
            f"with amendment {', '.join(map(str, data['amendments']))}. The protocol was committed before any pair was selected, and the labels in "
            f"[pairs.tsv](../bench/pairs/pairs.tsv) were frozen in commit `{data['manifest']['frozen_in_commit']}` before Douse ran. "
            "These results are a separate cohort from the 20 benign pairs and the standalone malware above, and are not pooled with them. "
            "[Methods and discussion](research/LABELED_RELEASE_PAIRS.md)",
            "### Benign upgrades",
            f"{len(manifest)} pairs of adjacent stable releases ({upgrades['patch']} patch, {upgrades['minor']} minor, {upgrades['major']} major), "
            f"one per package, chosen in a fixed hash order from an npm registry search population. {split['held-out']} are held out and "
            f"{split['calibration']} are calibration pairs. A pair is labeled benign when no malware advisory covers either release, both are still "
            "listed, and the newer one is not deprecated, so the label means no public evidence of compromise. The `random` bucket estimates a "
            "population rate; the other buckets oversample install scripts, native code, major upgrades and other features on purpose.",
            f"On the primary estimate (held-out `random` bucket, `douse lockdiff`), balanced quarantined {b[0]['false_quarantine']} of {b[1]} "
            f"benign upgrades, {rate(b[0]['false_quarantine'] / b[1], b[2]['false_quarantine_wilson95'])} with the Wilson 95% interval, and warned on "
            f"{b[0]['warned']}. Strict quarantined {s[0]['false_quarantine']} of {s[1]}, {rate(s[0]['false_quarantine'] / s[1], s[2]['false_quarantine_wilson95'])}.",
            table(columns, scope_rows("lockdiff")),
            "Rates use conclusive pairs. The last column counts inconclusive pairs as quarantines, as fail-closed enforcement would. "
            f"{len(inconclusive)} pairs were inconclusive on both paths and in both profiles because a release exceeded Douse's default archive limits "
            "(a single file over 16 MiB, or a compressed tarball over 48 MiB).",
            "By selection bucket (all splits, `douse lockdiff`). Buckets overlap, so their counts are not added; "
            f"the `bundled` bucket filled {bundled} of its 20 places before the walk reached its cap.",
            table(["Bucket", "Pairs", "Balanced: quarantined / warned / allowed / inconclusive", "Strict: quarantined / warned / allowed / inconclusive"], bucket_rows),
            "`douse diff` on the same tarballs, the path the 20 earlier benign pairs used. It has no publish times, so balanced also "
            "quarantines every rebuilt platform binary that `lockdiff` allows once the release is over 72 hours old.",
            table(columns, scope_rows("diff")),
            "### Review of quarantines",
            f"Every pair quarantined by either profile on either path was reviewed from Douse's stated reason and a static reading of both releases "
            f"([quarantine_review.tsv](../bench/pairs/quarantine_review.tsv)): {classes['designed-to-block']} are changes the profile is designed to "
            f"block, {some(classes['analyzer-artifact'])} are analyzer artifacts and {some(classes['suspicious'])} raised doubt about the benign label. "
            "The review explains the counts; it does not change them.",
            table(["Stated reason", "Pairs", "Designed to block", "Analyzer artifact", "Suspicious", "Pairs not designed to block"], review_rows),
            "### Historical compromised upgrades",
            f"{len(incidents)} candidate upgrades from public incident reports and the development flow regression set "
            f"([incidents.tsv](../bench/pairs/incidents.tsv)). No compromised tarball was downloaded, so no Douse decision is recorded for any of them "
            "and the block rate on genuine compromised upgrades remains unmeasured.",
            table(["Historical compromised upgrades", "Upgrades"],
                  [["Candidates", len(incidents)],
                   ["Labeled malicious: a malware advisory covers the exact version", labels["malicious"]],
                   ["Excluded: the advisory also covers the predecessor", labels["excluded: predecessor also malicious"]],
                   ["Unconfirmed: no malware advisory for the version", labels["unconfirmed"]],
                   ["Measured here (blocked, warned or missed)", 0],
                   ["Labeled malicious and unavailable here for static replay", labels["malicious"]]]),
            f"{dev} candidates come from the development flow regression set, whose real artifacts are held offline and were last run at an older "
            f"analyzer, so they are not current measurements. {reconstructed} of the replay reconstructions above are named after a candidate's exact "
            "version; reconstructions stay in the synthetic results.",
            "### Labels, disagreements and limits",
            ("The second labeler's review (protocol section 4.2) is pending for " +
             (f"all {pending}" if pending == len(manifest) else f"{pending} of {len(manifest)}") + " benign pairs, so no adjudicated sensitivity "
             f"analysis exists yet. [disagreements.tsv](../bench/pairs/disagreements.tsv) records {compromised_disagreements} disagreements between "
             f"the development set's labels and the advisories, {reconstruction_disagreements} about the versions that reconstructions are named "
             f"after, and {some(benign_disagreements)} for benign pairs."),
            "The population comes from registry search and leans toward popular packages. Each package contributes its latest pair before "
            "2026-11-01. OSV was not reachable, so OSV malware records were not consulted. The registry proxy's own checks (the predecessor trust "
            "walk, the age of new dependencies and OSV lookups) did not run. One environment ran everything.",
            f"Ran from {r['started_utc']} to {r['finished_utc']} on {r['os']} with {r['num_cpu']} CPUs: {r['where']}. {d['version']} built from "
            f"`{d['built_from_commit'][:12]}`, analyzer {d['analyzer_version']}. {raw(name)}"]


def latency():
    name = "analyzer22_install_latency"
    d = load(name)
    series = [("npm_cold_cache", "npm cold"), ("npm_warm_cache", "npm warm"),
              ("douse_cold_cas", "Douse cold CAS"), ("douse_warm_cas", "Douse warm CAS")]
    rows, groups = [], []
    for w in d["workloads"]:
        bars = []
        for i, (key, label) in enumerate(series):
            r = w[key]
            v = r["samples_ms"]
            require(len(v) == r["n"] == w["iterations"] and min(v) > 0 and
                    (min(v), median(v), max(v)) == (r["min_ms"], r["median_ms"], r["max_ms"]), key)
            med = median(v) / 1000
            rows.append([", ".join(w["packages_requested"]), label, len(v), f"{med:.2f}", f"{min(v)/1000:.2f}–{max(v)/1000:.2f}"])
            bars.append((label, med, f"{med:.2f}", COLORS[i]))
        groups.append((w["label"], bars))
    return [chart("install_latency", "Installation latency", "Median wall time per fresh install directory, seconds", groups, " s"),
            d["methodology"], table(["Pinned packages", "Mode", "Runs", "Median (s)", "Observed range (s)"], rows),
            f"Live registry access and CDN conditions affect timings. Node {d['environment']['node']}, npm {d['environment']['npm']}. {runner(d)}",
            f"Reproduce with `make build && sh bench/results/run_install_latency.sh` on Linux with Node 24. {raw(name)}"]


def memory():
    name = "analyzer22_memory_streaming"
    d = load(name)
    groups, rows = [], []
    for kind, limit in [("lockdiff", 384), ("proxy", 512)]:
        bars = []
        for i, (scanner, mb) in enumerate([("baseline", limit), ("candidate", limit), ("baseline", 0), ("candidate", 0)]):
            matches = [r for r in d["runs"] if (r["workload"], r["scanner"], r["max_memory_mb"]) == (kind, scanner, mb)]
            require(len(matches) == 1, f"missing or duplicate {kind}/{scanner}/{mb}")
            r, = matches
            rss = r["vm_hwm_mib"]
            require(rss > 0 and r["leftover_temp_files"] == 0, "memory workload failed")
            cand_label = d.get("candidate_version") or "pre-v1.2.0"
            label = ("v1.1.0" if scanner == "baseline" else cand_label) + (f" · {mb} MiB" if mb else " · unlimited")
            bars.append((label, rss, f"{rss:.1f}", COLORS[i % 2]))
            rows.append([kind, label, f"{rss:.1f}", f"{r['peak_heap_alloc_mib']:.1f}", r["elapsed_ms"], r["leftover_temp_files"]])
        groups.append((kind, bars))
    return [chart("memory_streaming", "Peak process memory", "Linux VmHWM in MiB with a matched Go soft heap limit or with the limit disabled", groups, " MiB"),
            f"Each row runs in a fresh process against a separate fixture registry with {d['fixture_count']} package changes, 16 MiB binary payloads and "
            f"{d['packument_bytes']/2**20:.1f} MiB package metadata. Lockdiff uses eight workers. The proxy requests eight packages cold and then warm. "
            "The runner checks HTTP responses, complete bodies and staging cleanup. VmHWM includes the workload driver and loopback client. Heap allocation is sampled every 5 ms.",
            table(["Workload", "Version · soft limit", "Peak RSS (MiB)", "Sampled peak heap (MiB)", "Wall time (ms)", "Staging files left"], rows),
            f"Baseline commit `{d['baseline_commit'][:12]}`. Both builds use the same fixture code and toolchain. {runner(d)}",
            f"Reproduce with `python3 bench/results/run_memory.py` in a Linux checkout with full Git history. {raw(name)}"]


def throughput():
    name = "analyzer22_throughput"
    d = load(name)
    rows, bars, sat = [], [], []
    has_422 = any("http_422" in r["status_counts"] for r in d["budget_saturation"])
    for r in d["concurrency_sweep"] + d["budget_saturation"]:
        s = r["status_counts"]
        n = r.get("total_packages", r.get("tarball_count"))
        if r.get("max_inflight_mb") == 80:
            expected_count = s["http_422"] if "http_422" in s else s["http_502"]
        else:
            expected_count = s["http_200"]
        require(expected_count == n and sum(s.values()) == n and r["leftover_temp_files"] == 0, f"HTTP or staging check: {r}")
        if "total_packages" in r:
            rate = r["packages_per_sec"]
            rows.append([r["concurrency"], n, rate, r["p50_ms"], r["p95_ms"], r["p99_ms"], r["cpu_cores_used"]])
            worker_label = "1 worker" if r["concurrency"] == 1 else f"{r['concurrency']} workers"
            bars.append((worker_label, rate, f"{rate:.1f}", COLORS[0]))
        else:
            refused = s["http_422"] if has_422 else s["http_502"]
            sat.append([r["max_inflight_mb"], n, s["http_200"], refused, s["http_503"], r["p50_ms"],
                        r["peak_spill_disk_mib"], r["isolated_process_vm_hwm_mib"], r["leftover_temp_files"]])
    refused_col = "422" if has_422 else "502"
    return [chart("concurrent_throughput", "Cold-cache throughput", "Completed package downloads per second at each concurrency", [("Loopback proxy", bars)], " pkg/s"),
            table(["Workers", "Completed", "Packages/s", "p50 (ms)", "p95 (ms)", "p99 (ms)", "CPU cores"], rows),
            "Packages have distinct synthetic JavaScript payloads and a fresh store for each worker count. Filesystem sync is a possible contributor to the plateau. No attribution profile was collected.",
            "### Budget saturation", table(["Budget (MiB)", "Requests", "HTTP 200", refused_col, "503", "p50 (ms)", "Sampled peak spill (MiB)", "Process RSS (MiB)", "Files left"], sat),
            "Each budget runs in a separate process. Peak spill is sampled at 5 ms. The final file count is checked before directory cleanup. The raw results also distinguish 403, other HTTP statuses, timeouts, other transport failures and body-read errors.",
            f"Reproduce on Linux with `go test -tags throughputbench -count=1 -v ./bench/results`. {runner(d)}. {raw(name)}"]


def ecosystem():
    manifest = load("ecosystem_packages")["categories"]
    lookup = {p: g["name"] for g in manifest for p in g["packages"]}
    decisions = ["ALLOW_FAST_LANE", "ALLOW_WARN", "QUARANTINE", "error"]
    def counts(c):
        return " / ".join(str(c[k]) for k in decisions)
    profiles = {}
    first_eco = None
    for profile in ("balanced", "strict"):
        d = load("analyzer22_ecosystem_" + profile)
        if first_eco is None:
            first_eco = d
        cats = {g["name"]: Counter() for g in manifest}
        for pair in d["pairs"]:
            verdict = pair["decision"]
            require(verdict in decisions, f"unknown verdict {verdict}")
            cats[lookup[pair["package"]]][verdict] += 1
        for error in d.get("errors", []):
            pkg = error.split(": ", 1)[0].rsplit("@", 1)[0]
            cats[lookup[pkg]]["error"] += 1
        total = sum(cats.values(), Counter())
        require(list(total[k] for k in decisions) == [d[k] for k in ("fast_lane_count", "warn_count", "quarantine_count", "error_count")], profile)
        profiles[profile] = cats
    groups = {}
    for k, v in profiles.items():
        groups[k] = {"All categories": sum(v.values(), Counter()),
                     "Six software categories": sum((c for g, c in v.items() if g not in ("WASM Packages", "Native Binaries")), Counter())}
    rows = [[g, counts(groups["balanced"][g]), counts(groups["strict"][g])] for g in groups["balanced"]]
    rows += [[g, counts(profiles["balanced"][g]), counts(profiles["strict"][g])] for g in profiles["balanced"]]
    bars = []
    for profile in profiles:
        c = groups[profile]["All categories"]
        bars.append((profile.capitalize() + f" · {c.total()} attempted pairs",
                     [(label, c[k], str(c[k]), COLORS[i]) for i, (k, label) in enumerate(zip(decisions, ["Fast lane", "Warning", "Quarantine", "Error"]))]))
    return [chart("ecosystem_compatibility", "Ecosystem compatibility", "Decisions across all curated registry pairs, including failed evaluations", bars, "",
                  maximum=max(g["All categories"].total() for g in groups.values())),
            table(["Scope", "Balanced · allow / warn / quarantine / error", "Strict · allow / warn / quarantine / error"], rows),
            "The six-category subtotal excludes native binaries and WebAssembly. These registry pairs are unlabeled. Decision counts measure policy behavior. Offline calibration omits publication timestamps used by the live native-binary age check. Changed WebAssembly digests can require review.",
            f"{runner(first_eco)}. {raw('ecosystem_packages')} · {raw('analyzer22_ecosystem_balanced')} · {raw('analyzer22_ecosystem_strict')}"]


def matrix_runs(name, data):
    """Checks every cell of a repeat-install matrix against its raw runs."""
    for w in data["workloads"]:
        for key, c in w["cells"].items():
            runs = c["raw_runs"]
            wall = [r["wall_ms"] for r in runs]
            require(key == c["name"] and len(runs) == w["iterations"] == c["wall_ms"]["n"], f"{name}/{w['name']}/{key}: runs")
            stored = [*c["wall_ms"]["samples"], c["wall_ms"]["min"], c["wall_ms"]["max"], c["wall_ms"]["median"]]
            require(all(abs(a - b) < 0.002 for a, b in zip(stored, [*wall, min(wall), max(wall), median(wall)])),
                    f"{name}/{w['name']}/{key}: wall times")
            ok = [r["exit_code"] == 0 for r in runs]
            require(all(ok) if c["expect"] == "success" else not any(ok), f"{name}/{w['name']}/{key}: exit codes")
            if c["tool"] != "scan" and c["expect"] == "success":
                require(all(r["installed_packages"] > 0 for r in runs), f"{name}/{w['name']}/{key}: graph check")


def repeat_coverage(c):
    """Says in a few words what Douse judged, or what npm supplied, in the last run of a cell."""
    if c["tool"] == "npm":
        return "no Douse"
    if c["tool"] == "scan":
        o = c.get("osv_stub_median")
        if o:
            return f"OSV: {o['querybatch']:.0f} batch request, {o['querybatch_queries']:.0f} packages"
        s = c["raw_runs"][-1].get("scan") or {}
        return f"live api.osv.dev: {s.get('total_packages', 0)} packages checked ({s.get('osv_status', 'checked')})"
    if c["tool"] == "start":
        n = c["daemon_telemetry_median"].get("tarball_requests", 0)
        return f"{n:.0f} tarball requests reached the daemon"
    v = c["coverage_last"]
    parts = []
    if v["installed_evaluated_current_policy"]:
        parts.append(f"{v['installed_evaluated_current_policy']} judged in the run")
    if v["installed_npm_fulfilled"]:
        standing = [f"{v['npm_fulfilled_verdict_' + k]} {k}" for k in ("current", "stale", "refused", "none") if v["npm_fulfilled_verdict_" + k]]
        parts.append(f"{v['installed_npm_fulfilled']} supplied by npm (on record: {', '.join(standing)})")
    for k, label in (("installed_other_registry", "other registry"), ("installed_unattributed", "unattributed")):
        if v[k]:
            parts.append(f"{v[k]} {label}")
    quarantined = c["raw_runs"][-1]["douse"]["decisions"]["quarantined"]
    if quarantined:
        parts.append("quarantined " + ", ".join(quarantined))
    return "; ".join(parts) or "nothing installed"


def matrix_file(name):
    """Loads a repeat-install result file after checking it against its raw runs and recorded sources."""
    d = load(name)
    matrix_runs(name, d)
    env = d["environment"]
    for src in [env["source"], *([env["compare"]["source"]] if env.get("compare") else [])]:
        require(re.fullmatch("[0-9a-f]{40}", src["commit"]) and not src["uncommitted_changes"], f"{name}: source commit")
    return d


def osv_note(env):
    o = env["osv"]
    if o["mode"] == "live":
        return "OSV lookups went to api.osv.dev."
    if o["mode"] == "off":
        return "OSV lookups were off."
    if o["stub_latency_ms"]:
        return f"OSV was answered by a local stub that waited {o['stub_latency_ms']:g} ms before each answer, in place of live OSV round trips."
    return "OSV was answered by a local stub with no added latency, so live OSV round trips are not in these times."


def osv_requests(c):
    o = c["osv_stub_median"]
    return f"{o['query'] + o['querybatch']:.0f}"


def repeat_installs():
    name = "analyzer22_repeat_install_live_osv"
    d = matrix_file(name)
    env = d["environment"]
    hist_base = matrix_file("repeat_install_matrix")
    chart_cells = [
        ("npm.ci.lock.npm_cold", "npm ci, empty npm cache", 0),
        ("npm.ci.lock.npm_warm", "npm ci, warm npm cache", 0),
        ("run.ci.lock.npm_cold.cas_cold", "Douse run, both empty", 1),
        ("run.ci.lock.npm_cold.cas_warm", "Douse run, data restored", 1),
        ("run.ci.lock.npm_warm.cas_warm", "Douse run, both restored", 1),
        ("start.ci.lock.npm_cold.cas_warm", "Douse start, data restored", 2),
    ]
    table_cells = [
        ("npm.ci.lock.npm_cold", "npm ci, empty npm cache"),
        ("npm.ci.lock.npm_warm", "npm ci, warm npm cache"),
        ("run.ci.lock.npm_cold.cas_cold", "douse run npm ci, both caches empty"),
        ("run.ci.lock.npm_cold.cas_warm", "douse run npm ci, Douse data directory restored"),
        ("run.ci.lock.npm_warm.cas_warm", "douse run npm ci, both caches restored"),
        ("run.ci.douse_lock.npm_warm.cas_warm", "douse run npm ci, lockfile written by douse run, both restored"),
        ("run.install.existing_nm.cas_warm", "douse run npm install over an installed tree"),
        ("run.install.nolock.npm_warm.cas_warm", "douse run npm install, no lockfile, both restored"),
        ("start.ci.lock.npm_cold.cas_warm", "douse start, npm ci, Douse data restored"),
        ("start.ci.lock.npm_warm.cas_warm", "douse start, npm ci, both restored"),
        ("scan.lock.cas_warm", "douse scan on the lockfile"),
    ]
    rows, groups = [], []
    for w in d["workloads"]:
        cells = w["cells"]
        bars = []
        for key, label, color in chart_cells:
            med = cells[key]["wall_ms"]["median"] / 1000
            bars.append((label, med, f"{med:.2f}", COLORS[color]))
        groups.append((w["label"], bars))
        for key, label in table_cells:
            c = cells[key]
            t = c["wall_ms"]
            rows.append([w["label"], label, t["n"], f"{t['median']/1000:.2f}", f"{t['min']/1000:.2f} to {t['max']/1000:.2f}", repeat_coverage(c)])

    ab = matrix_file("repeat_install_etag_ab")
    ab_rows = []
    for w in ab["workloads"]:
        for key, label in [("run.ci.lock.npm_cold.cas_warm", "douse run npm ci"), ("start.ci.lock.npm_cold.cas_warm", "douse start, npm ci")]:
            after, before = w["cells"][key], w["cells"][key + "@compare"]
            if after["tool"] == "start":
                cpu = [x["daemon_resources_median"]["user_cpu_ms"] + x["daemon_resources_median"]["system_cpu_ms"] for x in (before, after)]
                alloc = "not recorded"
            else:
                cpu = [x["douse_resources_median"]["douse_user_cpu_ms"] + x["douse_resources_median"]["douse_system_cpu_ms"] for x in (before, after)]
                mib = [x["douse_resources_median"]["go_total_alloc_bytes"] / 2**20 for x in (before, after)]
                alloc = f"{mib[0]:.1f} / {mib[1]:.1f}"
            ab_rows.append([w["label"], label, f"{before['wall_ms']['median']/1000:.2f} / {after['wall_ms']['median']/1000:.2f}",
                            f"{cpu[0]:.0f} / {cpu[1]:.0f}", alloc])

    combined = matrix_file("repeat_install_matrix_combined")
    combined_rows = []
    for w, wc in zip(hist_base["workloads"], combined["workloads"]):
        require(w["name"] == wc["name"], "combined workloads")
        for key, label in [("npm.ci.lock.npm_warm", "plain npm ci, warm npm cache"),
                           ("run.ci.lock.npm_warm.cas_warm", "douse run npm ci, both caches restored"),
                           ("run.install.nolock.npm_warm.cas_warm", "douse run npm install, no lockfile, both restored"),
                           ("run.install.existing_nm.cas_warm", "douse run npm install over an installed tree")]:
            a, b = w["cells"][key], wc["cells"][key]
            combined_rows.append([w["label"], label, f"{a['wall_ms']['median']/1000:.2f}", repeat_coverage(a),
                                  f"{b['wall_ms']['median']/1000:.2f}", repeat_coverage(b)])

    combined_env = combined["environment"]
    require(combined_env["source"]["commit"][:7] in combined_env["source_label"], "repeat_install_matrix_combined: source label")
    combined_source = combined_env["source_label"][:1].upper() + combined_env["source_label"][1:]

    latency = matrix_file("repeat_install_osv_latency_ab")
    latency_rows = []
    latency_unbatched = all(
        a["querybatch"] == b["querybatch"] == 0 and a["query"] == b["query"]
        for w in latency["workloads"] for key, c in w["cells"].items()
        if c["tool"] == "run" and not key.endswith("@compare")
        for a, b in [(c["osv_stub_median"], w["cells"][key + "@compare"]["osv_stub_median"])])
    for w in latency["workloads"]:
        plain = w["cells"]["npm.ci.lock.npm_cold"]
        latency_rows.append([w["label"], "plain npm ci, empty npm cache", f"{plain['wall_ms']['median']/1000:.2f}", "none"])
        for key, label in [("run.ci.lock.npm_cold.cas_cold", "douse run npm ci, both caches empty"),
                           ("run.ci.lock.npm_cold.cas_warm", "douse run npm ci, Douse data directory restored")]:
            a, b = w["cells"][key], w["cells"][key + "@compare"]
            latency_rows.append([w["label"], label, f"{a['wall_ms']['median']/1000:.2f} / {b['wall_ms']['median']/1000:.2f}",
                                 f"{osv_requests(a)} / {osv_requests(b)}"])

    return [chart("repeat_installs", "Repeat installs", "Median wall time of npm ci with a pinned lockfile, seconds", groups, " s"),
            d["methodology"],
            table(["Workload", "State", "Runs", "Median (s)", "Observed range (s)", "Douse coverage (last run)"], rows),
            "Coverage comes from the run summary: artifacts Douse judged in the run (from the network or from its data directory, "
            "with policy, approvals, predecessor checks and OSV run again), and artifacts npm supplied from its own cache or an "
            "existing node_modules, with what Douse's records say about the same bytes. Under `douse run`, npm receives an isolated "
            "empty cache on each run so restored npm caches no longer bypass inspection (an existing `node_modules` still does); "
            "under `douse start`, a warm npm cache still serves every tarball of a canonical lockfile locally. "
            "[Coverage semantics, every state and the assurance in each mode](research/ISSUE93_REPEAT_INSTALLS.md).",
            f"Where: {env['runner_label']}. Node {env['node_version']}, npm {env['npm_version']}, {env['douse_build']['go_version']}, "
            f"`{env['douse_version']}` (Analyzer 22), commit `{env['source']['commit'][:12]}`, measured {env['timestamp_utc'][:10]}. {osv_note(env)} {raw(name)}",
            "### Historical optimization A/B comparisons (pre-v1.2.0)",
            "Packument revalidation: before and after Douse stopped rewriting a cached packument when a 304 repeats its ETag in strong form, for npm ci "
            "with an empty npm cache and a restored data directory whose entries were stored from full answers, as in a CI cache "
            "saved after the first run "
            f"({ab['workloads'][0]['iterations']} interleaved runs each; Douse CPU is user plus system time of the Douse process).",
            table(["Workload", "Mode", "Median wall (s) before / after", "Douse CPU (ms) before / after", "Go allocations (MiB) before / after"], ab_rows),
            f"Before: `{ab['environment']['compare']['source']['commit'][:12]}`. After: `{ab['environment']['source']['commit'][:12]}`. "
            f"{osv_note(ab['environment'])} {raw('repeat_install_etag_ab')}",
            "Empty-cache and OSV-batching A/B (both merged in `v1.2.0`): pre-release merge combining `fix/run-npx-cache` (which gives npm an empty cache of its own on "
            "every `douse run`) and OSV microbatching (`#108`) vs the pre-merge baseline (`repeat_install_matrix.json`). With an empty npm cache per run, a restored npm cache no longer keeps archives away from Douse; "
            "an existing `node_modules` still does. Times move between result files with the registry's latency, so compare each "
            "Douse row with the plain npm row of the same file.",
            table(["Workload", "State", "Pre-merge median (s)", "Pre-merge coverage", "With both branches: median (s)", "Douse coverage"], combined_rows),
            f"{combined_source}. "
            f"{osv_note(combined['environment'])} {raw('repeat_install_matrix')} · {raw('repeat_install_matrix_combined')}",
            "OSV lookups with a stub that waits before each answer, this tree against the same merge, as a stand-in for live OSV "
            f"round trips ({latency['workloads'][0]['iterations']} interleaved runs each; plain npm does not depend on the build, so it ran "
            "once per round). perf/osv-microbatching-v2 batches lookups only "
            "past 32 in flight" + (", which one install does not reach: both builds sent the same single lookups and no batch."
                                   if latency_unbatched else "."),
            table(["Workload", "State", "Median (s), this tree / merge", "OSV requests, this tree / merge"], latency_rows),
            f"{osv_note(latency['environment'])} {raw('repeat_install_osv_latency_ab')}",
            "Reproduce with `make build && node bench/results/run_repeat_install_matrix.cjs` (the header of the script lists its settings)."]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    dd = load("analyzer22_datadog_eval")
    r = dd["runner"]
    parts = ["<!-- Generated by bench/results/generate_charts.py -->", "# Douse benchmarks",
             f"Measured on `{dd['versions']['douse']}` (`AnalyzerVersion = {r['analyzer_version']}`, commit `{r['source_commit'][:12]}`, {r['timestamp_utc'][:10]}) on GitHub Actions `ubuntu-24.04` ([run {r['run_id']}](https://github.com/akhilkinnera01/douse/actions/runs/{r['run_id']})). This report combines a pinned air-gapped scanner evaluation, 211 pre-registered labeled release pairs, synthetic proxy replay fixtures, and live npm and OSV measurements. Each section links its source data, runner metadata, commit, and measurement date."]
    for heading, build in [("Detection", detection), ("Labeled release pairs", labeled_pairs),
                           ("Install latency", latency), ("Repeat installs", repeat_installs),
                           ("Memory", memory), ("Throughput", throughput), ("Ecosystem compatibility", ecosystem)]:
        parts.extend(["## " + heading, *build()])
    parts.extend(["## Reproduce the report", "Run `python bench/results/generate_charts.py` from the checkout. Use `--check` to verify that the report and charts match the stored JSON.",
                  "[Phase 3 calibration](../bench/phase3/README.md) · [Historical verification](research/VERIFICATION_HISTORY.md)"])
    OUTPUT[ROOT / "docs/BENCHMARKS.md"] = "\n\n".join(parts) + "\n"
    for path, content in OUTPUT.items():
        if args.check:
            require(path.read_text(encoding="utf-8") == content, f"{path} is stale")
        else:
            path.write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
