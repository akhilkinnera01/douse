"""Generate docs/BENCHMARKS.md and the five SVGs from checked-in evidence."""
import argparse
from collections import Counter
from html import escape
import json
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
    commit = r.get("source_commit")
    measured = f"Measured at commit `{commit[:12]}`. " if commit else ""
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
    name = "analyzer21_datadog_eval"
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
              f"The {len(benign)} benign upgrades use real predecessors. Malware recall on genuine compromised release pairs remains unmeasured. "
              "The intervals below are exact 95% Clopper–Pearson intervals. With this small benign sample, even zero quarantines leaves substantial uncertainty.",
              table(["Cohort", "Scanner / profile", "Flagged", "95% interval", "Median / p95 (ms)"], rows),
              "GuardDog uses single archives. Its two rule filters share one scanner invocation. Douse records time separately for each profile and evaluation condition.",
              "### Single-version controls",
              table(["Scanner", "Benign flagged", "Malware flagged", "Median / p95 (ms)"],
                    [[k.replace("_", " "), f"{v['benign_fp']}/{v['benign_n']}", f"{v['malicious_tp']}/{v['malicious_n']}",
                      f"{v['p50_ms']:.1f} / {v['p95_ms']:.1f}"] for k, v in data["symmetric_single_version_baseline"].items() if isinstance(v, dict)]),
              f"Scanner version {data['versions']['guarddog']} (GuardDog). Per-sample decisions, errors, timings, source paths and archive digests are included in {raw(name)}."]
    rt = data["author_redteam_regression_suite"]
    report += ["### Synthetic regression fixtures",
               f"The author-built regression suite quarantined {rt['douse_balanced_detected']}/{rt['total']} in balanced and {rt['douse_strict_detected']}/{rt['total']} in strict. "
               f"GuardDog flagged {rt['guarddog_all_detected']}/{rt['total']} with all rules. The proxy replay below uses synthetic incident reconstructions and benign controls."]
    replay = []
    for mode in ("balanced", "strict", "enforce"):
        file = "analyzer21_replay_" + mode
        r = load(file)
        require(r["all_passed"] and r["error_count"] == 0 and all(x["passed"] for x in r["cases"]), file)
        replay.append([mode, f"{r['incident_detected']}/{r['incident_total']}", f"{r['benign_allowed']}/{r['benign_total']}", raw(file)])
    report.append(table(["Replay", "Reconstructions blocked", "Controls allowed", "Evidence"], replay))
    b = load("analyzer21_bench")
    report.append(f"Offline fixtures detected {b['MaliciousDetected']}/{b['TotalMalicious']} and flagged {b['BenignFalsePositives']}/{b['TotalBenign']} benign cases. {raw('analyzer21_bench')}")
    return report


def latency():
    name = "analyzer21_install_latency"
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
    name = "analyzer21_memory_streaming"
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
            label = ("v1.1.0" if scanner == "baseline" else "v1.2.0") + (f" · {mb} MiB" if mb else " · unlimited")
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
    name = "analyzer21_throughput"
    d = load(name)
    rows, bars, sat = [], [], []
    for r in d["concurrency_sweep"] + d["budget_saturation"]:
        s = r["status_counts"]
        expected = "http_502" if r.get("max_inflight_mb") == 80 else "http_200"
        n = r.get("total_packages", r.get("tarball_count"))
        require(s[expected] == n and sum(s.values()) == n and r["leftover_temp_files"] == 0, f"HTTP or staging check: {r}")
        if "total_packages" in r:
            rate = r["packages_per_sec"]
            rows.append([r["concurrency"], n, rate, r["p50_ms"], r["p95_ms"], r["p99_ms"], r["cpu_cores_used"]])
            worker_label = "1 worker" if r["concurrency"] == 1 else f"{r['concurrency']} workers"
            bars.append((worker_label, rate, f"{rate:.1f}", COLORS[0]))
        else:
            sat.append([r["max_inflight_mb"], n, s["http_200"], s["http_502"], s["http_503"], r["p50_ms"],
                        r["peak_spill_disk_mib"], r["isolated_process_vm_hwm_mib"], r["leftover_temp_files"]])
    return [chart("concurrent_throughput", "Cold-cache throughput", "Completed package downloads per second at each concurrency", [("Loopback proxy", bars)], " pkg/s"),
            table(["Workers", "Completed", "Packages/s", "p50 (ms)", "p95 (ms)", "p99 (ms)", "CPU cores"], rows),
            "Packages have distinct synthetic JavaScript payloads and a fresh store for each worker count. Filesystem sync is a possible contributor to the plateau. No attribution profile was collected.",
            "### Budget saturation", table(["Budget (MiB)", "Requests", "HTTP 200", "502", "503", "p50 (ms)", "Sampled peak spill (MiB)", "Process RSS (MiB)", "Files left"], sat),
            "Each budget runs in a separate process. Peak spill is sampled at 5 ms. The final file count is checked before directory cleanup. The raw results also distinguish 403, other HTTP statuses, timeouts, other transport failures and body-read errors.",
            f"Reproduce on Linux with `go test -tags throughputbench -count=1 -v ./bench/results`. {runner(d)}. {raw(name)}"]


def ecosystem():
    manifest = load("ecosystem_packages")["categories"]
    lookup = {p: g["name"] for g in manifest for p in g["packages"]}
    decisions = ["ALLOW_FAST_LANE", "ALLOW_WARN", "QUARANTINE", "error"]
    def counts(c):
        return " / ".join(str(c[k]) for k in decisions)
    profiles = {}
    for profile in ("balanced", "strict"):
        d = load("analyzer21_ecosystem_" + profile)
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
            f"{raw('ecosystem_packages')} · {raw('analyzer21_ecosystem_balanced')} · {raw('analyzer21_ecosystem_strict')}"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    parts = ["<!-- Generated by bench/results/generate_charts.py -->", "# Douse benchmarks",
             f"{load('analyzer21_datadog_eval')['versions']['douse']} · Analyzer 21. This report combines a pinned scanner evaluation, synthetic fixtures and live npm measurements. Each section links its source data."]
    for heading, build in [("Detection", detection), ("Install latency", latency), ("Memory", memory),
                           ("Throughput", throughput), ("Ecosystem compatibility", ecosystem)]:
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
