"""Generate docs/BENCHMARKS.md and the six SVGs from checked-in evidence."""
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
        o = c["osv_stub_median"]
        return f"OSV: {o['querybatch']:.0f} batch request, {o['querybatch_queries']:.0f} packages"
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
    name = "repeat_install_matrix"
    d = matrix_file(name)
    env = d["environment"]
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
    for w, wc in zip(d["workloads"], combined["workloads"]):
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
            "existing node_modules, with what Douse's records say about the same bytes. A warm npm cache keeps every tarball of "
            "a canonical lockfile away from Douse. "
            "[Coverage semantics, every state and the assurance in each mode](research/ISSUE93_REPEAT_INSTALLS.md).",
            f"Where: {env['runner_label']} Node {env['node_version']}, npm {env['npm_version']}, {env['douse_build']['go_version']}, "
            f"source commit `{env['source']['commit'][:12]}`. {osv_note(env)} {raw(name)}",
            "### Packument revalidation",
            "Before and after Douse stopped rewriting a cached packument when a 304 repeats its ETag in strong form, for npm ci "
            "with an empty npm cache and a restored data directory whose entries were stored from full answers, as in a CI cache "
            "saved after the first run "
            f"({ab['workloads'][0]['iterations']} interleaved runs each; Douse CPU is user plus system time of the Douse process).",
            table(["Workload", "Mode", "Median wall (s) before / after", "Douse CPU (ms) before / after", "Go allocations (MiB) before / after"], ab_rows),
            f"Before: `{ab['environment']['compare']['source']['commit'][:12]}`. After: `{ab['environment']['source']['commit'][:12]}`. "
            f"{osv_note(ab['environment'])} {raw('repeat_install_etag_ab')}",
            "### Unmerged branches",
            "The same matrix on a local merge of this tree with fix/run-npx-cache, which gives npm an empty cache of its own on "
            "every douse run, and perf/osv-microbatching-v2. With it, a restored npm cache no longer keeps archives away from Douse; "
            "an existing node_modules still does. Times move between result files with the registry's latency, so compare each "
            "Douse row with the plain npm row of the same file.",
            table(["Workload", "State", "Median (s)", "Douse coverage", "With both branches: median (s)", "Douse coverage"], combined_rows),
            f"{combined_source}. "
            f"{osv_note(combined['environment'])} {raw('repeat_install_matrix_combined')}",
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
    parts = ["<!-- Generated by bench/results/generate_charts.py -->", "# Douse benchmarks",
             f"{load('analyzer21_datadog_eval')['versions']['douse']} · Analyzer 21. This report combines a pinned scanner evaluation, synthetic fixtures and live npm measurements. Each section links its source data."]
    for heading, build in [("Detection", detection), ("Install latency", latency), ("Repeat installs", repeat_installs),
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
