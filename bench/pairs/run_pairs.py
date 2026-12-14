#!/usr/bin/env python3
"""Run Douse on the frozen benign release pairs (protocol douse-pairs-v1, section 6).

Primary path: `douse lockdiff` on generated base and head lockfiles, online
against the public registry with OSV off, balanced with strict as the
comparison profile. Secondary path: `douse diff` on the two tarballs, each
downloaded into its own empty directory, checked against the manifest's
SHA-512 value and deleted after use.

Writes per-pair decisions and aggregate counts to
bench/results/analyzer<N>_labeled_pairs.json, where N is the analyzer version
of the checkout (the binary must report the same). No package contents are
recorded: only decisions, reasons, capability names and errors.

  python3 -I bench/pairs/run_pairs.py --douse ./douse --work "$(mktemp -d)" \\
      --built-from <commit> --freeze-commit <commit> --where "<where it ran>"
"""
import argparse
import base64
import hashlib
import json
import math
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import select_pairs as sp  # noqa: E402  (shares the HTTP helpers and protocol constants)

HERE = sp.HERE
REPO = HERE.parent.parent
CHUNK = 20
REASON_LIMIT = 400
CAPS = [
    "ENV_ACCESS", "SECRET_PATHS", "NET_EGRESS", "CODE_EXEC", "INSTALL_HOOK", "PHANTOM_GYP",
    "OBFUSCATION", "MCP_RUG_PULL", "NATIVE_BINARY", "DYNAMIC_REFLECTION", "DOWNLOAD_EXEC",
]
Z95 = 1.959963984540054


def cap_names(mask):
    mask = int(mask or 0)
    return [name for bit, name in enumerate(CAPS) if mask & (1 << bit)]


SCRATCH = []  # the --work directory, replaced by <work> in recorded text


def clip(text):
    text = " ".join(str(text or "").split())
    for prefix in SCRATCH:
        text = text.replace(prefix, "<work>")
    return text if len(text) <= REASON_LIMIT else text[: REASON_LIMIT - 3] + "..."


def wilson(k, n):
    if n == 0:
        return None
    p = k / n
    den = 1 + Z95 * Z95 / n
    centre = (p + Z95 * Z95 / (2 * n)) / den
    half = Z95 * math.sqrt(p * (1 - p) / n + Z95 * Z95 / (4 * n * n)) / den
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def _betainc(a, b, x):
    """Regularized incomplete beta I_x(a, b) by continued fraction (Numerical Recipes)."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    lbeta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x)
    if x < (a + 1) / (a + b + 2):
        return math.exp(lbeta) * _betacf(a, b, x) / a
    return 1 - math.exp(lbeta) * _betacf(b, a, 1 - x) / b


def _betacf(a, b, x):
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1, a - 1
    c, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 400):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > tiny else tiny)
        c = 1 + aa / c if abs(1 + aa / c) > tiny else tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1 + aa * d
        d = 1 / (d if abs(d) > tiny else tiny)
        c = 1 + aa / c if abs(1 + aa / c) > tiny else tiny
        delta = d * c
        h *= delta
        if abs(delta - 1) < 3e-14:
            break
    return h


def _beta_ppf(q, a, b):
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if _betainc(a, b, mid) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def clopper_pearson(k, n):
    if n == 0:
        return None
    lo = 0.0 if k == 0 else _beta_ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else _beta_ppf(0.975, k + 1, n - k)
    return [round(lo, 6), round(hi, 6)]


def sri_ok(data, integrity):
    algo, _, b64 = integrity.partition("-")
    return algo == "sha512" and base64.b64encode(hashlib.sha512(data).digest()).decode() == b64


def tarball_urls(pairs):
    """Read each package's abbreviated packument for the registry tarball URLs, and
    confirm the registry still reports the frozen integrity values."""
    urls = {}
    for p in pairs:
        status, raw = sp.fetch(sp.packument_url(p["package"]), accept="application/vnd.npm.install-v1+json")
        if status != 200:
            raise SystemExit(f"{p['package']}: packument HTTP {status}")
        versions = json.loads(raw).get("versions") or {}
        for side in ("prev", "next"):
            meta = versions.get(p[side]) or {}
            dist = meta.get("dist") or {}
            if dist.get("integrity") != p[f"{side}_integrity"]:
                raise SystemExit(f"{p['package']}@{p[side]}: registry integrity differs from the frozen manifest")
            urls[(p["package"], p[side])] = dist["tarball"]
    return urls


def lock_entry(p, side, urls):
    entry = {
        "version": p[side],
        "resolved": urls[(p["package"], p[side])],
        "integrity": p[f"{side}_integrity"],
    }
    if p[f"has_install_script_{side}"] == "yes":
        entry["hasInstallScript"] = True
    return entry


def lockfile(pairs, side, urls):
    root = {"name": "douse-pairs-v1", "version": "0.0.0", "dependencies": {p["package"]: p[side] for p in pairs}}
    packages = {"": root}
    for p in pairs:
        packages["node_modules/" + p["package"]] = lock_entry(p, side, urls)
    return {"name": "douse-pairs-v1", "version": "0.0.0", "lockfileVersion": 3, "requires": True, "packages": packages}


def delta_fields(delta):
    delta = delta or {}
    return {
        "added_capabilities": cap_names(delta.get("added")),
        "removed_capabilities": cap_names(delta.get("removed")),
        "scripts_changed": delta.get("scripts_changed") or [],
        "changed_binaries": len(delta.get("changed_binaries") or []),
        "platform_binary_recompile": bool(delta.get("platform_binary_recompile")),
        "file_coupling_added": bool(delta.get("file_coupling_added")),
        "behavioral_coupling": bool(delta.get("behavioral_coupling")),
        "new_suspicious_egress": delta.get("new_suspicious_egress") or [],
        "added_registry_dependencies": delta.get("added_registry_dependencies") or [],
        "flow_findings": len(delta.get("flow_findings") or []),
    }


def run_lockdiff(douse, pairs, urls, work, log):
    results = {}
    commands = set()
    for start in range(0, len(pairs), CHUNK):
        chunk = pairs[start:start + CHUNK]
        cdir = work / "lockdiff" / f"chunk-{start // CHUNK:02d}"
        cdir.mkdir(parents=True)
        (cdir / "base.json").write_text(json.dumps(lockfile(chunk, "prev", urls), indent=1), encoding="utf-8")
        (cdir / "head.json").write_text(json.dumps(lockfile(chunk, "next", urls), indent=1), encoding="utf-8")
        args = ["lockdiff", "base.json", "head.json", "--osv=false", "--profile", "balanced", "--compare-profile", "strict", "--json"]
        commands.add("douse " + " ".join(args))
        t0 = time.monotonic()
        proc = subprocess.run([str(douse)] + args, cwd=cdir, capture_output=True, text=True, timeout=3600)
        elapsed = time.monotonic() - t0
        try:
            report = json.loads(proc.stdout)
        except json.JSONDecodeError:
            raise SystemExit(f"lockdiff chunk {start // CHUNK}: exit {proc.returncode}, no JSON: {proc.stderr[-2000:]}")
        print(f"lockdiff chunk {start // CHUNK}: {len(chunk)} pairs, exit {proc.returncode}, {elapsed:.1f}s", file=log)
        by_pkg = {it["change"]["package"]: it for it in report.get("items") or []}
        for p in chunk:
            it = by_pkg.get(p["package"])
            if it is None:
                results[p["id"]] = {"error": "no lockdiff item for this package"}
                continue
            ch = it.get("change") or {}
            if ch.get("prev_version") != p["prev"] or ch.get("next_version") != p["next"]:
                raise SystemExit(f"{p['id']}: lockdiff evaluated {ch.get('prev_version')} -> {ch.get('next_version')}")
            pol = it.get("policy_decision") or {}
            results[p["id"]] = {
                "kind": ch.get("kind"),
                "baseline_source": it.get("baseline_source", ""),
                "balanced": {"decision": it.get("decision"), "reason": clip(it.get("reason"))},
                "strict": {"decision": it.get("compare_decision"), "reason": clip(it.get("compare_reason"))},
                "operational_error": bool(it.get("operational_error")),
                "error": clip(it.get("error")),
                **delta_fields(pol.get("delta")),
            }
        shutil.rmtree(cdir)
    return results, sorted(commands)


def download(url, dest, integrity):
    status, raw = sp.fetch(url, accept="application/octet-stream", timeout=300)
    if status != 200:
        raise RuntimeError(f"HTTP {status}")
    if not sri_ok(raw, integrity):
        raise RuntimeError("SHA-512 mismatch against the frozen manifest")
    dest.write_bytes(raw)
    return len(raw)


def binary_analyzer_version(douse, tgz):
    """The analyzer version the binary stamps on a fingerprint (douse inspect)."""
    proc = subprocess.run([str(douse), "inspect", str(tgz), "--json"], capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        return None
    return json.loads(proc.stdout).get("analyzer_version")


def run_diff(douse, pairs, urls, work, log):
    results = {}
    analyzer = None
    for p in pairs:
        pdir = work / "diff" / p["id"]
        pdir.mkdir(parents=True)
        out = {}
        try:
            sizes = [
                download(urls[(p["package"], p["prev"])], pdir / "prev.tgz", p["prev_integrity"]),
                download(urls[(p["package"], p["next"])], pdir / "next.tgz", p["next_integrity"]),
            ]
            out["tarball_bytes"] = sizes
            if analyzer is None:
                analyzer = binary_analyzer_version(douse, pdir / "prev.tgz")
        except RuntimeError as e:
            for prof in ("balanced", "strict"):
                out[prof] = {"decision": None, "reason": "", "error": clip(f"download: {e}")}
            results[p["id"]] = out
            shutil.rmtree(pdir)
            continue
        for prof in ("balanced", "strict"):
            args = ["diff", str(pdir / "prev.tgz"), str(pdir / "next.tgz"), "--profile", prof, "--json"]
            proc = subprocess.run([str(douse)] + args, capture_output=True, text=True, timeout=1800)
            if proc.returncode != 0:
                out[prof] = {"decision": None, "reason": "", "error": clip(proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f"exit {proc.returncode}")}
                continue
            dec = json.loads(proc.stdout)
            out[prof] = {"decision": dec.get("decision"), "reason": clip(dec.get("reason")), "error": ""}
            if prof == "balanced":
                out.update(delta_fields(dec.get("delta")))
        results[p["id"]] = out
        shutil.rmtree(pdir)
        print(f"diff {p['id']} {p['package']}: {out['balanced'].get('decision')} / {out['strict'].get('decision')}", file=log)
    return results, analyzer


def verdict(decision, inconclusive):
    if inconclusive or not decision:
        return "inconclusive"
    return {
        "QUARANTINE": "false_quarantine",
        "ALLOW_WARN": "warned",
        "ALLOW_FAST_LANE": "allowed",
        "ALLOW_APPROVED": "allowed",
    }.get(decision, "inconclusive")


def tally(rows):
    counts = {"false_quarantine": 0, "warned": 0, "allowed": 0, "inconclusive": 0}
    for v in rows:
        counts[v] += 1
    n = counts["false_quarantine"] + counts["warned"] + counts["allowed"]
    total = n + counts["inconclusive"]
    out = {"pairs": total, "conclusive": n, **counts}
    out["false_quarantine_rate"] = round(counts["false_quarantine"] / n, 6) if n else None
    out["false_quarantine_wilson95"] = wilson(counts["false_quarantine"], n)
    out["false_quarantine_clopper_pearson95"] = clopper_pearson(counts["false_quarantine"], n)
    out["warn_rate"] = round(counts["warned"] / n, 6) if n else None
    out["warn_wilson95"] = wilson(counts["warned"], n)
    fail_closed = counts["false_quarantine"] + counts["inconclusive"]
    out["fail_closed_quarantine_rate"] = round(fail_closed / total, 6) if total else None
    out["fail_closed_quarantine_wilson95"] = wilson(fail_closed, total)
    return out


def pair_verdict(result, path, prof):
    """Protocol section 7 verdict for one pair, path and profile."""
    if path == "lockdiff":
        incon = result.get("operational_error") or result.get("error") == "no lockdiff item for this package"
        return verdict((result.get(prof) or {}).get("decision"), incon)
    return verdict(result[prof].get("decision"), bool(result[prof].get("error")))


def aggregates(pairs, results):
    groups = {"all": lambda p: True, "held-out": lambda p: p["split"] == "held-out", "calibration": lambda p: p["split"] == "calibration"}
    for b in sp.QUOTAS:
        groups[f"held-out/{b}"] = (lambda b: lambda p: p["split"] == "held-out" and b in p["buckets"].split(","))(b)
        groups[f"all/{b}"] = (lambda b: lambda p: b in p["buckets"].split(","))(b)
    agg = {}
    for path in ("lockdiff", "diff"):
        agg[path] = {}
        for prof in ("balanced", "strict"):
            agg[path][prof] = {}
            for gname, pred in groups.items():
                vs = []
                for p in pairs:
                    if pred(p):
                        vs.append(pair_verdict(results[p["id"]][path], path, prof))
                agg[path][prof][gname] = tally(vs)
    return agg


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--douse", required=True, help="path to the douse binary")
    ap.add_argument("--work", required=True, help="new, empty scratch directory for lockfiles and tarballs")
    ap.add_argument("--built-from", required=True, help="commit the douse binary was built from")
    ap.add_argument("--where", required=True, help="where the run happened, for the record")
    ap.add_argument("--freeze-commit", required=True, help="commit that froze pairs.tsv")
    args = ap.parse_args()

    douse = pathlib.Path(args.douse).resolve()
    work = pathlib.Path(args.work).resolve()
    if work.exists() and any(work.iterdir()):
        raise SystemExit(f"{work} is not empty")
    work.mkdir(parents=True, exist_ok=True)
    SCRATCH.append(str(work))
    manifest_path = HERE / "pairs.tsv"
    manifest_bytes = manifest_path.read_bytes()
    pairs = sp.read_tsv(manifest_path)
    version = subprocess.run([str(douse), "version"], capture_output=True, text=True, check=True).stdout.strip()
    analyzer = None
    for line in (REPO / "internal/capability/analyzer.go").read_text(encoding="utf-8").splitlines():
        if line.startswith("const AnalyzerVersion = "):
            analyzer = int(line.rsplit("=", 1)[1])

    started = sp.utc_now()
    urls = tarball_urls(pairs)
    lock_results, lock_commands = run_lockdiff(douse, pairs, urls, work, sys.stderr)
    diff_results, binary_analyzer = run_diff(douse, pairs, urls, work, sys.stderr)
    if binary_analyzer != analyzer:
        raise SystemExit(f"binary reports analyzer {binary_analyzer}, source says {analyzer}: rebuild douse from this checkout")
    finished = sp.utc_now()

    results = {p["id"]: {"lockdiff": lock_results[p["id"]], "diff": diff_results[p["id"]]} for p in pairs}
    per_pair = []
    for p in pairs:
        per_pair.append({
            "id": p["id"], "package": p["package"], "prev": p["prev"], "next": p["next"],
            "split": p["split"], "buckets": p["buckets"].split(","), "upgrade": p["upgrade"], "tier": p["tier"],
            "label": p["label_a"],
            "verdicts": {path: {prof: pair_verdict(results[p["id"]][path], path, prof) for prof in ("balanced", "strict")} for path in ("lockdiff", "diff")},
            **results[p["id"]],
        })
    doc = {
        "schema_version": 1,
        "protocol": "docs/research/EVALUATION_PROTOCOL.md",
        "protocol_version": sp.PROTOCOL,
        "amendments": [1],
        "manifest": {
            "path": "bench/pairs/pairs.tsv",
            "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "pairs": len(pairs),
            "frozen_in_commit": args.freeze_commit,
        },
        "douse": {
            "version": version,
            "built_from_commit": args.built_from,
            "analyzer_version": analyzer,
            "binary_sha256": hashlib.sha256(douse.read_bytes()).hexdigest(),
        },
        "paths": {
            "lockdiff": {
                "role": "primary",
                "commands": lock_commands,
                "osv": "disabled (api.osv.dev is not reachable from the environment that ran this)",
                "notes": "One lockfile entry per package, built from the frozen manifest; tarballs fetched from the public registry and verified by douse against the sha512 integrity.",
            },
            "diff": {
                "role": "secondary",
                "commands": ["douse diff prev.tgz next.tgz --profile balanced --json", "douse diff prev.tgz next.tgz --profile strict --json"],
                "osv": "not used by this command",
                "notes": "Tarballs downloaded by this script, verified against the frozen sha512 integrity and deleted after use.",
            },
        },
        "runner": {
            "where": args.where,
            "os": f"{platform.system().lower()}/{platform.machine()}",
            "num_cpu": os.cpu_count(),
            "started_utc": started,
            "finished_utc": finished,
        },
        "verdict_rule": "QUARANTINE without an operational error is a false quarantine; ALLOW_WARN is warned; ALLOW_FAST_LANE or ALLOW_APPROVED is allowed; an operational error or a failed command is inconclusive (protocol section 7).",
        "intervals": "Wilson score at 95% (z = 1.959964); exact Clopper-Pearson at 95% alongside. Rates use conclusive pairs as the denominator; fail_closed counts inconclusive pairs as quarantines over all pairs.",
        "pairs": per_pair,
        "aggregates": aggregates(pairs, results),
    }
    out = REPO / "bench" / "results" / f"analyzer{analyzer}_labeled_pairs.json"
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    for path in ("lockdiff", "diff"):
        for prof in ("balanced", "strict"):
            a = doc["aggregates"][path][prof]
            for g in ("all", "held-out", "held-out/random", "calibration"):
                t = a[g]
                print(f"{path:8} {prof:8} {g:16} n={t['pairs']:3} fq={t['false_quarantine']:3} warn={t['warned']:3} allow={t['allowed']:3} inc={t['inconclusive']:3} wilson={t['false_quarantine_wilson95']}")


if __name__ == "__main__":
    main()
