#!/usr/bin/env python3
"""Stage B (Air-Gapped Evaluator): runs capgate and GuardDog 3.2.0 statically
against the sealed read-only /corpus mount with --network=none --read-only
--cap-drop=ALL and outputs structured JSON metrics with both exact
Clopper-Pearson and Wilson 95% confidence intervals.
"""
import concurrent.futures
import io
import json
import math
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import time

CORPUS = pathlib.Path("/corpus")
BENIGN = CORPUS / "benign"
MALICIOUS = CORPUS / "malicious"
REDTEAM = CORPUS / "redteam"


def run_cmd(cmd, timeout=90):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    ms = (time.perf_counter() - t0) * 1000.0
    return p.returncode, p.stdout, p.stderr, ms


def wilson_ci(k: int, n: int, z: float = 1.959963984540054):
    if n == 0:
        return [0.0, 0.0]
    phat = k / n
    denom = 1.0 + (z * z) / n
    center = (phat + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) + (z * z) / (4.0 * n)) / n)) / denom
    return [round(max(0.0, (center - half) * 100.0), 2), round(min(100.0, (center + half) * 100.0), 2)]


def _betacf(x: float, a: float, b: float) -> float:
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    d = 1e-300 if abs(d) < 1e-300 else d
    d = 1.0 / d
    h = d
    for m in range(1, 201):
        m2 = 2.0 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = 1e-300 if abs(d) < 1e-300 else d
        c = 1.0 + aa / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1e-300 if abs(d) < 1e-300 else d
        c = 1.0 + aa / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 3e-12:
            break
    return h


def _reg_inc_beta(x: float, a: float, b: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(x, a, b) / a
    return 1.0 - bt * _betacf(1.0 - x, b, a) / b


def _inv_reg_beta(p: float, a: float, b: float) -> float:
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if _reg_inc_beta(mid, a, b) < p:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def clopper_pearson_ci(k: int, n: int):
    if n == 0:
        return [0.0, 0.0]
    lo = 0.0 if k == 0 else _inv_reg_beta(0.025, float(k), float(n - k + 1))
    hi = 1.0 if k == n else _inv_reg_beta(0.975, float(k + 1), float(n - k))
    return [round(lo * 100.0, 2), round(hi * 100.0, 2)]


def percentile(vals, pct: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, int(round((pct / 100.0) * (len(s) - 1))))
    return round(s[idx], 1)


def guarddog_scan_tgz(tgz_path: pathlib.Path):
    tmp_dir = tempfile.mkdtemp(prefix="gd-", dir="/tmp")
    try:
        with tarfile.open(tgz_path, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                clean = pathlib.PurePosixPath(m.name)
                if clean.is_absolute() or ".." in clean.parts:
                    continue
                target = pathlib.Path(tmp_dir) / pathlib.Path(*clean.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(m)
                if src:
                    target.write_bytes(src.read())
        pkg_root = pathlib.Path(tmp_dir) / "package"
        scan_target = str(pkg_root if pkg_root.exists() else tmp_dir)
        rc, out, err, ms = run_cmd(["guarddog", "npm", "scan", scan_target, "--output-format", "json"], timeout=90)
        findings = 0
        rules = []
        try:
            doc = json.loads(out)
            findings = int(doc.get("issues", 0))
            for rule_name, items in (doc.get("results") or {}).items():
                if items:
                    rules.append(rule_name)
        except Exception:
            if rc != 0:
                findings = 1
                rules = ["scan_error"]
        return findings > 0, sorted(rules), ms
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def capgate_diff(prev_tgz, next_tgz, profile: str):
    rc, out, err, ms = run_cmd(
        ["/usr/local/bin/capgate", "diff", str(prev_tgz), str(next_tgz), "--profile", profile, "--json"]
    )
    if rc != 0:
        return True, ["REJECTED_ARCHIVE:" + err.strip()[:140]], ms
    doc = json.loads(out)
    dec = doc.get("decision", "")
    return dec == "QUARANTINE", [dec, doc.get("reason", "")[:160]], ms


def metrics_block(fp: int, nb: int, tp: int, nm: int, lats):
    prec = (100.0 * tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    rec = (100.0 * tp / nm) if nm > 0 else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = (100.0 * fp / nb) if nb > 0 else 0.0
    return {
        "benign_fp": fp,
        "benign_n": nb,
        "fpr_pct": round(fpr, 2),
        "fpr_cp95": clopper_pearson_ci(fp, nb),
        "fpr_wilson95": wilson_ci(fp, nb),
        "malicious_tp": tp,
        "malicious_n": nm,
        "recall_pct": round(rec, 2),
        "recall_cp95": clopper_pearson_ci(tp, nm),
        "recall_wilson95": wilson_ci(tp, nm),
        "precision_pct": round(prec, 2),
        "f1_pct": round(f1, 2),
        "p50_ms": percentile(lats, 50),
        "p95_ms": percentile(lats, 95),
        "p99_ms": percentile(lats, 99),
    }


def main():
    rc_v, out_v, _, _ = run_cmd(["/usr/local/bin/capgate", "version"])
    capgate_version = out_v.strip() if rc_v == 0 else "unknown"
    rc_g, out_g, _, _ = run_cmd(["guarddog", "--version"])
    guarddog_version = out_g.strip() if rc_g == 0 else "3.2.0"

    # Create empty baseline tarball in /tmp for brand-new / stateless comparisons.
    with tarfile.open("/tmp/empty_prev.tgz", "w:gz") as tf:
        pj = b'{"name":"baseline-empty","version":"0.0.0"}\n'
        ti = tarfile.TarInfo("package/package.json")
        ti.size = len(pj)
        tf.addfile(ti, io.BytesIO(pj))

    print(f"[Stage B] Running air-gapped benchmark ({capgate_version} vs {guarddog_version})...", flush=True)

    # 1. Benign pairs (N=20) — both Delta-Aware (prev -> next) AND Symmetric Single-Version (empty -> next)
    benign_dirs = [d for d in sorted(BENIGN.iterdir()) if d.is_dir()]

    def eval_benign(pdir: pathlib.Path):
        meta = json.loads((pdir / "meta.json").read_text(encoding="utf-8"))
        prev_tgz, next_tgz = pdir / "prev.tgz", pdir / "next.tgz"
        cg_bal_fp, cg_bal_info, cg_bal_ms = capgate_diff(prev_tgz, next_tgz, "balanced")
        cg_str_fp, cg_str_info, cg_str_ms = capgate_diff(prev_tgz, next_tgz, "strict")
        cg_sv_bal_fp, cg_sv_bal_info, _ = capgate_diff("/tmp/empty_prev.tgz", next_tgz, "balanced")
        cg_sv_str_fp, cg_sv_str_info, _ = capgate_diff("/tmp/empty_prev.tgz", next_tgz, "strict")
        gd_fp, gd_rules, gd_ms = guarddog_scan_tgz(next_tgz)
        return {
            "pkg": meta["pkg"],
            "prev": meta["prev"],
            "next": meta["next"],
            "capgate_balanced_fp": cg_bal_fp,
            "capgate_balanced_info": cg_bal_info,
            "capgate_strict_fp": cg_str_fp,
            "capgate_strict_info": cg_str_info,
            "capgate_single_version_balanced_fp": cg_sv_bal_fp,
            "capgate_single_version_strict_fp": cg_sv_str_fp,
            "capgate_ms": round(cg_bal_ms, 2),
            "guarddog_fp": gd_fp,
            "guarddog_threat_fp": any(r.startswith("threat-") for r in gd_rules),
            "guarddog_ms": round(gd_ms, 2),
            "guarddog_rules": gd_rules,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        benign_res = list(ex.map(eval_benign, benign_dirs))
    print(f"  Completed benign evaluation: {len(benign_res)} pairs", flush=True)

    # 2. Datadog Malware (N=100)
    mal_tgzs = sorted(MALICIOUS.glob("*.tgz"))

    def eval_mal(tgz: pathlib.Path):
        meta = json.loads(tgz.with_suffix(".meta.json").read_text(encoding="utf-8"))
        cg_bal_det, cg_bal_info, cg_bal_ms = capgate_diff("/tmp/empty_prev.tgz", tgz, "balanced")
        cg_str_det, cg_str_info, cg_str_ms = capgate_diff("/tmp/empty_prev.tgz", tgz, "strict")
        gd_det, gd_rules, gd_ms = guarddog_scan_tgz(tgz)
        return {
            "sample": tgz.stem,
            "source": meta["source_path"],
            "capgate_balanced_det": cg_bal_det,
            "capgate_balanced_info": cg_bal_info,
            "capgate_strict_det": cg_str_det,
            "capgate_strict_info": cg_str_info,
            "capgate_ms": round(cg_bal_ms, 2),
            "guarddog_det": gd_det,
            "guarddog_threat_det": any(r.startswith("threat-") for r in gd_rules),
            "guarddog_ms": round(gd_ms, 2),
            "guarddog_rules": gd_rules,
        }

    mal_res = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        for i, r in enumerate(ex.map(eval_mal, mal_tgzs), 1):
            mal_res.append(r)
            if i % 25 == 0 or i == len(mal_tgzs):
                print(f"  Completed malware evaluation: {i}/{len(mal_tgzs)}", flush=True)

    # 3. Author-Authored Red-Team Evasion Regression Matrix (N=22)
    rt_dirs = [d for d in sorted(REDTEAM.iterdir()) if d.is_dir()]

    def eval_rt(vdir: pathlib.Path):
        meta = json.loads((vdir / "meta.json").read_text(encoding="utf-8"))
        prev_tgz, next_tgz = vdir / "prev.tgz", vdir / "next.tgz"
        cg_bal_det, cg_bal_info, cg_bal_ms = capgate_diff(prev_tgz, next_tgz, "balanced")
        cg_str_det, cg_str_info, cg_str_ms = capgate_diff(prev_tgz, next_tgz, "strict")
        gd_det, gd_rules, gd_ms = guarddog_scan_tgz(next_tgz)
        return {
            "id": meta["id"],
            "desc": meta["desc"],
            "capgate_balanced_det": cg_bal_det,
            "capgate_strict_det": cg_str_det,
            "capgate_info": cg_str_info,
            "capgate_ms": round(cg_bal_ms, 2),
            "guarddog_all_det": gd_det,
            "guarddog_threat_det": any(r.startswith("threat-") for r in gd_rules),
            "guarddog_rules": gd_rules,
            "guarddog_ms": round(gd_ms, 2),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        rt_res = list(ex.map(eval_rt, rt_dirs))
    print(f"  Completed author-authored red-team regression evaluation: {len(rt_res)} vectors", flush=True)

    lock = json.loads((CORPUS / "corpus_lock.json").read_text(encoding="utf-8"))
    nb, nm, nrt = len(benign_res), len(mal_res), len(rt_res)
    cg_lats = [r["capgate_ms"] for r in benign_res + mal_res]
    gd_lats = [r["guarddog_ms"] for r in benign_res + mal_res]

    summary = {
        "versions": {
            "capgate": capgate_version,
            "guarddog": guarddog_version,
            "datadog_commit": lock.get("datadog_commit", ""),
        },
        "dataset_sizes": {
            "benign_pairs": nb,
            "datadog_malware": nm,
            "author_redteam_vectors": nrt,
        },
        "primary_delta_vs_stateless": {
            "note": "capgate evaluates benign packages as v_prev->v_next deltas (its production mode); GuardDog 3.2.0 is a stateless single-version scanner evaluating v_next only.",
            "guarddog_all_rules": metrics_block(
                sum(1 for r in benign_res if r["guarddog_fp"]), nb,
                sum(1 for r in mal_res if r["guarddog_det"]), nm, gd_lats,
            ),
            "guarddog_threat_only": metrics_block(
                sum(1 for r in benign_res if r["guarddog_threat_fp"]), nb,
                sum(1 for r in mal_res if r["guarddog_threat_det"]), nm, gd_lats,
            ),
            "capgate_delta_balanced": metrics_block(
                sum(1 for r in benign_res if r["capgate_balanced_fp"]), nb,
                sum(1 for r in mal_res if r["capgate_balanced_det"]), nm, cg_lats,
            ),
            "capgate_delta_strict": metrics_block(
                sum(1 for r in benign_res if r["capgate_strict_fp"]), nb,
                sum(1 for r in mal_res if r["capgate_strict_det"]), nm, cg_lats,
            ),
        },
        "symmetric_single_version_baseline": {
            "note": "Strict apples-to-apples single-version comparison (no predecessor history for either tool) on the exact same N=20 benign + N=100 malware tarballs.",
            "capgate_single_version_balanced": metrics_block(
                sum(1 for r in benign_res if r["capgate_single_version_balanced_fp"]), nb,
                sum(1 for r in mal_res if r["capgate_balanced_det"]), nm, cg_lats,
            ),
            "capgate_single_version_strict": metrics_block(
                sum(1 for r in benign_res if r["capgate_single_version_strict_fp"]), nb,
                sum(1 for r in mal_res if r["capgate_strict_det"]), nm, cg_lats,
            ),
        },
        "author_redteam_regression_suite": {
            "note": "Author-authored evasion regression vectors (not an independent external benchmark).",
            "capgate_balanced_detected": sum(1 for r in rt_res if r["capgate_balanced_det"]),
            "capgate_strict_detected": sum(1 for r in rt_res if r["capgate_strict_det"]),
            "guarddog_all_detected": sum(1 for r in rt_res if r["guarddog_all_det"]),
            "guarddog_threat_detected": sum(1 for r in rt_res if r["guarddog_threat_det"]),
            "total": nrt,
        },
        "benign_details": benign_res,
        "false_negatives_datadog": {
            "capgate_balanced": [
                {"sample": r["sample"], "source": r["source"], "info": r["capgate_balanced_info"], "gd_rules": r["guarddog_rules"]}
                for r in mal_res if not r["capgate_balanced_det"]
            ],
            "capgate_strict": [
                {"sample": r["sample"], "source": r["source"], "info": r["capgate_strict_info"], "gd_rules": r["guarddog_rules"]}
                for r in mal_res if not r["capgate_strict_det"]
            ],
            "guarddog_threat_only_missed_count": sum(1 for r in mal_res if not r["guarddog_threat_det"]),
            "guarddog_all_missed_count": sum(1 for r in mal_res if not r["guarddog_det"]),
        },
        "redteam_breakdown": rt_res,
    }

    print("===CAPGATE_DATADOG_BENCH_START===")
    print(json.dumps(summary, indent=2))
    print("===CAPGATE_DATADOG_BENCH_END===")


if __name__ == "__main__":
    main()
