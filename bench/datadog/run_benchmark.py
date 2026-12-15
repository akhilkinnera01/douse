#!/usr/bin/env python3
"""Stage B (Air-Gapped Evaluator): runs douse and GuardDog 3.2.0 statically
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
        rule_errors = []
        status = "ok"
        try:
            doc = json.loads(out)
            findings = int(doc.get("issues", 0))
            for rule_name, items in (doc.get("results") or {}).items():
                if items:
                    rules.append(rule_name)
            for rule_name, err_msg in (doc.get("errors") or {}).items():
                if err_msg:
                    rule_errors.append(rule_name)
        except Exception:
            # Never count unparseable output or tool crashes as malware detections.
            status = "error"
            rules = []
            rule_errors = [f"scan_error_rc_{rc}"]
        return {
            "status": status,
            "detected": status == "ok" and findings > 0,
            "threat_detected": status == "ok" and any(r.startswith("threat-") for r in rules),
            "rules": sorted(rules),
            "rule_errors": sorted(rule_errors),
            "ms": ms,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def douse_diff(prev_tgz, next_tgz, profile: str):
    rc, out, err, ms = run_cmd(
        ["/usr/local/bin/douse", "diff", str(prev_tgz), str(next_tgz), "--profile", profile, "--json"]
    )
    if rc != 0:
        err_msg = err.strip()[:160]
        lower_err = err_msg.lower()
        is_resource_refusal = any(
            k in lower_err for k in ("limit exceeded", "exceeds", "budget", "too large", "max-inflight-mb")
        )
        outcome = "resource_refusal" if is_resource_refusal else "error"
        # Never count archive/budget refusals or CLI errors as QUARANTINE detections.
        return {
            "outcome": outcome,
            "quarantined": False,
            "warned": False,
            "fast_laned": False,
            "info": [outcome.upper(), err_msg],
            "ms": ms,
        }
    try:
        doc = json.loads(out)
    except Exception as exc:
        return {
            "outcome": "error",
            "quarantined": False,
            "warned": False,
            "fast_laned": False,
            "info": ["PARSE_ERROR", str(exc)[:160]],
            "ms": ms,
        }
    dec = doc.get("decision", "")
    reason = doc.get("reason", "")[:160]
    outcome_map = {
        "QUARANTINE": "quarantine",
        "ALLOW_WARN": "warn",
        "ALLOW_FAST_LANE": "fast_lane",
        "ALLOW_APPROVED": "approved",
    }
    outcome = outcome_map.get(dec, "error")
    return {
        "outcome": outcome,
        "quarantined": outcome == "quarantine",
        "warned": outcome == "warn",
        "fast_laned": outcome == "fast_lane",
        "info": [dec, reason],
        "ms": ms,
    }


def outcome_breakdown(rows, field: str):
    counts = {
        "quarantine": 0,
        "warn": 0,
        "fast_lane": 0,
        "approved": 0,
        "resource_refusal": 0,
        "error": 0,
    }
    for r in rows:
        k = r.get(field, "error")
        counts[k] = counts.get(k, 0) + 1
    return counts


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
    rc_v, out_v, _, _ = run_cmd(["/usr/local/bin/douse", "version"])
    douse_version = out_v.strip() if rc_v == 0 else "unknown"
    rc_g, out_g, _, _ = run_cmd(["guarddog", "--version"])
    guarddog_version = out_g.strip() if rc_g == 0 else "3.2.0"

    # Create empty baseline tarball in /tmp for brand-new / stateless comparisons.
    with tarfile.open("/tmp/empty_prev.tgz", "w:gz") as tf:
        pj = b'{"name":"baseline-empty","version":"0.0.0"}\n'
        ti = tarfile.TarInfo("package/package.json")
        ti.size = len(pj)
        tf.addfile(ti, io.BytesIO(pj))

    print(f"[Stage B] Running air-gapped benchmark ({douse_version} vs {guarddog_version})...", flush=True)

    # 1. Benign pairs (N=20): both Delta-Aware (prev -> next) AND Symmetric Single-Version (empty -> next)
    benign_dirs = [d for d in sorted(BENIGN.iterdir()) if d.is_dir()]

    def eval_benign(pdir: pathlib.Path):
        meta = json.loads((pdir / "meta.json").read_text(encoding="utf-8"))
        prev_tgz, next_tgz = pdir / "prev.tgz", pdir / "next.tgz"
        cg_bal = douse_diff(prev_tgz, next_tgz, "balanced")
        cg_str = douse_diff(prev_tgz, next_tgz, "strict")
        cg_sv_bal = douse_diff("/tmp/empty_prev.tgz", next_tgz, "balanced")
        cg_sv_str = douse_diff("/tmp/empty_prev.tgz", next_tgz, "strict")
        gd = guarddog_scan_tgz(next_tgz)
        return {
            "pkg": meta["pkg"],
            "prev": meta["prev"],
            "next": meta["next"],
            "douse_balanced_outcome": cg_bal["outcome"],
            "douse_balanced_fp": cg_bal["quarantined"],
            "douse_balanced_info": cg_bal["info"],
            "douse_balanced_ms": round(cg_bal["ms"], 2),
            "douse_strict_outcome": cg_str["outcome"],
            "douse_strict_fp": cg_str["quarantined"],
            "douse_strict_info": cg_str["info"],
            "douse_strict_ms": round(cg_str["ms"], 2),
            "douse_single_version_balanced_outcome": cg_sv_bal["outcome"],
            "douse_single_version_balanced_fp": cg_sv_bal["quarantined"],
            "douse_single_version_balanced_ms": round(cg_sv_bal["ms"], 2),
            "douse_single_version_strict_outcome": cg_sv_str["outcome"],
            "douse_single_version_strict_fp": cg_sv_str["quarantined"],
            "douse_single_version_strict_ms": round(cg_sv_str["ms"], 2),
            "douse_ms": round(cg_bal["ms"], 2),
            "guarddog_status": gd["status"],
            "guarddog_fp": gd["detected"],
            "guarddog_threat_fp": gd["threat_detected"],
            "guarddog_ms": round(gd["ms"], 2),
            "guarddog_rules": gd["rules"],
            "guarddog_rule_errors": gd["rule_errors"],
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        benign_res = list(ex.map(eval_benign, benign_dirs))
    print(f"  Completed benign evaluation: {len(benign_res)} pairs", flush=True)

    # 2. Datadog Malware (N=100)
    mal_tgzs = sorted(MALICIOUS.glob("*.tgz"))

    def eval_mal(tgz: pathlib.Path):
        meta = json.loads(tgz.with_suffix(".meta.json").read_text(encoding="utf-8"))
        cg_bal = douse_diff("/tmp/empty_prev.tgz", tgz, "balanced")
        cg_str = douse_diff("/tmp/empty_prev.tgz", tgz, "strict")
        gd = guarddog_scan_tgz(tgz)
        return {
            "sample": tgz.stem,
            "source": meta["source_path"],
            "douse_balanced_outcome": cg_bal["outcome"],
            "douse_balanced_det": cg_bal["quarantined"],
            "douse_balanced_info": cg_bal["info"],
            "douse_balanced_ms": round(cg_bal["ms"], 2),
            "douse_strict_outcome": cg_str["outcome"],
            "douse_strict_det": cg_str["quarantined"],
            "douse_strict_info": cg_str["info"],
            "douse_strict_ms": round(cg_str["ms"], 2),
            "douse_ms": round(cg_bal["ms"], 2),
            "guarddog_status": gd["status"],
            "guarddog_det": gd["detected"],
            "guarddog_threat_det": gd["threat_detected"],
            "guarddog_ms": round(gd["ms"], 2),
            "guarddog_rules": gd["rules"],
            "guarddog_rule_errors": gd["rule_errors"],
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
        cg_bal = douse_diff(prev_tgz, next_tgz, "balanced")
        cg_str = douse_diff(prev_tgz, next_tgz, "strict")
        gd = guarddog_scan_tgz(next_tgz)
        return {
            "id": meta["id"],
            "desc": meta["desc"],
            "douse_balanced_outcome": cg_bal["outcome"],
            "douse_balanced_det": cg_bal["quarantined"],
            "douse_strict_outcome": cg_str["outcome"],
            "douse_strict_det": cg_str["quarantined"],
            "douse_info": cg_str["info"],
            "douse_ms": round(cg_bal["ms"], 2),
            "guarddog_status": gd["status"],
            "guarddog_all_det": gd["detected"],
            "guarddog_threat_det": gd["threat_detected"],
            "guarddog_rules": gd["rules"],
            "guarddog_rule_errors": gd["rule_errors"],
            "guarddog_ms": round(gd["ms"], 2),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        rt_res = list(ex.map(eval_rt, rt_dirs))
    print(f"  Completed author-authored red-team regression evaluation: {len(rt_res)} vectors", flush=True)

    lock = json.loads((CORPUS / "corpus_lock.json").read_text(encoding="utf-8"))
    nb, nm, nrt = len(benign_res), len(mal_res), len(rt_res)

    def rate_block(count: int, total: int, lats: list[float]) -> dict:
        cp_lo, cp_hi = clopper_pearson_ci(count, total)
        w_lo, w_hi = wilson_ci(count, total)
        return {
            "count": count,
            "total": total,
            "rate_pct": round(100.0 * count / total, 2) if total else 0.0,
            "cp95": [cp_lo, cp_hi],
            "wilson95": [w_lo, w_hi],
            "p50_ms": round(percentile(lats, 50), 1),
            "p95_ms": round(percentile(lats, 95), 1),
            "p99_ms": round(percentile(lats, 99), 1),
        }

    gd_lats = [r["guarddog_ms"] for r in benign_res + mal_res]
    gd_mal_lats = [r["guarddog_ms"] for r in mal_res]
    cg_mal_bal_lats = [r["douse_balanced_ms"] for r in mal_res]
    cg_mal_str_lats = [r["douse_strict_ms"] for r in mal_res]
    cg_ben_bal_lats = [r["douse_balanced_ms"] for r in benign_res]
    cg_ben_str_lats = [r["douse_strict_ms"] for r in benign_res]
    cg_sv_bal_lats = [r["douse_single_version_balanced_ms"] for r in benign_res] + cg_mal_bal_lats
    cg_sv_str_lats = [r["douse_single_version_strict_ms"] for r in benign_res] + cg_mal_str_lats

    summary = {
        "versions": {
            "douse": douse_version,
            "guarddog": guarddog_version,
            "datadog_commit": lock.get("datadog_commit", ""),
        },
        "dataset_sizes": {
            "benign_pairs": nb,
            "datadog_malware": nm,
            "author_redteam_vectors": nrt,
        },
        "corpus_lock": lock,
        "outcome_breakdowns": {
            "note": "Explicit separation of QUARANTINE, ALLOW_WARN, ALLOW_FAST_LANE, resource refusals, and tool errors (refusals/errors never count as detections).",
            "benign_upgrade_balanced": outcome_breakdown(benign_res, "douse_balanced_outcome"),
            "benign_upgrade_strict": outcome_breakdown(benign_res, "douse_strict_outcome"),
            "benign_single_version_balanced": outcome_breakdown(benign_res, "douse_single_version_balanced_outcome"),
            "benign_single_version_strict": outcome_breakdown(benign_res, "douse_single_version_strict_outcome"),
            "datadog_malware_balanced": outcome_breakdown(mal_res, "douse_balanced_outcome"),
            "datadog_malware_strict": outcome_breakdown(mal_res, "douse_strict_outcome"),
            "author_redteam_balanced": outcome_breakdown(rt_res, "douse_balanced_outcome"),
            "author_redteam_strict": outcome_breakdown(rt_res, "douse_strict_outcome"),
            "guarddog_errors": {
                "benign": sum(1 for r in benign_res if r["guarddog_status"] != "ok"),
                "datadog_malware": sum(1 for r in mal_res if r["guarddog_status"] != "ok"),
                "author_redteam": sum(1 for r in rt_res if r["guarddog_status"] != "ok"),
            },
        },
        "separate_measurements": {
            "note": "Standalone malware recall (empty predecessor, N=100) and differential benign upgrade quarantines (real v_prev->v_next, N=20) are reported strictly separately and never combined into an asymmetric precision or F1 score.",
            "standalone_malware_recall": {
                "douse_balanced": rate_block(sum(1 for r in mal_res if r["douse_balanced_det"]), nm, cg_mal_bal_lats),
                "douse_strict": rate_block(sum(1 for r in mal_res if r["douse_strict_det"]), nm, cg_mal_str_lats),
                "guarddog_all_rules": rate_block(sum(1 for r in mal_res if r["guarddog_det"]), nm, gd_mal_lats),
                "guarddog_threat_only": rate_block(sum(1 for r in mal_res if r["guarddog_threat_det"]), nm, gd_mal_lats),
            },
            "differential_benign_upgrade_quarantines": {
                "douse_balanced": rate_block(sum(1 for r in benign_res if r["douse_balanced_fp"]), nb, cg_ben_bal_lats),
                "douse_strict": rate_block(sum(1 for r in benign_res if r["douse_strict_fp"]), nb, cg_ben_str_lats),
            },
        },
        "symmetric_single_version_baseline": {
            "note": "Strict apples-to-apples single-version comparison (no predecessor history for either tool) on the exact same N=20 benign + N=100 malware tarballs, with separate per-mode timings.",
            "douse_single_version_balanced": metrics_block(
                sum(1 for r in benign_res if r["douse_single_version_balanced_fp"]), nb,
                sum(1 for r in mal_res if r["douse_balanced_det"]), nm, cg_sv_bal_lats,
            ),
            "douse_single_version_strict": metrics_block(
                sum(1 for r in benign_res if r["douse_single_version_strict_fp"]), nb,
                sum(1 for r in mal_res if r["douse_strict_det"]), nm, cg_sv_str_lats,
            ),
            "guarddog_all_rules": metrics_block(
                sum(1 for r in benign_res if r["guarddog_fp"]), nb,
                sum(1 for r in mal_res if r["guarddog_det"]), nm, gd_lats,
            ),
            "guarddog_threat_only": metrics_block(
                sum(1 for r in benign_res if r["guarddog_threat_fp"]), nb,
                sum(1 for r in mal_res if r["guarddog_threat_det"]), nm, gd_lats,
            ),
        },
        "author_redteam_regression_suite": {
            "note": "Author-authored evasion regression vectors (not an independent external benchmark).",
            "douse_balanced_detected": sum(1 for r in rt_res if r["douse_balanced_det"]),
            "douse_strict_detected": sum(1 for r in rt_res if r["douse_strict_det"]),
            "guarddog_all_detected": sum(1 for r in rt_res if r["guarddog_all_det"]),
            "guarddog_threat_detected": sum(1 for r in rt_res if r["guarddog_threat_det"]),
            "total": nrt,
        },
        "benign_details": benign_res,
        "malware_details": mal_res,
        "false_negatives_datadog": {
            "douse_balanced": [
                {"sample": r["sample"], "source": r["source"], "info": r["douse_balanced_info"], "gd_rules": r["guarddog_rules"]}
                for r in mal_res if not r["douse_balanced_det"]
            ],
            "douse_strict": [
                {"sample": r["sample"], "source": r["source"], "info": r["douse_strict_info"], "gd_rules": r["guarddog_rules"]}
                for r in mal_res if not r["douse_strict_det"]
            ],
            "guarddog_threat_only_missed_count": sum(1 for r in mal_res if not r["guarddog_threat_det"]),
            "guarddog_all_missed_count": sum(1 for r in mal_res if not r["guarddog_det"]),
        },
        "redteam_breakdown": rt_res,
    }

    print("===DOUSE_DATADOG_BENCH_START===")
    print(json.dumps(summary, indent=2))
    print("===DOUSE_DATADOG_BENCH_END===")


if __name__ == "__main__":
    main()
