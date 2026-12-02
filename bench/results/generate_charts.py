#!/usr/bin/env python3
"""
Deterministic SVG chart generator for Douse Analyzer 21 benchmarks.
Reads raw JSON artifacts from bench/results/ and writes brand-styled SVG charts
to assets/charts/ matching assets/BRAND.md palette tokens.
"""
import json
import os
from pathlib import Path
from xml.sax.saxutils import escape as xe

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "bench" / "results"
CHARTS = ROOT / "assets" / "charts"
CHARTS.mkdir(parents=True, exist_ok=True)

# Brand tokens (assets/BRAND.md)
BG = "#111111"
SURFACE = "#161619"
BORDER = "#27272A"
GRID = "#222227"
TEXT = "#F4F4F5"
SLATE = "#94A3B8"
MUTED = "#64748B"
MINT = "#5EEAD4"
MINT_DARK = "#1E4D47"
EMBER = "#FF694D"
EMBER_DARK = "#4A1F18"
AMBER = "#FBBF24"

FONT_SANS = "Segoe UI, -apple-system, BlinkMacSystemFont, Helvetica Neue, Arial, sans-serif"
FONT_MONO = "Consolas, ui-monospace, SFMono-Regular, Menlo, monospace"

META_FOOTER = "douse v1.2.0 · Analyzer 21 · Go 1.26.11 · Linux x86_64 · Raw data: bench/results/"


def svg_header(w, h, title, subtitle):
    et, es = xe(title), xe(subtitle)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" fill="none" role="img" aria-label="{et}">
  <rect width="{w}" height="{h}" rx="12" fill="{BG}"/>
  <rect x="0.75" y="0.75" width="{w - 1.5}" height="{h - 1.5}" rx="11.25" stroke="{BORDER}" stroke-width="1.5"/>
  <!-- Top brand accent hairline -->
  <rect x="0" y="0" width="{w}" height="3" rx="1.5" fill="{MINT}" opacity="0.85"/>
  <text x="32" y="42" fill="{TEXT}" font-family="{FONT_SANS}" font-size="21" font-weight="700" letter-spacing="-0.4">{et}</text>
  <text x="32" y="65" fill="{SLATE}" font-family="{FONT_SANS}" font-size="13">{es}</text>
'''


def svg_footer(w, h, extra=""):
    text = xe(f"{META_FOOTER}{(' · ' + extra) if extra else ''}")
    return f'''  <line x1="32" y1="{h - 38}" x2="{w - 32}" y2="{h - 38}" stroke="{BORDER}" stroke-width="1"/>
  <text x="32" y="{h - 16}" fill="{MUTED}" font-family="{FONT_MONO}" font-size="11">{text}</text>
</svg>
'''


def build_detection_chart():
    dd = json.load(open(RESULTS / "analyzer21_datadog_eval.json", encoding="utf-8"))
    p = dd["primary_delta_vs_stateless"]
    s = dd["symmetric_single_version_baseline"]
    rt = dd["author_redteam_regression_suite"]

    w, h = 1040, 560
    parts = [svg_header(
        w, h,
        "Detection Effectiveness & Differential FPR (Analyzer 21)",
        "Air-gapped Datadog npm malware (N=100, pinned 72c723be5470) & real benign upgrades (N=20) — 95% Clopper-Pearson intervals"
    )]

    # Left panel: Real Datadog Malware Recall (N=100)
    px, py, pw, ph = 32, 92, 476, 396
    parts.append(f'  <rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="8" fill="{SURFACE}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{px + 20}" y="{py + 28}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="14" font-weight="700">1. External Datadog Malware Recall (N = 100)</text>')
    parts.append(f'  <text x="{px + 20}" y="{py + 46}" fill="{SLATE}" font-family="{FONT_SANS}" font-size="11.5">Single-version malware archives; refusals/errors excluded (0 errors)</text>')

    recall_rows = [
        ("Douse strict", p["douse_delta_strict"]["recall_pct"], p["douse_delta_strict"]["recall_cp95"], MINT, "90/100"),
        ("Douse balanced", p["douse_delta_balanced"]["recall_pct"], p["douse_delta_balanced"]["recall_cp95"], MINT, "83/100"),
        ("GuardDog all rules", p["guarddog_all_rules"]["recall_pct"], p["guarddog_all_rules"]["recall_cp95"], SLATE, "78/100"),
        ("GuardDog threat-*", p["guarddog_threat_only"]["recall_pct"], p["guarddog_threat_only"]["recall_cp95"], SLATE, "66/100"),
    ]
    bx0, bar_max = px + 148, 250
    for tick in (0, 25, 50, 75, 100):
        tx = bx0 + (tick / 100.0) * bar_max
        parts.append(f'  <line x1="{tx:.1f}" y1="{py + 62}" x2="{tx:.1f}" y2="{py + 210}" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'  <text x="{tx:.1f}" y="{py + 224}" text-anchor="middle" fill="{MUTED}" font-family="{FONT_MONO}" font-size="10">{tick}%</text>')

    for i, (lbl, val, ci, col, frac) in enumerate(recall_rows):
        y = py + 72 + i * 34
        bw = (val / 100.0) * bar_max
        cilo = bx0 + (ci[0] / 100.0) * bar_max
        cihi = bx0 + (ci[1] / 100.0) * bar_max
        parts.append(f'  <text x="{bx0 - 10}" y="{y + 15}" text-anchor="end" fill="{TEXT}" font-family="{FONT_SANS}" font-size="12">{lbl}</text>')
        parts.append(f'  <rect x="{bx0}" y="{y}" width="{bw:.1f}" height="20" rx="4" fill="{col}" opacity="{0.95 if col == MINT else 0.7}"/>')
        # 95% CP CI whisker
        parts.append(f'  <line x1="{cilo:.1f}" y1="{y + 10}" x2="{cihi:.1f}" y2="{y + 10}" stroke="{TEXT}" stroke-width="1.6"/>')
        parts.append(f'  <line x1="{cilo:.1f}" y1="{y + 6}" x2="{cilo:.1f}" y2="{y + 14}" stroke="{TEXT}" stroke-width="1.6"/>')
        parts.append(f'  <line x1="{cihi:.1f}" y1="{y + 6}" x2="{cihi:.1f}" y2="{y + 14}" stroke="{TEXT}" stroke-width="1.6"/>')
        parts.append(f'  <text x="{bx0 + bar_max + 12}" y="{y + 15}" fill="{TEXT}" font-family="{FONT_MONO}" font-size="12" font-weight="600">{val:.0f}%</text>')

    # Sub-box inside left panel: Synthetic Red-Team & Proxy Replay (Explicitly separated!)
    parts.append(f'  <line x1="{px + 20}" y1="{py + 244}" x2="{px + pw - 20}" y2="{py + 244}" stroke="{BORDER}" stroke-width="1"/>')
    parts.append(f'  <text x="{px + 20}" y="{py + 268}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="13.5" font-weight="700">Separate Synthetic Regression Suites (Author-Authored)</text>')
    parts.append(f'  <text x="{px + 20}" y="{py + 286}" fill="{SLATE}" font-family="{FONT_SANS}" font-size="11.5">Not an independent external benchmark; verifies documented evasion classes</text>')

    syn_rows = [
        ("Red-team vectors (N=22)", f"strict {rt['douse_strict_detected']}/22 · bal {rt['douse_balanced_detected']}/22 · GD {rt['guarddog_all_detected']}/22"),
        ("Proxy replay bal (N=12)", "7/7 incidents · 5/5 benign (0% FP)"),
        ("Proxy replay enf (N=16)", "10/10 incidents · 6/6 benign (0% FP)"),
    ]
    for i, (k, v) in enumerate(syn_rows):
        ry = py + 300 + i * 30
        parts.append(f'  <rect x="{px + 20}" y="{ry}" width="{pw - 40}" height="24" rx="4" fill="#1C1C21"/>')
        parts.append(f'  <text x="{px + 28}" y="{ry + 16}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="11" font-weight="600">{xe(k)}</text>')
        parts.append(f'  <text x="{px + pw - 28}" y="{ry + 16}" text-anchor="end" fill="{MINT}" font-family="{FONT_MONO}" font-size="10.5">{xe(v)}</text>')

    # Right panel: Benign Quarantine Rate (N=20) — Paired Delta vs Symmetric Single-Version
    rx, ry0, rw, rh = 528, 92, 480, 396
    parts.append(f'  <rect x="{rx}" y="{ry0}" width="{rw}" height="{rh}" rx="8" fill="{SURFACE}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{rx + 20}" y="{ry0 + 28}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="14" font-weight="700">2. Real Benign Packages Quarantined (N = 20, Lower Is Better)</text>')
    parts.append(f'  <text x="{rx + 20}" y="{ry0 + 46}" fill="{SLATE}" font-family="{FONT_SANS}" font-size="11.5">Paired release delta (v_prev → v_next) vs. symmetric single-version baseline</text>')

    fpr_rows = [
        ("DELTA (production)", None, None, None, None),
        ("Douse balanced (Δ)", p["douse_delta_balanced"]["fpr_pct"], p["douse_delta_balanced"]["fpr_cp95"], MINT, "0/20"),
        ("Douse strict (Δ)", p["douse_delta_strict"]["fpr_pct"], p["douse_delta_strict"]["fpr_cp95"], MINT, "1/20"),
        ("SINGLE-VERSION (no v_prev)", None, None, None, None),
        ("GuardDog threat-*", p["guarddog_threat_only"]["fpr_pct"], p["guarddog_threat_only"]["fpr_cp95"], SLATE, "5/20"),
        ("Douse balanced (1-ver)", s["douse_single_version_balanced"]["fpr_pct"], s["douse_single_version_balanced"]["fpr_cp95"], EMBER, "13/20"),
        ("GuardDog all rules", p["guarddog_all_rules"]["fpr_pct"], p["guarddog_all_rules"]["fpr_cp95"], SLATE, "17/20"),
        ("Douse strict (1-ver)", s["douse_single_version_strict"]["fpr_pct"], s["douse_single_version_strict"]["fpr_cp95"], EMBER, "19/20"),
    ]
    rbx0, rbar_max = rx + 168, 224
    for tick in (0, 25, 50, 75, 100):
        tx = rbx0 + (tick / 100.0) * rbar_max
        parts.append(f'  <line x1="{tx:.1f}" y1="{ry0 + 68}" x2="{tx:.1f}" y2="{ry0 + 340}" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'  <text x="{tx:.1f}" y="{ry0 + 356}" text-anchor="middle" fill="{MUTED}" font-family="{FONT_MONO}" font-size="10">{tick}%</text>')

    cur_y = ry0 + 70
    for lbl, val, ci, col, frac in fpr_rows:
        if val is None:
            parts.append(f'  <text x="{rx + 20}" y="{cur_y + 12}" fill="{SLATE}" font-family="{FONT_MONO}" font-size="10.5" font-weight="700">{lbl}</text>')
            cur_y += 22
            continue
        bw = max(2.0 if val == 0 else 0, (val / 100.0) * rbar_max)
        cilo = rbx0 + (ci[0] / 100.0) * rbar_max
        cihi = rbx0 + (ci[1] / 100.0) * rbar_max
        parts.append(f'  <text x="{rbx0 - 10}" y="{cur_y + 14}" text-anchor="end" fill="{TEXT}" font-family="{FONT_SANS}" font-size="12">{lbl}</text>')
        parts.append(f'  <rect x="{rbx0}" y="{cur_y}" width="{bw:.1f}" height="19" rx="4" fill="{col}" opacity="0.9"/>')
        parts.append(f'  <line x1="{cilo:.1f}" y1="{cur_y + 9.5}" x2="{cihi:.1f}" y2="{cur_y + 9.5}" stroke="{TEXT}" stroke-width="1.5"/>')
        parts.append(f'  <line x1="{cilo:.1f}" y1="{cur_y + 5.5}" x2="{cilo:.1f}" y2="{cur_y + 13.5}" stroke="{TEXT}" stroke-width="1.5"/>')
        parts.append(f'  <line x1="{cihi:.1f}" y1="{cur_y + 5.5}" x2="{cihi:.1f}" y2="{cur_y + 13.5}" stroke="{TEXT}" stroke-width="1.5"/>')
        parts.append(f'  <text x="{rbx0 + rbar_max + 10}" y="{cur_y + 14}" fill="{TEXT}" font-family="{FONT_MONO}" font-size="11.5">{val:.0f}% ({frac})</text>')
        cur_y += 35

    parts.append(f'  <text x="{rx + 20}" y="{ry0 + 382}" fill="{MINT}" font-family="{FONT_SANS}" font-size="11.5">Takeaway: ΔCap diffing drops balanced benign quarantines from 65% (1-ver) to 0%.</text>')

    parts.append(svg_footer(w, h, "GuardDog 3.2.0 baseline"))
    (CHARTS / "detection_effectiveness.svg").write_text("\n".join(parts), encoding="utf-8")


def build_latency_chart():
    lat = json.load(open(RESULTS / "analyzer21_install_latency.json", encoding="utf-8"))
    w, h = 1040, 490
    parts = [svg_header(
        w, h,
        "Installation Latency: Direct npm vs. Douse Cold & Warm CAS",
        f"Node {lat['environment']['node']} · npm {lat['environment']['npm']} · 5 interleaved runs per mode (empty npm cache each run) · bars show p50, diamonds show p95"
    )]

    # Legend
    leg_y = 94
    items = [("Direct npm (baseline)", SLATE), ("Douse cold CAS", EMBER), ("Douse warm CAS", MINT)]
    lx = 32
    for label, col in items:
        parts.append(f'  <rect x="{lx}" y="{leg_y}" width="14" height="14" rx="3" fill="{col}"/>')
        parts.append(f'  <text x="{lx + 22}" y="{leg_y + 11}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="12.5">{label}</text>')
        lx += 195
    parts.append(f'  <path d="M{lx + 6} {leg_y + 1}L{lx + 12} {leg_y + 7}L{lx + 6} {leg_y + 13}L{lx} {leg_y + 7}Z" fill="{TEXT}"/>')
    parts.append(f'  <text x="{lx + 20}" y="{leg_y + 11}" fill="{SLATE}" font-family="{FONT_SANS}" font-size="12">p95 marker</text>')

    # Chart area (vertical grouped bars, y-axis 0..45s)
    cx, cy, cw, ch = 86, 128, 916, 280
    max_s = 45.0
    for tick in (0, 10, 20, 30, 40):
        ty = cy + ch - (tick / max_s) * ch
        parts.append(f'  <line x1="{cx}" y1="{ty:.1f}" x2="{cx + cw}" y2="{ty:.1f}" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'  <text x="{cx - 12}" y="{ty + 4:.1f}" text-anchor="end" fill="{MUTED}" font-family="{FONT_MONO}" font-size="11">{tick}s</text>')
    parts.append(f'  <line x1="{cx}" y1="{cy + ch}" x2="{cx + cw}" y2="{cy + ch}" stroke="{BORDER}" stroke-width="1.5"/>')

    gw = cw / len(lat["workloads"])
    bar_w = 56
    gap = 16
    for idx, wl in enumerate(lat["workloads"]):
        gx = cx + idx * gw + gw / 2.0
        # Label below
        parts.append(f'  <text x="{gx:.1f}" y="{cy + ch + 22}" text-anchor="middle" fill="{TEXT}" font-family="{FONT_SANS}" font-size="13" font-weight="700">{wl["label"]}</text>')
        parts.append(f'  <text x="{gx:.1f}" y="{cy + ch + 40}" text-anchor="middle" fill="{SLATE}" font-family="{FONT_MONO}" font-size="11">{wl["resolved_package_count"]} resolved pkg(s) · warm p50 {wl["warm_overhead_p50_pct"]:+.1f}% vs npm</text>')

        series = [
            (wl["npm_direct"], SLATE),
            (wl["douse_cold"], EMBER),
            (wl["douse_warm"], MINT),
        ]
        total_bw = 3 * bar_w + 2 * gap
        start_x = gx - total_bw / 2.0
        for si, (st, col) in enumerate(series):
            bx = start_x + si * (bar_w + gap)
            p50_s = st["p50_ms"] / 1000.0
            p95_s = st["p95_ms"] / 1000.0
            bh = (p50_s / max_s) * ch
            by = cy + ch - bh
            p95_y = cy + ch - (p95_s / max_s) * ch

            parts.append(f'  <rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="5" fill="{col}" opacity="0.9"/>')
            mx = bx + bar_w / 2.0
            # Whisker from p50 to p95
            if p95_y < by - 2:
                parts.append(f'  <line x1="{mx:.1f}" y1="{by:.1f}" x2="{mx:.1f}" y2="{p95_y:.1f}" stroke="{TEXT}" stroke-width="1.5" stroke-dasharray="3,2"/>')
            parts.append(f'  <path d="M{mx:.1f} {p95_y - 4.5:.1f}L{mx + 4.5:.1f} {p95_y:.1f}L{mx:.1f} {p95_y + 4.5:.1f}L{mx - 4.5:.1f} {p95_y:.1f}Z" fill="{TEXT}"/>')
            # Place p50 cleanly inside tall bars or just above short bars; label p95 above diamond when separated
            if bh >= 28:
                tcol = BG if col == MINT else TEXT
                parts.append(f'  <text x="{mx:.1f}" y="{by + 18:.1f}" text-anchor="middle" fill="{tcol}" font-family="{FONT_MONO}" font-size="11" font-weight="700">{p50_s:.2f}s</text>')
                if by - p95_y >= 16:
                    parts.append(f'  <text x="{mx:.1f}" y="{p95_y - 9:.1f}" text-anchor="middle" fill="{SLATE}" font-family="{FONT_MONO}" font-size="10">p95 {p95_s:.1f}s</text>')
            else:
                parts.append(f'  <text x="{mx:.1f}" y="{min(by - 8, p95_y - 9):.1f}" text-anchor="middle" fill="{TEXT}" font-family="{FONT_MONO}" font-size="11" font-weight="600">{p50_s:.2f}s</text>')

    parts.append(svg_footer(w, h, "Live npm registry · warm CAS serves local tarballs with live OSV"))
    (CHARTS / "install_latency.svg").write_text("\n".join(parts), encoding="utf-8")


def build_memory_chart():
    mem = json.load(open(RESULTS / "analyzer21_memory_streaming.json", encoding="utf-8"))
    w, h = 1040, 500
    parts = [svg_header(
        w, h,
        "Peak Memory Consumption: Buffered (v1.1.0) vs. Streaming (v1.2.0)",
        "Measured Linux VmHWM Peak RSS & Go Peak HeapAlloc under concurrent 16 MiB tarball + 18.3 MiB packument stress workloads"
    )]

    # Left panel: LockDiff (16 x 16 MiB)
    ld = mem["lockdiff_16x16mib"]
    px, py, pw, ph = 32, 92, 476, 354
    parts.append(f'  <rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="8" fill="{SURFACE}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{px + 20}" y="{py + 28}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="14" font-weight="700">douse lockdiff (16 × 16 MiB tarballs)</text>')
    parts.append(f'  <text x="{px + 20}" y="{py + 46}" fill="{MINT}" font-family="{FONT_MONO}" font-size="11.5">-96.5% Peak RSS · -98.5% Peak Heap · -63.2% wall time</text>')

    ld_rows = [
        ("Peak RSS (v1.1.0 buffered)", ld["before_v1_1_0"]["vm_hwm_mib"], SLATE, 900.0),
        ("Peak RSS (v1.2.0 streaming)", ld["after_v1_2_0_with_limit"]["vm_hwm_mib"], MINT, 900.0),
        ("Peak RSS (v1.2.0, no limit)", ld["after_v1_2_0_no_limit"]["vm_hwm_mib"], MINT, 900.0),
        ("Peak Heap (v1.1.0 buffered)", ld["before_v1_1_0"]["peak_heap_alloc_mib"], EMBER, 900.0),
        ("Peak Heap (v1.2.0 streaming)", ld["after_v1_2_0_with_limit"]["peak_heap_alloc_mib"], MINT, 900.0),
    ]
    bx0, bmax = px + 188, 200
    for i, (lbl, val, col, vmax) in enumerate(ld_rows):
        y = py + 70 + i * 44
        bw = max(4.0, (val / vmax) * bmax)
        parts.append(f'  <text x="{bx0 - 10}" y="{y + 16}" text-anchor="end" fill="{TEXT}" font-family="{FONT_SANS}" font-size="11.5">{lbl}</text>')
        parts.append(f'  <rect x="{bx0}" y="{y}" width="{bw:.1f}" height="24" rx="4" fill="{col}" opacity="0.9"/>')
        parts.append(f'  <text x="{bx0 + bw + 8:.1f}" y="{y + 16}" fill="{TEXT}" font-family="{FONT_MONO}" font-size="11.5" font-weight="600">{val:.1f} MiB</text>')

    parts.append(f'  <line x1="{px + 20}" y1="{py + 298}" x2="{px + pw - 20}" y2="{py + 298}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{px + 20}" y="{py + 320}" fill="{SLATE}" font-family="{FONT_MONO}" font-size="11">TotalAlloc: 2,805.5 → 37.5 MiB (-98.7%) · NumGC: 16 → 10</text>')
    parts.append(f'  <text x="{px + 20}" y="{py + 338}" fill="{SLATE}" font-family="{FONT_MONO}" font-size="11">Wall latency: 807 ms → 297 ms (292 ms without GOMEMLIMIT)</text>')

    # Right panel: Proxy (8 x 16 MiB) + Spill Disk Verification
    pr = mem["proxy_8x16mib"]
    sp = mem["spill_disk_verification"]
    rx, ry0, rw, rh = 528, 92, 480, 354
    parts.append(f'  <rect x="{rx}" y="{ry0}" width="{rw}" height="{rh}" rx="8" fill="{SURFACE}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{rx + 20}" y="{ry0 + 28}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="14" font-weight="700">douse proxy (8 × 16 MiB tarballs + 18 MiB packuments)</text>')
    parts.append(f'  <text x="{rx + 20}" y="{ry0 + 46}" fill="{MINT}" font-family="{FONT_MONO}" font-size="11.5">-48.1% Peak RSS · -76.9% TotalAlloc · -51.4% GC cycles</text>')

    pr_rows = [
        ("Peak RSS (v1.1.0 buffered)", pr["before_v1_1_0"]["vm_hwm_mib"], SLATE, 420.0),
        ("Peak RSS (v1.2.0 streaming)", pr["after_v1_2_0_with_limit"]["vm_hwm_mib"], MINT, 420.0),
        ("Peak Heap (v1.1.0 buffered)", pr["before_v1_1_0"]["peak_heap_alloc_mib"], EMBER, 420.0),
        ("Peak Heap (v1.2.0 streaming)", pr["after_v1_2_0_with_limit"]["peak_heap_alloc_mib"], MINT, 420.0),
    ]
    rbx0, rbmax = rx + 188, 200
    for i, (lbl, val, col, vmax) in enumerate(pr_rows):
        y = ry0 + 70 + i * 44
        bw = max(4.0, (val / vmax) * rbmax)
        parts.append(f'  <text x="{rbx0 - 10}" y="{y + 16}" text-anchor="end" fill="{TEXT}" font-family="{FONT_SANS}" font-size="11.5">{lbl}</text>')
        parts.append(f'  <rect x="{rbx0}" y="{y}" width="{bw:.1f}" height="24" rx="4" fill="{col}" opacity="0.9"/>')
        parts.append(f'  <text x="{rbx0 + bw + 8:.1f}" y="{y + 16}" fill="{TEXT}" font-family="{FONT_MONO}" font-size="11.5" font-weight="600">{val:.1f} MiB</text>')

    parts.append(f'  <rect x="{rx + 20}" y="{ry0 + 252}" width="{rw - 40}" height="86" rx="6" fill="#1B1B20" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{rx + 32}" y="{ry0 + 274}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="12" font-weight="700">Spill Disk &amp; GC Verification (16 × 4 MiB tarballs)</text>')
    parts.append(f'  <text x="{rx + 32}" y="{ry0 + 294}" fill="{SLATE}" font-family="{FONT_MONO}" font-size="11">Peak temp spill disk: {sp["peak_spill_disk_mib"]:.2f} MiB (0 leftover files)</text>')
    parts.append(f'  <text x="{rx + 32}" y="{ry0 + 312}" fill="{SLATE}" font-family="{FONT_MONO}" font-size="11">GC overhead: {sp["num_gc"]} cycle ({sp["gc_pause_total_ms"]:.2f} ms total pause)</text>')
    parts.append(f'  <text x="{rx + 32}" y="{ry0 + 329}" fill="{MINT}" font-family="{FONT_MONO}" font-size="10.5">Note: VmHWM is real OS RSS, distinct from --max-inflight-mb estimate.</text>')

    parts.append(svg_footer(w, h, "Compared against v1.1.0 (79634c6)"))
    (CHARTS / "memory_streaming.svg").write_text("\n".join(parts), encoding="utf-8")


def build_throughput_chart():
    tp = json.load(open(RESULTS / "analyzer21_throughput.json", encoding="utf-8"))
    sweep = tp["concurrency_sweep"]
    sat = tp["budget_saturation"]

    w, h = 1040, 500
    parts = [svg_header(
        w, h,
        "Concurrent Throughput Scaling & Memory-Budget Saturation",
        "Real loopback douse proxy inspecting 64 × 120 KiB JS packages (left) and 16 × 4 MiB large tarballs under tight budgets (right)"
    )]

    # Left panel: Dual-axis throughput (pkg/s) & p50 latency (ms) vs concurrency
    px, py, pw, ph = 32, 92, 540, 354
    parts.append(f'  <rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="8" fill="{SURFACE}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{px + 20}" y="{py + 28}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="14" font-weight="700">Concurrency Sweep (1 → 32 workers, cold CAS + fsync)</text>')
    # Mini legend
    parts.append(f'  <line x1="{px + 20}" y1="{py + 46}" x2="{px + 38}" y2="{py + 46}" stroke="{MINT}" stroke-width="3"/>')
    parts.append(f'  <text x="{px + 44}" y="{py + 50}" fill="{MINT}" font-family="{FONT_MONO}" font-size="11">Throughput (pkg/s)</text>')
    parts.append(f'  <line x1="{px + 190}" y1="{py + 46}" x2="{px + 208}" y2="{py + 46}" stroke="{EMBER}" stroke-width="2.5" stroke-dasharray="4,2"/>')
    parts.append(f'  <text x="{px + 214}" y="{py + 50}" fill="{EMBER}" font-family="{FONT_MONO}" font-size="11">p50 Latency (ms)</text>')

    gx, gy, gw, gh = px + 56, py + 72, 420, 206
    max_tput = 70.0
    max_lat = 600.0
    for tick in (0, 20, 40, 60):
        ty = gy + gh - (tick / max_tput) * gh
        parts.append(f'  <line x1="{gx}" y1="{ty:.1f}" x2="{gx + gw}" y2="{ty:.1f}" stroke="{GRID}" stroke-width="1"/>')
        parts.append(f'  <text x="{gx - 8}" y="{ty + 4:.1f}" text-anchor="end" fill="{MINT}" font-family="{FONT_MONO}" font-size="10">{tick}</text>')
    for tick in (0, 200, 400, 600):
        ty = gy + gh - (tick / max_lat) * gh
        parts.append(f'  <text x="{gx + gw + 8}" y="{ty + 4:.1f}" fill="{EMBER}" font-family="{FONT_MONO}" font-size="10">{tick}ms</text>')

    xs = [gx + i * (gw / (len(sweep) - 1)) for i in range(len(sweep))]
    t_pts = []
    l_pts = []
    for i, r in enumerate(sweep):
        x = xs[i]
        yt = gy + gh - (r["packages_per_sec"] / max_tput) * gh
        yl = gy + gh - (min(r["p50_ms"], max_lat) / max_lat) * gh
        t_pts.append((x, yt, r["packages_per_sec"]))
        l_pts.append((x, yl, r["p50_ms"]))
        parts.append(f'  <text x="{x:.1f}" y="{gy + gh + 18}" text-anchor="middle" fill="{TEXT}" font-family="{FONT_MONO}" font-size="11">c={r["concurrency"]}</text>')

    t_path = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f} {y:.1f}" for i, (x, y, _) in enumerate(t_pts))
    l_path = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f} {y:.1f}" for i, (x, y, _) in enumerate(l_pts))
    parts.append(f'  <path d="{t_path}" stroke="{MINT}" stroke-width="2.8" fill="none"/>')
    parts.append(f'  <path d="{l_path}" stroke="{EMBER}" stroke-width="2.2" stroke-dasharray="5,3" fill="none"/>')

    for idx_pt, (x, y, v) in enumerate(t_pts):
        parts.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{MINT}" stroke="{BG}" stroke-width="1.5"/>')
        dx = 12 if idx_pt == 0 else (-8 if idx_pt == len(t_pts) - 1 else 0)
        parts.append(f'  <text x="{x + dx:.1f}" y="{y - 10:.1f}" text-anchor="middle" fill="{MINT}" font-family="{FONT_MONO}" font-size="10.5" font-weight="600">{v:.1f}</text>')
    for x, y, v in l_pts:
        parts.append(f'  <circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="{EMBER}"/>')

    parts.append(f'  <text x="{px + 20}" y="{py + 322}" fill="{SLATE}" font-family="{FONT_SANS}" font-size="11.5">Peak throughput: 57.3 pkg/s at c=16 (0.38 CPU cores used; plateau reflects</text>')
    parts.append(f'  <text x="{px + 20}" y="{py + 338}" fill="{SLATE}" font-family="{FONT_SANS}" font-size="11.5">atomic fsync writes to local CAS + audit log on cold misses).</text>')

    # Right panel: Memory-Budget Saturation Cards
    rx, ry0, rw, rh = 592, 92, 416, 354
    parts.append(f'  <rect x="{rx}" y="{ry0}" width="{rw}" height="{rh}" rx="8" fill="{SURFACE}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="{rx + 20}" y="{ry0 + 28}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="14" font-weight="700">Memory-Budget Saturation (16 × 4 MiB)</text>')
    parts.append(f'  <text x="{rx + 20}" y="{ry0 + 46}" fill="{SLATE}" font-family="{FONT_SANS}" font-size="11.5">Proxy reserves 64 MiB for metadata; rest backs archives</text>')

    card_meta = [
        ("Default (--max-inflight-mb=320)", "256 MiB archive share", MINT, "ALLOW 16/16"),
        ("Tight (--max-inflight-mb=128)", "64 MiB archive share · queues", AMBER, "ALLOW 16/16"),
        ("Saturated (--max-inflight-mb=80)", "16 MiB share < archive est.", EMBER, "FAIL-CLOSED 16/16"),
    ]
    for i, (sr, (title, sub, col, badge)) in enumerate(zip(sat, card_meta)):
        cy0 = ry0 + 66 + i * 90
        parts.append(f'  <rect x="{rx + 18}" y="{cy0}" width="{rw - 36}" height="78" rx="6" fill="#1B1B20" stroke="{col}" stroke-opacity="0.45"/>')
        parts.append(f'  <text x="{rx + 30}" y="{cy0 + 22}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="12" font-weight="700">{xe(title)}</text>')
        parts.append(f'  <text x="{rx + rw - 30}" y="{cy0 + 22}" text-anchor="end" fill="{col}" font-family="{FONT_MONO}" font-size="11" font-weight="700">{xe(badge)}</text>')
        parts.append(f'  <text x="{rx + 30}" y="{cy0 + 41}" fill="{SLATE}" font-family="{FONT_MONO}" font-size="10.5">{xe(sub)}</text>')
        parts.append(f'  <text x="{rx + 30}" y="{cy0 + 61}" fill="{TEXT}" font-family="{FONT_MONO}" font-size="10.5">p50={sr["p50_ms"]:.1f}ms · spill={sr["peak_spill_disk_mib"]:.1f}MiB · alloc={sr["total_alloc_mib"]:.1f}MiB · GC={sr["num_gc"]} ({sr["gc_pause_total_ms"]:.2f}ms)</text>')

    parts.append(svg_footer(w, h, "Reproduce: go test -tags throughputbench -v ./bench/results"))
    (CHARTS / "concurrent_throughput.svg").write_text("\n".join(parts), encoding="utf-8")


def build_ecosystem_chart():
    eco = json.load(open(RESULTS / "ecosystem_packages.json", encoding="utf-8"))
    bal = json.load(open(RESULTS / "analyzer21_ecosystem_balanced.json", encoding="utf-8"))

    pkg_to_cat = {p: c["name"] for c in eco["categories"] for p in c["packages"]}
    cats = {c["name"]: {"allow": 0, "warn": 0, "quar": 0, "err": 0} for c in eco["categories"]}
    for pair in bal["pairs"]:
        c = pkg_to_cat.get(pair["package"], "Other")
        if pair.get("error"):
            cats[c]["err"] += 1
        elif pair["decision"] == "ALLOW_FAST_LANE":
            cats[c]["allow"] += 1
        elif pair["decision"] == "ALLOW_WARN":
            cats[c]["warn"] += 1
        else:
            cats[c]["quar"] += 1

    # Order cleanly: pure JS/AI/MCP/DB first, then opaque Native & WASM binaries
    ordered = [
        ("React & Frontend", "react, react-dom, zod, tailwindcss"),
        ("AI SDKs", "@anthropic-ai/sdk, openai, ai, @google/genai"),
        ("Backend Frameworks", "express, fastify, hono, koa"),
        ("Database Clients", "pg, ioredis, mysql2, drizzle-orm"),
        ("JS Build Tools", "vite, esbuild, typescript, rollup"),
        ("MCP Servers & SDK", "@modelcontextprotocol/sdk + 3 servers"),
        ("Native Binaries*", "sharp, @img/sharp-*, @esbuild/*, lightningcss-*"),
        ("WASM Packages*", "source-map, esbuild-wasm, sharp-wasm32, sql.js"),
    ]

    w, h = 1040, 540
    parts = [svg_header(
        w, h,
        "Real-World Ecosystem Compatibility (32 Packages · 96 Release Pairs)",
        "douse calibrate --profile balanced --flow-diff shadow --pairs 3 (Analyzer 21 · 100% completion · 0 operational errors)"
    )]

    # Legend
    ly = 94
    lx = 32
    for lbl, col in [("ALLOW_FAST_LANE (72)", MINT), ("ALLOW_WARN (3)", AMBER), ("QUARANTINE (21)", EMBER), ("ERROR (0)", SLATE)]:
        parts.append(f'  <rect x="{lx}" y="{ly}" width="14" height="14" rx="3" fill="{col}"/>')
        parts.append(f'  <text x="{lx + 21}" y="{ly + 11}" fill="{TEXT}" font-family="{FONT_SANS}" font-size="12">{lbl}</text>')
        lx += 190

    bx0, bar_w = 270, 520
    for i, (disp, pkgs_txt) in enumerate(ordered):
        cname = disp.rstrip("*")
        cnt = cats[cname]
        tot = max(1, cnt["allow"] + cnt["warn"] + cnt["quar"] + cnt["err"])
        y = 128 + i * 42

        parts.append(f'  <text x="{bx0 - 14}" y="{y + 13}" text-anchor="end" fill="{TEXT}" font-family="{FONT_SANS}" font-size="12.5" font-weight="600">{xe(disp)}</text>')
        parts.append(f'  <text x="{bx0 - 14}" y="{y + 27}" text-anchor="end" fill="{MUTED}" font-family="{FONT_MONO}" font-size="9.5">{xe(pkgs_txt)}</text>')

        cur_x = bx0
        for key, col in [("allow", MINT), ("warn", AMBER), ("quar", EMBER)]:
            n = cnt[key]
            if n == 0:
                continue
            seg_w = (n / tot) * bar_w
            parts.append(f'  <rect x="{cur_x:.1f}" y="{y + 3}" width="{seg_w:.1f}" height="24" rx="3" fill="{col}" opacity="0.9"/>')
            if seg_w >= 28:
                tcol = BG if col in (MINT, AMBER) else TEXT
                parts.append(f'  <text x="{cur_x + seg_w / 2:.1f}" y="{y + 19}" text-anchor="middle" fill="{tcol}" font-family="{FONT_MONO}" font-size="11" font-weight="700">{n}</text>')
            cur_x += seg_w

        summary_txt = f"{cnt['allow']}/{tot} allow"
        if cnt["warn"]:
            summary_txt += f" · {cnt['warn']} warn"
        if cnt["quar"]:
            summary_txt += f" · {cnt['quar']} quar"
        parts.append(f'  <text x="{bx0 + bar_w + 14}" y="{y + 19}" fill="{SLATE}" font-family="{FONT_MONO}" font-size="11">{summary_txt}</text>')

    # Honest explanatory callout box at bottom
    parts.append(f'  <rect x="32" y="468" width="976" height="24" rx="4" fill="{SURFACE}" stroke="{BORDER}"/>')
    parts.append(f'  <text x="44" y="484" fill="{SLATE}" font-family="{FONT_SANS}" font-size="11">*6 JS/AI/MCP/DB categories: 67/72 (93.1%) fast-lane, 2 MCP tool diffs. Recompiled .wasm digests quarantine by design; offline calibrate omits publish dates for 72h native binary guard.</text>')

    parts.append(svg_footer(w, h, "Live npm registry Dec 2, 2026 · bench/results/analyzer21_ecosystem_balanced.json"))
    (CHARTS / "ecosystem_compatibility.svg").write_text("\n".join(parts), encoding="utf-8")


if __name__ == "__main__":
    build_detection_chart()
    build_latency_chart()
    build_memory_chart()
    build_throughput_chart()
    build_ecosystem_chart()
    print("Generated 5 SVG charts in", CHARTS)
