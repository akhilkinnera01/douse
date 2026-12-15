#!/usr/bin/env python3
"""Check historical compromised upgrades against public advisories (protocol section 5).

Reads incident_candidates.tsv, the malicious rows of the development flow
regression manifest, any malware exclusions (E6) recorded in walk.tsv, and
the incident reconstructions in internal/eval/replay.go. For every
compromised version it asks the npm bulk advisory endpoint (which serves the
GitHub Advisory Database) whether a malware advisory covers that exact
version, and reads which versions the registry still lists. It reads
metadata only: no tarball is requested, so no malicious artifact is
obtained.

Writes incidents.tsv (one row per compromised upgrade), devset_labels.tsv
(the development manifest's labels next to the advisory evidence) and
reconstructions.tsv (which real version each reconstruction models).

  python3 -I bench/pairs/check_incidents.py --repo .
"""
import argparse
import json
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import select_pairs as sp  # noqa: E402  (shares the HTTP and advisory helpers)

HERE = sp.HERE
UNAVAILABLE = "unavailable here: artifact not obtained"


def advisories_for(name, version, cache):
    key = (name, version)
    if key not in cache:
        resp = sp.bulk_advisories({name: [version]})
        cache[key] = sp.advisory_ids(resp.get(name))
        time.sleep(0.2)
    return cache[key]


def listed_versions(name, cache):
    if name not in cache:
        status, raw = sp.fetch(sp.packument_url(name), accept="application/vnd.npm.install-v1+json")
        cache[name] = None if status == 404 else set((json.loads(raw).get("versions") or {}).keys())
    return cache[name]


def listed(name, version, cache):
    versions = listed_versions(name, cache)
    if versions is None:
        return "package removed"
    return "listed" if version in versions else "removed"


def flowregress_rows(repo):
    rows = []
    for line in (repo / "internal/eval/testdata/flowregress_manifest.tsv").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        c = line.split("\t")
        rows.append({"id": c[0], "label": c[1], "package": c[2], "prev": c[3], "next": c[4], "provenance": c[7]})
    return rows


def reconstructions(repo):
    """Return [(id, package, prev, target)] for incident reconstructions in replay.go."""
    text = (repo / "internal/eval/replay.go").read_text(encoding="utf-8")
    out = []
    for block in re.split(r"\n\t\t\{\n\t\t\tid:", text)[1:]:
        ident = re.match(r'\s+"([^"]+)"', block).group(1)
        if not ident.startswith("incident-"):
            continue
        pkg = re.search(r'\bpkg:\s+"([^"]+)"', block).group(1)
        versions = re.findall(r'\bversion:\s+"([^"]+)"', block)
        out.append((ident, pkg, versions[-2], versions[-1]))
    return out


def write_disagreements(rows, recon, adv_cache, list_cache, when):
    """Replace the compromised and synthetic rows of disagreements.tsv, keeping all others."""
    path = HERE / "disagreements.tsv"
    lines = path.read_text(encoding="utf-8").splitlines()
    keep = [l for l in lines if l.startswith("#") or l.startswith("cohort\t") or l.split("\t")[0] not in ("compromised", "synthetic")]
    day = when[:10]
    new = []
    for r in rows:
        if r["dev_set"] == "-" or r["label"] == "malicious":
            continue
        dev_id = r["dev_set"].split(" ")[0]
        if r["label"] == "unconfirmed":
            evidence = f"the npm bulk advisory endpoint returned no malware advisory for {r['package']}@{r['compromised']}"
        else:
            evidence = f"advisory {r['predecessor_malware_advisories']} also covers the predecessor {r['predecessor']}, so this is not an upgrade of a benign release (protocol 5.2)"
        new.append(["compromised", r["id"], r["package"], r["predecessor"], r["compromised"],
                    "malicious", f"flow regression manifest {dev_id}", r["label"], "npm bulk advisories (GitHub Advisory Database)",
                    evidence, "", "", day])
    for ident, pkg, prev, target in recon:
        if pkg.startswith("@mcp/"):
            continue  # a fictional package, labeled synthetic from the start
        mal, _ = advisories_for(pkg, target, adv_cache)
        if mal:
            continue
        status = listed(pkg, target, list_cache)
        evidence = f"no malware advisory for {pkg}@{target}; the registry reports it {status}"
        new.append(["synthetic", ident, pkg, prev, target, "compromised (reconstruction)", "internal/eval/replay.go",
                    "unconfirmed", "npm bulk advisories (GitHub Advisory Database)", evidence, "", "", day])
    path.write_text("\n".join(keep + ["\t".join(c) for c in new]) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=str(HERE.parent.parent))
    args = ap.parse_args()
    repo = pathlib.Path(args.repo).resolve()
    adv_cache, list_cache = {}, {}
    started = sp.utc_now()

    recon = reconstructions(repo)
    recon_by_pkg = {}
    for ident, pkg, prev, target in recon:
        recon_by_pkg.setdefault(pkg, []).append(ident)

    candidates = {}

    def add(incident, package, predecessor, compromised, source, dev_id="", dev_label=""):
        key = (package, compromised)
        row = candidates.setdefault(key, {
            "incident": incident, "package": package, "predecessor": predecessor,
            "compromised": compromised, "sources": [], "dev_id": "", "dev_label": "",
        })
        row["sources"].append(source)
        if dev_id:
            row["dev_id"], row["dev_label"] = dev_id, dev_label

    for r in sp.read_tsv(HERE / "incident_candidates.tsv"):
        for version in r["compromised"].split():
            add(r["incident"], r["package"], r["predecessor"], version, "public incident")
    flow = flowregress_rows(repo)
    for r in flow:
        if r["label"].startswith("malicious"):
            src = "flow regression manifest" + (" (reconstruction)" if r["provenance"] == "reconstruction" else "")
            add("flow regression development set", r["package"], r["prev"], r["next"], src, r["id"], r["label"])
    walk = HERE / "walk.tsv"
    if walk.exists():
        for r in sp.read_tsv(walk):
            if r["detail"].startswith("E6 "):
                m = re.search(r"\(([^ ]+) -> ([^ )]+)\)", r["detail"])
                add("found by the benign selection walk", r["package"], m.group(1), m.group(2), "benign walk rule E6")

    rows = []
    for n, key in enumerate(sorted(candidates, key=lambda k: (k[0], sp.semver_key(k[1]) if sp.STABLE_RE.match(k[1]) else (0, 0, 0))), 1):
        c = candidates[key]
        mal, other = advisories_for(c["package"], c["compromised"], adv_cache)
        mal_prev, _ = advisories_for(c["package"], c["predecessor"], adv_cache)
        if not mal:
            label = "unconfirmed"
        elif mal_prev:
            label = "excluded: predecessor also malicious"
        else:
            label = "malicious"
        static = UNAVAILABLE
        if c["dev_id"]:
            static += "; real artifacts held offline in the development set"
        recon_ids = [i for i, pkg, prev, target in recon if pkg == c["package"] and target == c["compromised"]]
        if recon_ids:
            reconstruction = ",".join(recon_ids)
        elif c["package"] in recon_by_pkg:
            reconstruction = ",".join(recon_by_pkg[c["package"]]) + " (models another version)"
        else:
            reconstruction = "-"
        rows.append({
            "id": f"H{n:03d}",
            "incident": c["incident"],
            "package": c["package"],
            "predecessor": c["predecessor"],
            "compromised": c["compromised"],
            "sources": "; ".join(sorted(set(c["sources"]))),
            "malware_advisories": ",".join(mal) or "none",
            "predecessor_malware_advisories": ",".join(mal_prev) or "none",
            "label": label,
            "predecessor_registry": listed(c["package"], c["predecessor"], list_cache),
            "compromised_registry": listed(c["package"], c["compromised"], list_cache),
            "static_replay": static,
            "reconstruction": reconstruction,
            "dev_set": f"{c['dev_id']} ({c['dev_label']})" if c["dev_id"] else "-",
        })
        print(f"{rows[-1]['id']} {c['package']} {c['predecessor']} -> {c['compromised']}: {label} {rows[-1]['malware_advisories']}", file=sys.stderr)
    finished = sp.utc_now()

    cols = list(rows[0].keys())
    confirmed = sum(1 for r in rows if r["label"] == "malicious")
    write_disagreements(rows, recon, adv_cache, list_cache, started)
    lines = [
        "# Historical compromised upgrades for douse-pairs-v1 (protocol section 5). Generated by check_incidents.py.",
        f"# Advisories and registry listings read {started} to {finished}. {len(rows)} candidate upgrades, {confirmed} confirmed by a malware advisory.",
        "# No tarball was requested. static_replay says why no Douse decision is recorded for a row.",
        "\t".join(cols),
    ] + ["\t".join(r[c] for c in cols) for r in rows]
    (HERE / "incidents.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")

    dlines = [
        "# Development flow regression labels (internal/eval/testdata/flowregress_manifest.tsv) next to the",
        f"# npm bulk advisory evidence for the same versions, read {started} to {finished}. Generated by check_incidents.py.",
        "id\tlabel\tpackage\tprev\tnext\tnext_malware_advisories\tprev_malware_advisories\tagreement",
    ]
    for r in flow:
        mal_next, _ = advisories_for(r["package"], r["next"], adv_cache)
        mal_prev, _ = advisories_for(r["package"], r["prev"], adv_cache)
        if r["label"].startswith("malicious"):
            agree = "agree" if mal_next else "no advisory for next"
        else:
            agree = "agree" if not (mal_next or mal_prev) else "advisory contradicts benign label"
        if mal_prev:
            agree += "; advisory on prev"
        dlines.append("\t".join([r["id"], r["label"], r["package"], r["prev"], r["next"], ",".join(mal_next) or "none", ",".join(mal_prev) or "none", agree]))
    (HERE / "devset_labels.tsv").write_text("\n".join(dlines) + "\n", encoding="utf-8")

    rlines = [
        "# Incident reconstructions in internal/eval/replay.go and whether a malware advisory covers the",
        f"# real version each one is named after, read {started} to {finished}. Generated by check_incidents.py.",
        "reconstruction\tpackage\tprev\ttarget\ttarget_malware_advisories\ttarget_registry",
    ]
    for ident, pkg, prev, target in recon:
        mal, _ = advisories_for(pkg, target, adv_cache)
        rlines.append("\t".join([ident, pkg, prev, target, ",".join(mal) or "none", listed(pkg, target, list_cache)]))
    (HERE / "reconstructions.tsv").write_text("\n".join(rlines) + "\n", encoding="utf-8")
    print(f"incidents: {len(rows)} rows, {confirmed} confirmed")


if __name__ == "__main__":
    main()
