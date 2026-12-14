#!/usr/bin/env python3
"""Select the benign release pair cohort for protocol douse-pairs-v1.

The rules live in docs/research/EVALUATION_PROTOCOL.md. Each step writes
frozen files next to this script:

  population   registry search snapshot          -> population.tsv, population_queries.tsv
  exclusions   development corpora in this repo  -> excluded_names.txt
  walk         packuments, advisories, buckets   -> walk.tsv, pairs.tsv

Only registry metadata is read. No tarball is downloaded or unpacked here.
Run from anywhere with an isolated interpreter, for example:

  python3 -I bench/pairs/select_pairs.py walk --repo .
"""
import argparse
import concurrent.futures
import datetime
import hashlib
import http.client
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PROTOCOL = "douse-pairs-v1"
CUTOFF = datetime.datetime(2026, 11, 1, tzinfo=datetime.timezone.utc)
REGISTRY = "https://registry.npmjs.org"
USER_AGENT = "douse-bench/pairs-v1"
PAGE_SIZE = 250
PAGE_OFFSETS = (0, 250)
QUOTAS = {
    "random": 150,
    "major": 20,
    "install-script": 20,
    "native": 20,
    "module-format": 20,
    "bundled": 20,
    "new-dependency": 20,
    "long-tail": 20,
    "popular": 20,
}
WALK_CAP = 2500
WINDOW = 48
FETCH_WORKERS = 8
CALIBRATION_BELOW = 64
POPULAR_WEEKLY = 1_000_000
LONG_TAIL_WEEKLY = 1_000

STABLE_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
# Protocol amendment 1: the original pattern, malware|malicious|compromised|backdoor|hijack,
# also matched vulnerability titles such as "request hijacking".
MALWARE_TITLE_RE = re.compile(r"\bmalware\b|\bmalicious (?:package|code|version)|\bbackdoor", re.IGNORECASE)
MALWARE_CWES = {"CWE-506", "CWE-912"}
NATIVE_HELPERS = {
    "node-gyp-build",
    "prebuild-install",
    "node-pre-gyp",
    "@mapbox/node-pre-gyp",
    "bindings",
    "node-addon-api",
    "nan",
    "prebuildify",
    "cmake-js",
    "node-gyp",
}
PLATFORM_RE = re.compile(r"-(linux|darwin|win32|freebsd|android)-")
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")

HERE = pathlib.Path(__file__).resolve().parent

PAIR_COLUMNS = [
    "id", "split", "buckets", "package", "prev", "next",
    "prev_published", "next_published", "upgrade", "zero_major",
    "weekly_downloads", "tier",
    "install_script_prev", "install_script_next",
    "has_install_script_prev", "has_install_script_next",
    "native", "module_format_change", "bundled", "new_dependencies",
    "provenance_next", "publisher_changed",
    "prev_integrity", "next_integrity",
    "advisories", "label_a", "label_b", "adjudicated",
]


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch(url, accept="application/json", body=None, timeout=120, attempts=3):
    """Return (status, bytes). A 404 is returned, not raised; other failures retry."""
    headers = {"User-Agent": USER_AGENT, "Accept": accept}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    last = None
    for attempt in range(attempts):
        req = urllib.request.Request(url, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, b""
            last = e
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            last = e
        time.sleep(2 ** attempt)
    raise RuntimeError(f"{url}: {last}")


def packument_url(name: str) -> str:
    return REGISTRY + "/" + urllib.parse.quote(name, safe="@").replace("/", "%2F")


def hash_key(name: str) -> str:
    return hashlib.sha256(f"{PROTOCOL}/{name}".encode("utf-8")).hexdigest()


def split_of(name: str) -> str:
    first = hashlib.sha256(f"{PROTOCOL}/split/{name}".encode("utf-8")).digest()[0]
    return "calibration" if first < CALIBRATION_BELOW else "held-out"


def semver_key(v: str):
    return tuple(int(p) for p in v.split("."))


def parse_time(raw):
    if not isinstance(raw, str):
        return None
    try:
        return datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def iso(t: datetime.datetime) -> str:
    return t.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def yes(flag) -> str:
    return "yes" if flag else "no"


def read_tsv(path: pathlib.Path):
    rows = []
    header = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        cells = line.split("\t")
        if header is None:
            header = cells
            continue
        rows.append(dict(zip(header, cells)))
    return rows


# ---------------------------------------------------------------- population

def read_queries():
    out = []
    for line in (HERE / "queries.txt").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        tag, query = line.split("\t")
        if tag not in ("general", "feature"):
            raise SystemExit(f"bad query tag {tag!r}")
        out.append((tag, query))
    return out


def step_population(_args):
    started = utc_now()
    packages = {}
    log = []
    for tag, query in read_queries():
        for offset in PAGE_OFFSETS:
            qs = urllib.parse.urlencode({"text": query, "size": PAGE_SIZE, "from": offset})
            status, raw = fetch(f"{REGISTRY}/-/v1/search?{qs}")
            if status != 200:
                raise SystemExit(f"search {query} from={offset}: HTTP {status}")
            doc = json.loads(raw)
            objects = doc.get("objects") or []
            log.append((tag, query, offset, len(objects), doc.get("total", "")))
            for obj in objects:
                name = obj["package"]["name"]
                dl = obj.get("downloads") or {}
                try:
                    dependents = int(obj.get("dependents") or 0)
                except (TypeError, ValueError):
                    dependents = 0
                cur = packages.setdefault(name, {"weekly": 0, "monthly": 0, "dependents": 0, "general": False, "feature": False})
                cur["weekly"] = max(cur["weekly"], int(dl.get("weekly") or 0))
                cur["monthly"] = max(cur["monthly"], int(dl.get("monthly") or 0))
                cur["dependents"] = max(cur["dependents"], dependents)
                cur[tag] = True
            time.sleep(0.3)
    finished = utc_now()
    lines = [
        f"# Benign pair population for {PROTOCOL}: npm registry search results for queries.txt.",
        f"# Retrieved {started} to {finished}. Downloads and dependents are as the search endpoint reported them.",
        f"# {len(packages)} packages.",
        "package\tweekly_downloads\tmonthly_downloads\tdependents\tgeneral\tfeature",
    ]
    for name in sorted(packages):
        p = packages[name]
        lines.append(f"{name}\t{p['weekly']}\t{p['monthly']}\t{p['dependents']}\t{yes(p['general'])}\t{yes(p['feature'])}")
    (HERE / "population.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    qlines = [f"# Search requests behind population.tsv, retrieved {started} to {finished}.", "tag\tquery\tfrom\treturned\ttotal"]
    qlines += [f"{t}\t{q}\t{o}\t{n}\t{tot}" for t, q, o, n, tot in log]
    (HERE / "population_queries.tsv").write_text("\n".join(qlines) + "\n", encoding="utf-8")
    print(f"population: {len(packages)} packages from {len(log)} requests")


# ---------------------------------------------------------------- exclusions

def step_exclusions(args):
    repo = pathlib.Path(args.repo).resolve()
    names = {}

    def add(name, source):
        name = name.strip()
        if name:
            names.setdefault(name, set()).add(source)

    src = "bench/calibration/packages.txt"
    for line in (repo / src).read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            add(line, src)
    src = "bench/datadog/manifest.json"
    for name in json.loads((repo / src).read_text(encoding="utf-8"))["benign_packages"]:
        add(name, src)
    src = "bench/phase3/candidates.txt"
    for line in (repo / src).read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            add(line, src)
    src = "bench/results/ecosystem_packages.json"
    for cat in json.loads((repo / src).read_text(encoding="utf-8"))["categories"]:
        for name in cat["packages"]:
            add(name, src)
    src = "internal/eval/calibrate.go"
    text = (repo / src).read_text(encoding="utf-8")
    block = re.search(r"DefaultAdversarialBenignPackages = \[\]string\{(.*?)\n\}", text, re.S)
    if not block:
        raise SystemExit("DefaultAdversarialBenignPackages not found")
    for name in re.findall(r'"([^"]+)"', block.group(1)):
        add(name, src)
    src = "internal/eval/replay.go"
    for name in re.findall(r'\bpkg:\s+"([^"]+)"', (repo / src).read_text(encoding="utf-8")):
        add(name, src)
    src = "internal/eval/testdata/flowregress_manifest.tsv"
    for line in (repo / src).read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            add(line.split("\t")[2], src)

    lines = [
        f"# Rule E1 of {PROTOCOL}: packages already used to develop or calibrate Douse.",
        "# Derived by select_pairs.py exclusions from the files named in the second column.",
        "package\tsources",
    ]
    for name in sorted(names):
        lines.append(f"{name}\t{','.join(sorted(names[name]))}")
    (HERE / "excluded_names.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"exclusions: {len(names)} names")


# ---------------------------------------------------------------- walk

def install_script(m) -> bool:
    scripts = m.get("scripts") or {}
    if not isinstance(scripts, dict):
        scripts = {}
    return any(isinstance(scripts.get(k), str) and scripts.get(k).strip() for k in INSTALL_SCRIPTS) or m.get("gypfile") is True


def runtime_deps(m):
    out = set()
    for field in ("dependencies", "optionalDependencies"):
        deps = m.get(field)
        if isinstance(deps, dict):
            out.update(deps)
    return out


def native(m) -> bool:
    if m.get("gypfile") is True or m.get("binary"):
        return True
    if m.get("os") or m.get("cpu"):
        return True
    if runtime_deps(m) & NATIVE_HELPERS:
        return True
    opt = m.get("optionalDependencies")
    return isinstance(opt, dict) and any(PLATFORM_RE.search(k) for k in opt)


def module_format(m):
    kind = m.get("type") if m.get("type") in ("module", "commonjs") else "commonjs"
    return (kind, "exports" in m, "module" in m)


def bundled(m) -> bool:
    for field in ("bundleDependencies", "bundledDependencies"):
        val = m.get(field)
        if val is True or (isinstance(val, list) and val):
            return True
    return False


def upgrade_type(prev: str, nxt: str) -> str:
    a, b = semver_key(prev), semver_key(nxt)
    if a[0] != b[0]:
        return "major"
    if a[1] != b[1]:
        return "minor"
    return "patch"


def candidate(name, doc):
    """Return (pair dict, None) or (None, exclusion reason) for rules E3 to E5."""
    versions = doc.get("versions") or {}
    times = doc.get("time") or {}
    stable = []
    for v in versions:
        if not STABLE_RE.match(v):
            continue
        t = parse_time(times.get(v))
        if t is None or t >= CUTOFF:
            continue
        stable.append((semver_key(v), v, t))
    if len(stable) < 2:
        return None, "E3 fewer than two stable releases before the cutoff"
    stable.sort()
    (_, nv, nt), (_, pv, pt) = stable[-1], stable[-2]
    nm, pm = versions[nv], versions[pv]
    for m in (pm, nm):
        dist = m.get("dist") or {}
        if not str(dist.get("integrity", "")).startswith("sha512-"):
            return None, f"E4 {m.get('version')} has no sha512 integrity"
        if not str(dist.get("tarball", "")).startswith(REGISTRY + "/"):
            return None, f"E4 {m.get('version')} tarball is not served by the registry"
    dep = nm.get("deprecated")
    if isinstance(dep, str) and dep.strip():
        return None, f"E5 {nv} is deprecated"
    prev_user = (pm.get("_npmUser") or {}).get("name") if isinstance(pm.get("_npmUser"), dict) else None
    next_user = (nm.get("_npmUser") or {}).get("name") if isinstance(nm.get("_npmUser"), dict) else None
    publisher = "unknown" if not (prev_user and next_user) else yes(prev_user != next_user)
    pair = {
        "package": name,
        "prev": pv,
        "next": nv,
        "prev_published": iso(pt),
        "next_published": iso(nt),
        "upgrade": upgrade_type(pv, nv),
        "zero_major": yes(semver_key(pv)[0] == 0),
        "install_script_prev": yes(install_script(pm)),
        "install_script_next": yes(install_script(nm)),
        "native": yes(native(nm)),
        "module_format_change": yes(module_format(pm) != module_format(nm)),
        "bundled": yes(bundled(nm)),
        "new_dependencies": str(len(runtime_deps(nm) - runtime_deps(pm))),
        "provenance_next": yes(bool((nm.get("dist") or {}).get("attestations"))),
        "publisher_changed": publisher,
        "prev_integrity": pm["dist"]["integrity"],
        "next_integrity": nm["dist"]["integrity"],
    }
    return pair, None


def advisory_ids(advisories):
    """Split advisories into (malware ids, other ids)."""
    malware, other = [], []
    for adv in advisories or []:
        url = str(adv.get("url") or "")
        ident = url.rstrip("/").rsplit("/", 1)[-1] if url else str(adv.get("id"))
        cwes = {str(c).upper() for c in (adv.get("cwe") or [])}
        if MALWARE_TITLE_RE.search(str(adv.get("title") or "")) or cwes & MALWARE_CWES:
            malware.append(ident)
        else:
            other.append(ident)
    return sorted(set(malware)), sorted(set(other))


def bulk_advisories(versions_by_name):
    """POST {name: [version]} to the bulk endpoint; returns {name: [advisory]}."""
    if not versions_by_name:
        return {}
    status, raw = fetch(f"{REGISTRY}/-/npm/v1/security/advisories/bulk", body=versions_by_name, timeout=60)
    if status != 200:
        raise SystemExit(f"bulk advisories: HTTP {status}")
    return json.loads(raw or b"{}")


def buckets_for(pair, pop):
    weekly = pop["weekly"]
    out = []
    if pop["general"]:
        out.append("random")
    if pair["upgrade"] == "major":
        out.append("major")
    if pair["install_script_next"] == "yes":
        out.append("install-script")
    if pair["native"] == "yes":
        out.append("native")
    if pair["module_format_change"] == "yes":
        out.append("module-format")
    if pair["bundled"] == "yes":
        out.append("bundled")
    if int(pair["new_dependencies"]) > 0:
        out.append("new-dependency")
    if weekly < LONG_TAIL_WEEKLY:
        out.append("long-tail")
    if weekly >= POPULAR_WEEKLY:
        out.append("popular")
    return out


def tier(weekly: int) -> str:
    if weekly >= POPULAR_WEEKLY:
        return "popular"
    if weekly < LONG_TAIL_WEEKLY:
        return "long-tail"
    return "mid"


def fetch_packument(name):
    status, raw = fetch(packument_url(name))
    if status == 404:
        return name, None, "E3 packument not found"
    return name, json.loads(raw), None


def has_install_script_flags(name, prev, nxt):
    status, raw = fetch(packument_url(name), accept="application/vnd.npm.install-v1+json")
    if status != 200:
        raise SystemExit(f"abbreviated packument {name}: HTTP {status}")
    versions = json.loads(raw).get("versions") or {}
    return tuple(yes(bool((versions.get(v) or {}).get("hasInstallScript"))) for v in (prev, nxt))


def step_walk(_args):
    started = utc_now()
    population = {r["package"]: {"weekly": int(r["weekly_downloads"]), "general": r["general"] == "yes"} for r in read_tsv(HERE / "population.tsv")}
    excluded = {r["package"] for r in read_tsv(HERE / "excluded_names.txt")}
    order = sorted(population, key=hash_key)
    fill = {b: 0 for b in QUOTAS}
    walk_rows = []
    selected = []
    fetched = 0
    stop = "population exhausted"
    i = 0
    done = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
        while i < len(order) and not done:
            window, j, need = [], i, 0
            while j < len(order) and need < WINDOW:
                name = order[j]
                window.append(name)
                if name not in excluded and not name.startswith("@types/"):
                    need += 1
                j += 1
            to_fetch = [n for n in window if n not in excluded and not n.startswith("@types/")]
            docs = {}
            for name, doc, err in pool.map(fetch_packument_safe, to_fetch):
                docs[name] = (doc, err)
            cands = {}
            for name in to_fetch:
                doc, err = docs[name]
                if err:
                    cands[name] = (None, err)
                else:
                    cands[name] = candidate(name, doc)
            live = {n: c for n, (c, err) in cands.items() if c}
            adv_next = bulk_advisories({n: [c["next"]] for n, c in live.items()})
            adv_prev = bulk_advisories({n: [c["prev"]] for n, c in live.items()})
            for name in window:
                if name in excluded:
                    walk_rows.append((name, "excluded", "E1 development corpus", ""))
                    continue
                if name.startswith("@types/"):
                    walk_rows.append((name, "excluded", "E2 type definitions only", ""))
                    continue
                fetched += 1
                if fetched > WALK_CAP:
                    stop = f"packument cap of {WALK_CAP} reached"
                    done = True
                    break
                pair, err = cands[name]
                if err:
                    walk_rows.append((name, "excluded", err, ""))
                    continue
                mal_n, other_n = advisory_ids(adv_next.get(name))
                mal_p, other_p = advisory_ids(adv_prev.get(name))
                if mal_n or mal_p:
                    walk_rows.append((name, "excluded", "E6 malware advisory " + " ".join(sorted(set(mal_n + mal_p))) + f" ({pair['prev']} -> {pair['next']})", ""))
                    continue
                pop = population[name]
                joined = [b for b in buckets_for(pair, pop) if fill[b] < QUOTAS[b]]
                if not joined:
                    walk_rows.append((name, "eligible", "no bucket had room", ""))
                    continue
                for b in joined:
                    fill[b] += 1
                pair["weekly_downloads"] = str(pop["weekly"])
                pair["tier"] = tier(pop["weekly"])
                pair["buckets"] = ",".join(joined)
                pair["split"] = split_of(name)
                pair["advisories"] = ",".join(sorted(set(other_n + other_p))) or "none"
                selected.append(pair)
                walk_rows.append((name, "selected", f"{pair['prev']} -> {pair['next']}", pair["buckets"]))
                if all(fill[b] >= QUOTAS[b] for b in QUOTAS):
                    stop = "every bucket full"
                    done = True
                    break
            i = j
            print(f"walk: visited {len(walk_rows)}, fetched {min(fetched, WALK_CAP)}, selected {len(selected)}, fill {fill}", file=sys.stderr)
    finished = utc_now()

    labeled = utc_now()
    for n, pair in enumerate(selected, 1):
        pair["id"] = f"P{n:03d}"
        pair["has_install_script_prev"], pair["has_install_script_next"] = has_install_script_flags(pair["package"], pair["prev"], pair["next"])
        pair["label_a"] = "benign"
        pair["label_b"] = "pending"
        pair["adjudicated"] = ""

    shortfall = {b: QUOTAS[b] - fill[b] for b in QUOTAS if fill[b] < QUOTAS[b]}
    header = [
        f"# Selection walk for {PROTOCOL}, in SHA-256 order of \"{PROTOCOL}/<name>\". Walked {started} to {finished}.",
        f"# Stopped: {stop}. Packuments fetched: {min(fetched, WALK_CAP)}. Selected pairs: {len(selected)}.",
        "# Bucket fill: " + ", ".join(f"{b} {fill[b]}/{QUOTAS[b]}" for b in QUOTAS) + ".",
        "# Shortfall: " + (", ".join(f"{b} {v}" for b, v in shortfall.items()) if shortfall else "none") + ".",
        "rank\tpackage\toutcome\tdetail\tbuckets",
    ]
    lines = header + [f"{n}\t{name}\t{outcome}\t{detail}\t{bk}" for n, (name, outcome, detail, bk) in enumerate(walk_rows, 1)]
    (HERE / "walk.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")

    pheader = [
        f"# Benign release pair manifest for {PROTOCOL}; rules in docs/research/EVALUATION_PROTOCOL.md.",
        f"# Cutoff {iso(CUTOFF)}. Packuments and advisories read {started} to {finished}; install script flags read {labeled}.",
        "# label_a is the benign rule (section 4.1). label_b is the second labeler (section 4.2). Frozen before any Douse run.",
        "\t".join(PAIR_COLUMNS),
    ]
    plines = pheader + ["\t".join(pair[c] for c in PAIR_COLUMNS) for pair in selected]
    (HERE / "pairs.tsv").write_text("\n".join(plines) + "\n", encoding="utf-8")
    print(f"walk: {stop}; {len(selected)} pairs; shortfall {shortfall or 'none'}")


def fetch_packument_safe(name):
    try:
        return fetch_packument(name)
    except (RuntimeError, ValueError) as e:
        return name, None, f"E3 packument unavailable after retries: {e}"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("step", choices=["population", "exclusions", "walk"])
    ap.add_argument("--repo", default=str(HERE.parent.parent), help="repository root (for exclusions)")
    args = ap.parse_args()
    {"population": step_population, "exclusions": step_exclusions, "walk": step_walk}[args.step](args)


if __name__ == "__main__":
    main()
