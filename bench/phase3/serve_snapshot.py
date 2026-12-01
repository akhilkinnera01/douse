"""Serve the pinned phase 3 npm metadata and verified archives on loopback."""
import argparse
import base64
import csv
import hashlib
import json
import os
import re
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen


def verify(stream, integrity):
    stream.seek(0)
    digest = hashlib.file_digest(stream, "sha512").digest()
    return "sha512-" + base64.b64encode(digest).decode() == integrity


def prepare(cache, row):
    name, version, published, url, integrity = row
    if not re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*", name):
        raise ValueError(f"Invalid package name {name!r}")
    source = urlsplit(url)
    if source.scheme != "https" or source.netloc != "registry.npmjs.org":
        raise ValueError(f"Invalid registry archive URL for {name}@{version}")
    key = hashlib.sha256(url.encode()).hexdigest()
    dest = cache / "files" / key
    if dest.is_file():
        with dest.open("rb") as cached:
            if not verify(cached, integrity):
                raise ValueError(f"Cached digest mismatch for {name}@{version}")
    else:
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            with urlopen(url, timeout=60) as response, tmp_path.open("w+b") as output:
                shutil.copyfileobj(response, output)
                if not verify(output, integrity):
                    raise ValueError(f"Registry digest mismatch for {name}@{version}")
            os.replace(tmp_path, dest)
        finally:
            tmp_path.unlink(missing_ok=True)
    return name, version, published, {"integrity": integrity, "tarball": f"http://127.0.0.1:8975/files/{key}"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path, help="dedicated snapshot directory")
    args = parser.parse_args()
    cache = args.cache
    (cache / "files").mkdir(parents=True, exist_ok=True)
    manifest = Path(__file__).with_name("releases.tsv")
    with manifest.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.reader(stream, delimiter="\t"))
    packages = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for name, version, published, dist in pool.map(partial(prepare, cache), rows):
            data = packages.setdefault(name, {"name": name, "versions": {}, "time": {}})
            if version in data["versions"]:
                raise ValueError(f"Duplicate release {name}@{version}")
            data["versions"][version] = {"version": version, "dist": dist}
            data["time"][version] = published
    if len(packages) != 102 or any(len(pkg["versions"]) != 6 for pkg in packages.values()):
        raise ValueError("Expected six releases each for 102 packages")
    for name, data in packages.items():
        path = cache / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
    (cache / "packages.txt").write_text("\n".join(sorted(packages)) + "\n", encoding="utf-8")
    handler = partial(SimpleHTTPRequestHandler, directory=str(cache))
    with ThreadingHTTPServer(("127.0.0.1", 8975), handler) as server:
        print("Verified 612 archives. Serving the snapshot at http://127.0.0.1:8975", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
