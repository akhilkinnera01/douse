"""Run from a Linux checkout with Go, git and Python 3.12+."""
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASELINE = "9aa9fd74afae98b7d48aa8659e1eefb9da931680"


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def main():
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        old = tmp / "baseline"
        old.mkdir()
        archive = tmp / "baseline.tar"
        run("git", "archive", "-o", archive, BASELINE, cwd=ROOT)
        with tarfile.open(archive) as tar:
            tar.extractall(old, filter="data")
        # Compile the same workload against the original module path and candidate.
        bench = old / "bench/results"
        bench.mkdir(parents=True, exist_ok=True)
        test = (HERE / "memory_bench_test.go").read_text()
        (bench / "memory_bench_test.go").write_text(test.replace(
            "github.com/akhilkinnera01/douse/", "github.com/akhilkinnera01/capgate/"))
        for name, src in [("baseline", old), ("candidate", ROOT)]:
            run("go", "test", "-c", "-tags", "memorybench", "-o", tmp / (name + ".test"),
                "./bench/results", cwd=src)
        run("go", "build", "-o", tmp / "registry", HERE / "testdata/memory_registry.go", cwd=ROOT)
        manifest = tmp / "manifest.json"
        registry = subprocess.Popen([tmp / "registry", "-manifest", manifest])
        try:
            for _ in range(600):
                if manifest.exists():
                    break
                if registry.poll() is not None:
                    raise RuntimeError("fixture registry exited during startup")
                time.sleep(0.2)
            fixtures = json.loads(manifest.read_text())
            report = {
                "baseline_commit": BASELINE,
                "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                "go_version": subprocess.check_output(["go", "version"], text=True).strip(),
                "fixture_count": len(fixtures["fixtures"]),
                "packument_bytes": fixtures["packument_size"],
                "runs": [],
            }
            for scanner in ["baseline", "candidate"]:
                for kind, limit in [("lockdiff", 384), ("lockdiff", 0), ("proxy", 512), ("proxy", 0)]:
                    with tempfile.TemporaryDirectory(dir=tmp) as staging:
                        result = tmp / "row.json"
                        env = dict(os.environ, TMPDIR=staging, GOMEMLIMIT="off",
                                   DOUSE_MEM_KIND=kind, DOUSE_MEM_LIMIT=str(limit),
                                   DOUSE_MEM_OUT=str(result), DOUSE_MEM_MANIFEST=str(manifest))
                        run(tmp / (scanner + ".test"), "-test.run=^TestMemoryBenchChild$", env=env)
                        leftovers = list(Path(staging).rglob(".inspection-*")) + list(Path(staging).rglob(".packument-*"))
                        if leftovers:
                            raise RuntimeError(f"{scanner}/{kind} left staging files")
                        report["runs"].append(dict(json.loads(result.read_text()), scanner=scanner, leftover_temp_files=0))
        finally:
            registry.terminate()
            registry.wait()
        (HERE / "analyzer21_memory_streaming.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
