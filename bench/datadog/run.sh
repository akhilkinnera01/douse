#!/usr/bin/env bash
set -euo pipefail

# Reproducible, strictly air-gapped Docker benchmark harness for capgate vs GuardDog 3.2.0.
# Zero malware touches the host filesystem; ephemeral Docker volume and evaluator image are
# destroyed automatically on exit.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VOL_NAME="capgate-dd-corpus-$$"
IMG_NAME="capgate-dd-eval:local"

cleanup() {
  docker volume rm -f "${VOL_NAME}" >/dev/null 2>&1 || true
  docker rmi -f "${IMG_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/4] Building capgate:local image..."
docker build -t capgate:local "${REPO_ROOT}"

echo "[2/4] Building hardened evaluator image (${IMG_NAME}, zero Node/npm)..."
docker build -t "${IMG_NAME}" "${SCRIPT_DIR}"

echo "[3/4] Stage A — Fetching pinned corpus into ephemeral Docker volume (${VOL_NAME})..."
docker volume create "${VOL_NAME}" >/dev/null
docker run --rm \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --pids-limit=256 \
  --memory=1g \
  -v "${VOL_NAME}:/corpus" \
  "${IMG_NAME}" \
  python3 /bench/fetch_corpus.py

echo "[4/4] Stage B — Running air-gapped evaluation (--network=none --read-only)..."
docker run --rm \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --pids-limit=256 \
  --memory=2g \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  -v "${VOL_NAME}:/corpus:ro" \
  "${IMG_NAME}" \
  python3 /bench/run_benchmark.py
