#!/usr/bin/env bash
# Stage verified release archives, pack once, and print only the candidate SHA-256.
set -euo pipefail
if [[ $# != 3 || ! $2 =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "usage: npm-pack-candidate.sh <release-dir> <vX.Y.Z> <output-dir>" >&2
  exit 2
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
version=$2
mkdir -p -- "$3"
output=$(cd -- "$3" && pwd)
node "$repo/npm/douse/scripts/stage-from-release.mjs" --release-dir "$1" --version "$version" >&2
(cd -- "$repo/npm/douse" && npm pack --ignore-scripts --pack-destination "$output") >&2
mv -- "$output/akhilkinnera-douse-${version#v}.tgz" "$output/douse.tgz"
sha256sum "$output/douse.tgz" | awk '{print $1}'
