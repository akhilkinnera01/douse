#!/usr/bin/env bash
# Run on a disposable Linux runner with git history, Go, Docker, and douse:ci.
set -euo pipefail
work=$(mktemp -d)
old=$(docker volume create)
new=$(docker volume create)
trap 'docker volume rm "$old" "$new" >/dev/null; rm -rf "$work"' EXIT
mkdir -p "$work/old" "$work/new"
git archive 79634c62ab2f5e43b33983fcc42863eae6814837 | tar -x -C "$work/old"
git archive HEAD | tar -x -C "$work/new"
for version in old new; do
  src="$work/$version"
  module=$(awk '/^module /{print $2}' "$src/go.mod")
  mkdir -p "$src/cmd/upgradefixture"
  sed "s|github.com/akhilkinnera01/capgate/internal|$module/internal|g" .github/validation/upgrade_fixture.go > "$src/cmd/upgradefixture/main.go"
  (cd "$src" && CGO_ENABLED=0 go build -o "$work/$version-fixture" ./cmd/upgradefixture)
done
docker run --rm -v "$old:/data" alpine:3.21 chown 65532:65532 /data
fixture() {
  docker run --rm --network none --user 65532:65532 -e HOME=/tmp/home \
    -v "$work/$1-fixture:/verify:ro" -v "$2:/tmp/home/$3" alpine:3.21 /verify "$4"
}
head=$(fixture old "$old" .capgate seed)
# The renamed binary must find the prior default directory, too.
test "$(fixture new "$old" .capgate verify)" = "$head"
docker run --rm -v "$old:/from:ro" -v "$new:/to" alpine:3.21 sh -ec 'test -z "$(ls -A /to)"; cp -a /from/. /to/'
test "$(fixture new "$new" .douse verify)" = "$head"
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$new:/var/lib/douse" douse:ci audit --verify --data-dir /var/lib/douse --json |
  jq -e --arg head "$head" '.valid and .chained_events == 1 and .head_hash == $head'
