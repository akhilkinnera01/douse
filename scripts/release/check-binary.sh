#!/bin/sh
# GoReleaser runs this after every build (see .goreleaser.yaml). For the binary
# that can run on the build host it fails the release when the binary does not
# report the tag being released, or when Go stamped it as built from modified
# sources although the tree was clean when the release started. That second
# case is how the v1.1.0 binaries came to report a +dirty version.
#
# Usage: check-binary.sh <binary> <goos> <goarch> <tag> <tree-was-dirty>
set -eu

if [ "$#" -ne 5 ]; then
	echo "usage: $0 <binary> <goos> <goarch> <tag> <tree-was-dirty>" >&2
	exit 2
fi
binary=$1
goos=$2
goarch=$3
tag=$4
tree_was_dirty=$5

if [ "$goos" != "$(go env GOHOSTOS)" ] || [ "$goarch" != "$(go env GOHOSTARCH)" ]; then
	exit 0
fi

reported=$("$binary" version)
if [ "$reported" != "douse $tag" ]; then
	echo "$binary reports \"$reported\", want \"douse $tag\"" >&2
	exit 1
fi

if [ "$tree_was_dirty" != true ] && go version -m "$binary" | grep -q 'vcs\.modified=true'; then
	echo "$binary was built from modified sources (vcs.modified=true) although the tree was clean" >&2
	exit 1
fi
