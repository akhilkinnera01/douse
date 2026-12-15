#!/bin/sh
# Prints the body of the CHANGELOG.md entry for a release tag, which the release
# workflow publishes as the release notes. Fails unless exactly one
# "## [<tag>] - YYYY-MM-DD" heading exists and its entry is not empty, so a
# release cannot go out while its entry is missing or still says Unreleased.
#
# Usage: changelog-entry.sh <tag> [changelog]
set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
	echo "usage: $0 <tag> [changelog]" >&2
	exit 2
fi
tag=$1
changelog=${2:-CHANGELOG.md}

awk -v tag="$tag" '
	BEGIN { heading = "## [" tag "]" }
	/^## / {
		if (in_entry) { in_entry = 0; done = 1 }
		if (index($0, heading) == 1) {
			count++
			date = $0
			sub(/^## \[[^]]*\] - /, "", date)
			if (date !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/) { undated = $0 }
			if (!done) { in_entry = 1 }
			next
		}
	}
	in_entry { lines[++n] = $0 }
	END {
		if (count == 0) {
			printf "%s has no entry for %s\n", FILENAME, tag > "/dev/stderr"
			exit 1
		}
		if (count > 1) {
			printf "%s has %d entries for %s\n", FILENAME, count, tag > "/dev/stderr"
			exit 1
		}
		if (undated != "") {
			printf "%s: \"%s\" needs a release date (## [%s] - YYYY-MM-DD)\n", FILENAME, undated, tag > "/dev/stderr"
			exit 1
		}
		first = 1
		while (first <= n && lines[first] ~ /^[ \t]*$/) first++
		last = n
		while (last >= first && (lines[last] ~ /^[ \t]*$/ || lines[last] == "---")) last--
		if (first > last) {
			printf "%s: the entry for %s is empty\n", FILENAME, tag > "/dev/stderr"
			exit 1
		}
		for (i = first; i <= last; i++) print lines[i]
	}
' "$changelog"
