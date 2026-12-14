#!/usr/bin/env bash
# Checks for a change to the central policy repository, run in its checkout
# before the change is merged.
#
#   1. Every douse release that rollout.json pins loads the policy file of the
#      checked-out revision, invoked as the organization job invokes it.
#   2. Every pin in rollout.json names a revision on main whose policy file
#      has the pinned SHA-256, and the release pinned with it loads it.
#   3. Preview: how the policy of the checked-out revision would judge the
#      lockfile on main of each enrolled repository, offline and without the
#      repository's project approvals (so the blocklist and lockfile-level
#      rules; capability rules need the tarballs), so that the owner sees
#      which repositories a change affects before re-pinning them.
#
# Environment:
#   DOUSE_ORG_RELEASES  douse releases, as for org-ci.sh
#   DOUSE_ORG_VERIFY_SIGNATURE
#                       true (default) to verify the cosign signature on each
#                       pinned checksums.txt, as for org-ci.sh
#   DOUSE_ORG_FLEET     space-separated name=git-url pairs of the enrolled
#                       repositories, for the preview (optional)
#   DOUSE_ORG_MAIN      the main branch to check pins against (default
#                       origin/main)
#
# Exit status: 0 when checks 1 and 2 pass, 1 when one of them fails, 2 when
# the checks cannot run. The preview never fails the job.
set -euo pipefail

releases=${DOUSE_ORG_RELEASES:?}
verify_signature=${DOUSE_ORG_VERIFY_SIGNATURE:-true}
fleet=${DOUSE_ORG_FLEET:-}
main=${DOUSE_ORG_MAIN:-origin/main}
manifest=rollout.json
policy_path=$(jq -r '.policy_path' "$manifest")
if [ "$verify_signature" = true ] && ! command -v cosign >/dev/null 2>&1; then
	echo "check-policy: cosign v3 is needed to verify the signatures on checksums.txt" >&2
	exit 2
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '{"lockfileVersion":3,"requires":true,"packages":{"":{}}}\n' >"$work/empty-lock.json"
failed=0

# Prints the path of the verified binary of a douse release, or fails and
# leaves the reason in $work/why.txt.
douse_bin() {
	local version=$1 checksums_sha=$2
	local release="$releases/$version" asset="douse_${version}_linux_amd64.tar.gz" got want
	if [ ! -f "$release/checksums.txt" ]; then
		echo "douse $version is not in the release mirror" >"$work/why.txt"
		return 1
	fi
	got=$(sha256sum "$release/checksums.txt" | cut -d' ' -f1)
	if [ "$got" != "$checksums_sha" ]; then
		echo "checksums.txt of douse $version has SHA-256 ${got:0:12}, not the pinned ${checksums_sha:0:12}" >"$work/why.txt"
		return 1
	fi
	if [ "$verify_signature" = true ] && ! cosign verify-blob --bundle "$release/checksums.txt.sigstore.json" \
		--certificate-identity "https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v$version" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		"$release/checksums.txt" >/dev/null 2>&1; then
		echo "the signature on checksums.txt of douse $version does not verify" >"$work/why.txt"
		return 1
	fi
	want=$(awk -v a="$asset" '$2 == a { n++; sum = $1 } END { if (n == 1) print sum }' "$release/checksums.txt")
	if [ -z "$want" ] || [ ! -f "$release/$asset" ] ||
		[ "$(sha256sum "$release/$asset" | cut -d' ' -f1)" != "$want" ]; then
		echo "$asset does not match checksums.txt" >"$work/why.txt"
		return 1
	fi
	mkdir -p "$work/bin/$version"
	tar -xzf "$release/$asset" -C "$work/bin/$version" douse
	printf '%s\n' "$work/bin/$version/douse"
}

# Loads the policy file at a revision with a release, as org-ci.sh does.
loads() {
	local bin=$1 rev=$2 sha=$3
	"$bin" lockdiff --offline "$work/empty-lock.json" "$work/empty-lock.json" \
		--policy "$PWD/$policy_path" --policy-ref "$rev" --policy-sha256 "$sha" --json \
		>"$work/out.json" 2>"$work/err.txt"
}

head_commit=$(git rev-parse HEAD)
head_sha=$(git show "HEAD:$policy_path" | sha256sum | cut -d' ' -f1)
echo "check-policy: $policy_path at ${head_commit:0:12} has sha256 $head_sha"

# 1. Each distinct pinned release loads the policy of this revision.
while IFS=$'\t' read -r version checksums_sha; do
	if ! bin=$(douse_bin "$version" "$checksums_sha"); then
		echo "check-policy: FAIL $(cat "$work/why.txt")"
		failed=1
	elif loads "$bin" HEAD "$head_sha"; then
		echo "check-policy: ok   douse $version loads the policy at ${head_commit:0:12}"
	else
		echo "check-policy: FAIL douse $version cannot load the policy at ${head_commit:0:12}: $(tail -n 1 "$work/err.txt")"
		failed=1
	fi
done < <(jq -r '[.repos[].douse] | unique | sort_by(.version)[] | [.version, .checksums_sha256] | @tsv' "$manifest")

# 2. Each pin.
while IFS=$'\t' read -r name ref sha version checksums_sha; do
	if ! commit=$(git rev-parse --verify --quiet "$ref^{commit}"); then
		echo "check-policy: FAIL $name pins $ref, which is not in this repository"
		failed=1
		continue
	fi
	label=${commit:0:12}
	[ "$ref" = "$commit" ] || label="$ref (${commit:0:12})"
	if ! git merge-base --is-ancestor "$commit" "$main"; then
		echo "check-policy: FAIL $name pins $label, which is not on $main"
		failed=1
	elif [ "$(git show "$commit:$policy_path" | sha256sum | cut -d' ' -f1)" != "$sha" ]; then
		echo "check-policy: FAIL $name pins sha256 ${sha:0:12} for $label, which is not the SHA-256 of its policy file"
		failed=1
	elif ! bin=$(douse_bin "$version" "$checksums_sha"); then
		echo "check-policy: FAIL $name: $(cat "$work/why.txt")"
		failed=1
	elif loads "$bin" "$commit" "$sha"; then
		echo "check-policy: ok   $name: $(jq -r --arg n "$name" '.repos[$n].stage' "$manifest") stage, policy $label, douse $version"
	else
		echo "check-policy: FAIL $name: douse $version cannot load the policy at $label: $(tail -n 1 "$work/err.txt")"
		failed=1
	fi
done < <(jq -r '.repos | to_entries[] | [.key, .value.policy.ref, .value.policy.sha256, .value.douse.version, .value.douse.checksums_sha256] | @tsv' "$manifest")

# 3. Preview over the enrolled repositories, with each one's pinned release,
#    when this change touches the policy file.
if git diff --quiet "$main" HEAD -- "$policy_path"; then
	fleet=
fi
for pair in $fleet; do
	name=${pair%%=*}
	url=${pair#*=}
	version=$(jq -r --arg n "$name" '.repos[$n].douse.version // empty' "$manifest")
	checksums_sha=$(jq -r --arg n "$name" '.repos[$n].douse.checksums_sha256 // empty' "$manifest")
	[ -n "$version" ] || continue
	bin=$(douse_bin "$version" "$checksums_sha") || continue
	clone="$work/fleet/${name//\//_}"
	git clone -q --no-checkout "$url" "$clone"
	git -C "$clone" show origin/main:package-lock.json >"$work/lock.json"
	set +e
	"$bin" lockdiff --offline "$work/empty-lock.json" "$work/lock.json" \
		--policy "$PWD/$policy_path" --policy-ref HEAD --policy-sha256 "$head_sha" --json \
		>"$work/preview.json" 2>"$work/err.txt"
	rc=$?
	set -e
	if [ "$rc" -le 1 ]; then
		jq -r --arg n "$name" '"preview: \($n): \(.total_changed) locked packages, quarantined=\(.quarantined) warned=\(.warned)"' "$work/preview.json"
		jq -r '.items[] | select(.decision == "QUARANTINE") | "preview:   QUARANTINE \(.change.package)@\(.change.next_version): \(.reason)"' "$work/preview.json"
	else
		echo "preview: $name: douse $version could not check: $(tail -n 1 "$work/err.txt")"
	fi
done

if [ "$failed" -ne 0 ]; then
	echo "check-policy: failed"
	exit 1
fi
echo "check-policy: passed"
