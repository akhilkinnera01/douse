#!/usr/bin/env bash
# Organization CI job for an npm repository enrolled in the douse rollout.
#
# The organization's required workflow runs this script from the central
# policy repository, in a checkout of the enrolled repository, so that the
# repository cannot change how it is checked. The script reads the
# repository's entry in rollout.json, verifies the douse release and the
# policy revision it pins, and then, by event:
#
#   pull_request  douse lockdiff of the change against the base branch, then
#                 the install
#   push          the install
#   schedule      an offline check of every locked package, the project
#                 approvals that expire soon, then the install
#
# The install is npm ci through douse run with npm's cache empty, so that
# douse inspects every tarball, and with --ignore-scripts, so that no code
# from the change or its packages runs in this job. The repository's own CI
# builds and tests the change as before.
#
# The stage in rollout.json decides what fails the job. In the audit stage
# findings are only recorded, in the warn stage they are shown as warnings,
# and in the enforce stage any finding or error fails the job. The install
# uses the audit-only profile until the enforce stage, and that profile still
# blocks a release the policy blocklists or that OSV lists as malware, so a
# blocked release fails the install in every stage.
#
# Environment:
#   DOUSE_ORG_POLICY_REPO  checkout of the central policy repository at the
#                          tip of its main branch, with full history
#   DOUSE_ORG_REPO         this repository's name as rollout.json lists it
#   DOUSE_ORG_EVENT        pull_request, push or schedule
#   DOUSE_ORG_BASE         revision of this repository whose project
#                          approvals are trusted (default origin/main)
#   DOUSE_ORG_RELEASES     douse releases, one directory per version holding
#                          checksums.txt, its cosign bundle
#                          checksums.txt.sigstore.json and the linux_amd64
#                          archive, as the release publishes them
#   DOUSE_ORG_VERIFY_SIGNATURE
#                          true (default) to verify the cosign signature on
#                          checksums.txt, which needs cosign v3 on PATH
#   DOUSE_ORG_OSV          true (default) or false
#   DOUSE_ORG_EXPIRY_WARN  seconds ahead of an approval's expiry to warn
#                          (default 1209600, 14 days)
#   DOUSE_ORG_ARTIFACTS    where to keep the reports (default
#                          $RUNNER_TEMP/artifacts)
#   RUNNER_TEMP            scratch directory of this job
#
# Exit status: 0 the job passed, 1 findings or an install that failed,
# 2 the job could not check the change (configuration, pins or douse).
set -euo pipefail

policy_repo=${DOUSE_ORG_POLICY_REPO:?}
repo=${DOUSE_ORG_REPO:?}
event=${DOUSE_ORG_EVENT:?}
base=${DOUSE_ORG_BASE:-origin/main}
releases=${DOUSE_ORG_RELEASES:?}
verify_signature=${DOUSE_ORG_VERIFY_SIGNATURE:-true}
osv=${DOUSE_ORG_OSV:-true}
expiry_warn=${DOUSE_ORG_EXPIRY_WARN:-1209600}
tmp=${RUNNER_TEMP:?}
artifacts=${DOUSE_ORG_ARTIFACTS:-$tmp/artifacts}
mkdir -p "$artifacts" "$tmp/bin"

# The identity that the douse release workflow signs checksums.txt with
# (keyless cosign, from the release workflow at the release's tag).
signer=https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v
signer_issuer=https://token.actions.githubusercontent.com

say() { printf 'ci: %s\n' "$*"; }
refuse() {
	printf '::error::%s\n' "$*"
	exit 2
}

case $event in
pull_request | push | schedule) ;;
*) refuse "unknown event \"$event\"" ;;
esac

# 1. This repository's entry in the rollout manifest at the tip of main.
manifest="$policy_repo/rollout.json"
entry=$(jq -ce --arg repo "$repo" '.repos[$repo] // empty' "$manifest") ||
	refuse "$repo is not enrolled in rollout.json"
stage=$(jq -r '.stage' <<<"$entry")
policy_ref=$(jq -r '.policy.ref' <<<"$entry")
policy_sha=$(jq -r '.policy.sha256' <<<"$entry")
version=$(jq -r '.douse.version' <<<"$entry")
checksums_sha=$(jq -r '.douse.checksums_sha256' <<<"$entry")
policy_path=$(jq -r '.policy_path' "$manifest")
case $stage in
audit | warn | enforce) ;;
*) refuse "unknown stage \"$stage\" for $repo in rollout.json" ;;
esac

# 2. The policy revision must be on the policy repository's main branch, so
#    that every policy in force went through its review. douse checks the
#    file's SHA-256 against the pin when it reads it.
commit=$(git -C "$policy_repo" rev-parse --verify --quiet "$policy_ref^{commit}") ||
	refuse "policy ref $policy_ref is not in the policy repository"
ref_label=${commit:0:12}
[ "$policy_ref" = "$commit" ] || ref_label="$policy_ref (${commit:0:12})"
git -C "$policy_repo" merge-base --is-ancestor "$commit" HEAD ||
	refuse "policy ref $ref_label is not on the policy repository's main branch"

# 3. The douse release: the pinned checksums.txt, its signature, then the
#    archive it lists.
release="$releases/$version"
[ -f "$release/checksums.txt" ] || refuse "douse $version is not in the release mirror"
got=$(sha256sum "$release/checksums.txt" | cut -d' ' -f1)
[ "$got" = "$checksums_sha" ] ||
	refuse "checksums.txt of douse $version has SHA-256 $got, not the pinned $checksums_sha"
if [ "$verify_signature" = true ]; then
	command -v cosign >/dev/null 2>&1 || refuse "cosign v3 is needed to verify the signature on checksums.txt"
	[ -f "$release/checksums.txt.sigstore.json" ] ||
		refuse "douse $version has no checksums.txt.sigstore.json"
	cosign verify-blob --bundle "$release/checksums.txt.sigstore.json" \
		--certificate-identity "$signer$version" --certificate-oidc-issuer "$signer_issuer" \
		"$release/checksums.txt" >"$artifacts/cosign.log" 2>&1 ||
		refuse "the signature on checksums.txt of douse $version does not verify"
	signature="signature verified"
else
	signature="signature not checked"
fi
asset="douse_${version}_linux_amd64.tar.gz"
want=$(awk -v a="$asset" '$2 == a { n++; sum = $1 } END { if (n == 1) print sum }' "$release/checksums.txt")
[ -n "$want" ] || refuse "checksums.txt of douse $version lists no single $asset"
[ -f "$release/$asset" ] || refuse "$asset is not in the release mirror"
have=$(sha256sum "$release/$asset" | cut -d' ' -f1)
[ "$have" = "$want" ] || refuse "$asset has SHA-256 $have, not the $want that checksums.txt lists"
tar -xzf "$release/$asset" -C "$tmp/bin" douse
export PATH="$tmp/bin:$PATH"

say "repository $repo, event $event, stage $stage"
say "douse $version (checksums.txt sha256 ${checksums_sha:0:12}, $signature), policy $policy_path at $ref_label, pinned sha256 ${policy_sha:0:12}"

policy_args=(--policy "$policy_repo/$policy_path" --policy-ref "$commit" --policy-sha256 "$policy_sha")

# The job's exit status: the worst outcome of its checks.
status=0
fail() {
	printf '::error::%s\n' "$2"
	if [ "$1" -gt "$status" ]; then status=$1; fi
}

# Prints the summary and the non-fast-lane verdicts of a lockdiff JSON report.
report_lockdiff() {
	local label=$1 file=$2 err=$3
	if jq -e 'has("items")' "$file" >/dev/null 2>&1; then
		jq -r --arg label "$label" '"\($label): \(.total_changed) changed, quarantined=\(.quarantined) warned=\(.warned) allowed=\(.allowed) errors=\(.errors), profile \(.profile)"' "$file"
		jq -r --arg label "$label" '"\($label): policy \(.policy.path) at \(.policy.commit[0:12]) sha256 \(.policy.sha256[0:12])"' "$file"
		jq -r --arg label "$label" '.project_approvals // empty | "\($label): approvals from \(.source): \(.entries) entries, \(.expired) expired\(if (.pending // []) | length > 0 then ", \(.pending | length) pending in \(.pending_source) and not honored" else "" end)"' "$file"
		jq -r '.items[] | select(.decision != "ALLOW_FAST_LANE") | "  \(.decision) \(.change.kind) \(.change.package)@\(.change.next_version // .change.prev_version): \(.reason)"' "$file"
	else
		printf '%s: %s\n' "$label" "$(tail -n 1 "$err")"
	fi
}

# Applies the stage to a check's exit status.
judge() {
	local what=$1 rc=$2
	case $rc in
	0) ;;
	1) case $stage in
		enforce) fail 1 "$what found blocking findings" ;;
		warn) printf '::warning::%s found findings; not enforced in the warn stage\n' "$what" ;;
		audit) say "$what found findings; recorded only, in the audit stage" ;;
		esac ;;
	*) case $stage in
		enforce) fail 2 "$what could not check this revision (exit $rc)" ;;
		*) printf '::warning::%s could not check this revision (exit %s); not enforced in the %s stage\n' "$what" "$rc" "$stage" ;;
		esac ;;
	esac
}

if [ "$event" = pull_request ]; then
	set +e
	douse lockdiff --base "$base" "${policy_args[@]}" --osv="$osv" --json \
		>"$artifacts/lockdiff.json" 2>"$artifacts/lockdiff.stderr"
	rc=$?
	set -e
	say "douse lockdiff exit $rc"
	report_lockdiff lockdiff "$artifacts/lockdiff.json" "$artifacts/lockdiff.stderr"
	judge "douse lockdiff" "$rc"
fi

if [ "$event" = schedule ]; then
	printf '{"lockfileVersion":3,"requires":true,"packages":{"":{}}}\n' >"$tmp/empty-lock.json"
	set +e
	douse lockdiff --offline "$tmp/empty-lock.json" package-lock.json --approvals-ref "$base" \
		"${policy_args[@]}" --json >"$artifacts/full-check.json" 2>"$artifacts/full-check.stderr"
	rc=$?
	set -e
	say "offline check of every locked package: douse lockdiff exit $rc"
	report_lockdiff full-check "$artifacts/full-check.json" "$artifacts/full-check.stderr"
	judge "the offline check" "$rc"
	if douse approvals list --ref "$base" --json >"$artifacts/approvals.json" 2>"$artifacts/approvals.stderr"; then
		jq -r --argjson warn "$expiry_warn" '.approvals[]? |
			((.expires_at | fromdateiso8601) - now) as $left |
			select($left < $warn) |
			if $left <= 0 then "::warning::approval of \(.package)@\(.version) by \(.approved_by) expired at \(.expires_at)"
			else "::warning::approval of \(.package)@\(.version) by \(.approved_by) expires at \(.expires_at), in \($left | floor) seconds" end' \
			"$artifacts/approvals.json"
	else
		judge "douse approvals list" 2
	fi
fi

# The install, through douse. Until the enforce stage, the audit-only profile
# turns capability quarantines into warnings.
profile_args=()
if [ "$stage" != enforce ]; then
	profile_args=(--profile audit-only)
fi
set +e
npm_config_cache="$tmp/npm-cache" douse run --approvals-ref "$base" "${policy_args[@]}" "${profile_args[@]}" \
	--osv="$osv" --data-dir "$tmp/douse" --log-format json -- npm ci --ignore-scripts --no-audit --no-fund \
	>"$artifacts/install.stdout" 2>"$artifacts/install.stderr"
rc=$?
set -e
[ -f "$tmp/douse/audit.jsonl" ] && cp "$tmp/douse/audit.jsonl" "$artifacts/audit.jsonl"
summary=$(grep '"event":"run_summary"' "$artifacts/install.stderr" | tail -n 1 || true)
if [ -z "$summary" ]; then
	# douse stopped before npm ran: a flag, the policy or another setting it
	# refused, whatever exit status that douse release gives it.
	reason=$(grep -h '"event":"run_config_rejected"' "$artifacts/install.stderr" | tail -n 1 | jq -r '.error // empty' || true)
	[ -n "$reason" ] || reason=$(tail -n 1 "$artifacts/install.stderr")
	fail 2 "douse run stopped before the install (exit $rc): $reason"
	exit "$status"
fi
jq -r '"install: douse run exit \(.exit_code), npm exit \(.child_exit_code), quarantined=\(.unresolved_quarantines) refused=\(.unresolved_refusals), profile \(.profile), policy sha256 \(.policy.sha256[0:12])"' <<<"$summary"
if [ -f "$artifacts/audit.jsonl" ]; then
	jq -r 'select(.decision != null and .decision != "ALLOW_FAST_LANE") |
		(.approval_source // "") as $src |
		"  \(.decision) \(.package)@\(.new_version): \(.reason)\(if $src != "" and (.reason | contains($src) | not) then " (approval from \($src))" else "" end)"' \
		"$artifacts/audit.jsonl"
	if [ "$stage" = warn ]; then
		jq -r 'select(.decision == "ALLOW_WARN" and (.reason | startswith("[audit-only] would quarantine"))) |
			"::warning::\(.package)@\(.new_version) would be quarantined in the enforce stage"' "$artifacts/audit.jsonl"
	fi
fi
case $rc in
0) say "install passed" ;;
1) fail 1 "the install failed: a package stayed quarantined, or npm failed" ;;
*) fail 2 "douse refused part of the install (exit $rc)" ;;
esac
exit "$status"
