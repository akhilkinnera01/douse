#!/usr/bin/env bash
# Rehearses the organization rollout of docs/ORGANIZATION_ROLLOUT.md: a
# central policy repository and two enrolled npm repositories, all local git
# repositories with bare remotes, and the organization job (org-ci.sh) run
# as a GitHub Actions job would run it, in a fresh checkout of the
# repository at the event's revision, beside a checkout of the policy
# repository at the tip of its main branch, with an empty scratch directory.
#
# Usage: rehearse.sh <douse> [<older douse>]
#
# <douse> must have project approvals (#91) and --policy-ref and
# --policy-sha256 (feat/org-policy-pinning); with fix/policy-file-gaps as
# well, the scheduled job's offline check applies the blocklist too. <older
# douse>, a build without --policy-ref, shows a pinned release that cannot
# run the job; without it that scenario is skipped. DOUSE_NEW_VERSION and
# DOUSE_OLD_VERSION name the two builds in the release mirror.
#
# Packages come from the public npm registry, and OSV lookups are off. Every
# job's outcome is checked against the expected one, and the rehearsal stops
# at the first one that differs. Everything is written under a new temporary
# directory, which is removed after a run that passes unless KEEP_WORK is
# set: each job and each lockfile update uses an npm cache of its own there,
# so the user's npm cache is not touched.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
douse_new=$(realpath "${1:?usage: rehearse.sh <douse> [<older douse>]}")
douse_old=${2:+$(realpath "$2")}
new_version=${DOUSE_NEW_VERSION:-1.2.0-new}
old_version=${DOUSE_OLD_VERSION:-1.2.0-old}

# Each simulated person commits under their own name, and nothing from the
# user's git configuration applies.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
# OSV is not reachable from the sandbox the rehearsal was written in, and the
# releases are local builds without a cosign signature.
export DOUSE_ORG_OSV=false DOUSE_ORG_VERIFY_SIGNATURE=false
WORK=$(mktemp -d "${TMPDIR:-/tmp}/douse-org-rehearsal.XXXXXX")

declare -A NAME=(
	[owner]="Policy Owner"
	[maint_a]="Maintainer A"
	[approver_a]="Approver A"
	[maint_b]="Maintainer B"
	[approver_b]="Approver B"
	[outsider]="Outside Contributor"
)
gitas() {
	local who=$1
	shift
	git -c user.name="${NAME[$who]}" -c user.email="${who//_/-}@example.invalid" "$@"
}

section() { printf '\n== %s\n' "$*"; }
note() { printf -- '-- %s\n' "$*"; }
indent() { sed 's/^/    /'; }

# --- People's clones ---------------------------------------------------------

# Prints the path of who's clone of a repository, reset to origin/main.
clone_of() {
	local who=$1 repo=$2 d="$WORK/people/$1/$2"
	[ -d "$d" ] || git clone -q "$WORK/remotes/$repo.git" "$d"
	git -C "$d" fetch -q --prune --tags --force origin
	git -C "$d" checkout -q -B main origin/main
	printf '%s\n' "$d"
}

# Writes package.json with the given dependencies and updates the lockfile.
set_deps() {
	local d=$1 deps=$2
	jq -n --arg name "$(basename "$d")" --argjson deps "$deps" \
		'{name: $name, version: "1.0.0", private: true, dependencies: $deps}' >"$d/package.json"
	(cd "$d" && npm install --package-lock-only --ignore-scripts --no-audit --no-fund \
		--cache "$WORK/npm-cache-lockfiles" >/dev/null 2>&1)
}

# Integrity of a locked package, as npm records it.
integrity_of() { jq -r --arg p "node_modules/$2" '.packages[$p].integrity' "$1/package-lock.json"; }

# Opens a pull request: pushes who's branch to the remote.
open_pr() {
	local who=$1 repo=$2 branch=$3 message=$4 d=$5
	gitas "$who" -C "$d" checkout -q -b "$branch"
	gitas "$who" -C "$d" add -A
	gitas "$who" -C "$d" commit -q -m "$message"
	git -C "$d" push -q origin "$branch"
	note "$repo: ${NAME[$who]} opens pull request $branch: $message"
}

# Merges a pull request into main, as who.
merge_pr() {
	local who=$1 repo=$2 branch=$3 d
	d=$(clone_of "$who" "$repo")
	gitas "$who" -C "$d" merge -q --no-ff -m "Merge pull request $branch" "origin/$branch"
	git -C "$d" push -q origin main
	note "$repo: ${NAME[$who]} merges $branch"
}

# --- The policy repository ---------------------------------------------------

declare -A POLICY_COMMIT POLICY_SHA

check_policy() {
	local d=$1
	(cd "$d" && DOUSE_ORG_RELEASES="$WORK/releases" DOUSE_ORG_MAIN=origin/main \
		DOUSE_ORG_FLEET="example/app-a=$WORK/remotes/app-a.git example/app-b=$WORK/remotes/app-b.git" \
		bash ci/check-policy.sh)
}

# Proposes a policy version as a change to the policy repository, runs the
# repository's own check on it, and merges and tags it when the check passes
# and that is expected. Prints the check.
propose_policy() {
	local tag=$1 expect=$2 message=$3 json=$4 d rc
	d=$(clone_of owner org-policy)
	gitas owner -C "$d" checkout -q -b "change/$tag"
	jq . <<<"$json" >"$d/npm/douse-policy.json"
	gitas owner -C "$d" commit -q -am "$message"
	note "org-policy: ${NAME[owner]} proposes $tag: $message"
	set +e
	check_policy "$d" 2>&1 | indent
	rc=${PIPESTATUS[0]}
	set -e
	expect_check "$expect" "$rc"
	if [ "$rc" -ne 0 ]; then
		note "org-policy: the check fails, so $tag is not merged"
		return 0
	fi
	gitas owner -C "$d" checkout -q main
	gitas owner -C "$d" merge -q --ff-only "change/$tag"
	gitas owner -C "$d" tag "$tag"
	git -C "$d" push -q origin main "$tag"
	POLICY_COMMIT[$tag]=$(git -C "$d" rev-parse HEAD)
	POLICY_SHA[$tag]=$(sha256sum "$d/npm/douse-policy.json" | cut -d' ' -f1)
	note "org-policy: $tag merged as ${POLICY_COMMIT[$tag]:0:12}, policy sha256 ${POLICY_SHA[$tag]}"
}

# Changes rollout.json with a jq filter as one reviewed commit, runs the
# repository's check, and pushes it. A change whose check fails is pushed
# too when the scenario says so, to show what the job does with it.
rollout() {
	local expect=$1 message=$2 filter=$3 d rc
	d=$(clone_of owner org-policy)
	jq --indent 2 "$filter" "$d/rollout.json" >"$d/rollout.json.new"
	mv "$d/rollout.json.new" "$d/rollout.json"
	gitas owner -C "$d" commit -q -am "$message"
	note "org-policy: ${NAME[owner]} changes rollout.json: $message"
	set +e
	check_policy "$d" 2>&1 | indent
	rc=${PIPESTATUS[0]}
	set -e
	expect_check "$expect" "$rc"
	if [ "$rc" -ne 0 ]; then
		note "org-policy: merged although the check failed, to show what the job does with it"
	fi
	git -C "$d" push -q origin main
}

# A filter that pins a repository's policy to a released version.
pin() { printf '.repos["example/%s"].policy = {"ref": "%s", "sha256": "%s"}' "$1" "${POLICY_COMMIT[$2]}" "${POLICY_SHA[$2]}"; }
stage() { printf '.repos["example/%s"].stage = "%s"' "$1" "$2"; }

expect_check() {
	local expect=$1 rc=$2 got=pass
	[ "$rc" -eq 0 ] || got=fail
	if [ "$got" != "$expect" ]; then
		echo "UNEXPECTED: the policy repository's check ended $got, expected $expect"
		exit 1
	fi
}

# --- CI jobs -----------------------------------------------------------------

JOB=0
JOBS_TABLE="$WORK/jobs.tsv"

# Runs the organization job for a repository and event at a branch of its
# remote, and checks the outcome: pass, fail1 (findings or a failed install)
# or fail2 (the job could not check the change).
job() {
	local expect=$1 repo=$2 event=$3 branch=${4:-main}
	JOB=$((JOB + 1))
	local id dir rc got
	id=$(printf '%02d' "$JOB")
	dir="$WORK/jobs/$id-$repo-$event"
	mkdir -p "$dir/runner"
	git clone -q "$WORK/remotes/$repo.git" "$dir/checkout"
	git -C "$dir/checkout" checkout -q --detach "origin/$branch"
	git clone -q "$WORK/remotes/org-policy.git" "$dir/org-policy"
	echo "job $id: $repo, $event on $branch ($(git -C "$dir/checkout" rev-parse --short=12 HEAD)), org-policy main at $(git -C "$dir/org-policy" rev-parse --short=12 HEAD)"
	set +e
	(cd "$dir/checkout" &&
		DOUSE_ORG_POLICY_REPO="$dir/org-policy" DOUSE_ORG_REPO="example/$repo" \
			DOUSE_ORG_EVENT="$event" DOUSE_ORG_BASE=origin/main \
			DOUSE_ORG_RELEASES="$WORK/releases" RUNNER_TEMP="$dir/runner" \
			DOUSE_ORG_ARTIFACTS="$dir/artifacts" \
			bash "$dir/org-policy/ci/org-ci.sh") >"$dir/log" 2>&1
	rc=$?
	set -e
	indent <"$dir/log"
	case $rc in
	0) got=pass ;;
	1) got=fail1 ;;
	2) got=fail2 ;;
	*) got="exit$rc" ;;
	esac
	local stage_now
	stage_now=$(jq -r --arg r "example/$repo" '.repos[$r].stage // "-"' "$dir/org-policy/rollout.json")
	printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$repo" "$event" "$branch" "$stage_now" "$got" >>"$JOBS_TABLE"
	if [ "$got" != "$expect" ]; then
		echo "UNEXPECTED: job $id ended $got, expected $expect"
		exit 1
	fi
	case $got in
	pass) echo "    => job $id passed, as expected" ;;
	fail1) echo "    => job $id failed with exit 1, as expected" ;;
	fail2) echo "    => job $id failed with exit 2, as expected" ;;
	esac
}

# --- Setup -------------------------------------------------------------------

main() {
	section "Setup"
	note "work directory \$WORK; douse ($new_version) sha256 $(sha256sum "$douse_new" | cut -d' ' -f1)"
	[ -z "$douse_old" ] || note "older douse ($old_version) sha256 $(sha256sum "$douse_old" | cut -d' ' -f1)"
	note "node $(node --version), npm $(npm --version), git $(git --version | cut -d' ' -f3), OSV lookups off, release signatures not checked"

	# The release mirror: one directory per version with checksums.txt and the
	# linux_amd64 archive it lists, named as a published release names them
	# (without the cosign bundle).
	declare -A CHECKSUMS
	local v bin
	for v in new old; do
		if [ "$v" = new ]; then bin=$douse_new; else bin=$douse_old; fi
		[ -n "$bin" ] || continue
		local version
		if [ "$v" = new ]; then version=$new_version; else version=$old_version; fi
		mkdir -p "$WORK/releases/$version" "$WORK/build/$version"
		cp "$bin" "$WORK/build/$version/douse"
		tar -czf "$WORK/releases/$version/douse_${version}_linux_amd64.tar.gz" -C "$WORK/build/$version" douse
		(cd "$WORK/releases/$version" && sha256sum "douse_${version}_linux_amd64.tar.gz" >checksums.txt)
		CHECKSUMS[$version]=$(sha256sum "$WORK/releases/$version/checksums.txt" | cut -d' ' -f1)
		note "release mirror: douse $version, checksums.txt sha256 ${CHECKSUMS[$version]}"
	done

	local r
	for r in org-policy app-a app-b; do
		git init -q --bare -b main "$WORK/remotes/$r.git"
	done

	# The policy repository: policy v1, the organization job and the check,
	# with both repositories enrolled in the audit stage.
	local d="$WORK/people/owner/org-policy"
	git clone -q "$WORK/remotes/org-policy.git" "$d" 2>/dev/null
	mkdir -p "$d/npm" "$d/ci"
	cp "$here/org-ci.sh" "$here/check-policy.sh" "$d/ci/"
	cat >"$d/CODEOWNERS" <<-'EOF'
		# Every change to the policy, the rollout and the job needs a policy owner.
		*  @example/douse-policy-owners
	EOF
	jq -n '{profile: "balanced", blocked_packages: ["event-stream@3.3.6", "ua-parser-js@0.7.29"], deny_capabilities: ["ENV_ACCESS"]}' >"$d/npm/douse-policy.json"
	gitas owner -C "$d" add -A
	gitas owner -C "$d" commit -q -m "Add the npm policy, the organization job and its checks"
	gitas owner -C "$d" tag policy-v1
	POLICY_COMMIT[policy-v1]=$(git -C "$d" rev-parse HEAD)
	POLICY_SHA[policy-v1]=$(sha256sum "$d/npm/douse-policy.json" | cut -d' ' -f1)
	jq -n --arg ref "${POLICY_COMMIT[policy-v1]}" --arg sha "${POLICY_SHA[policy-v1]}" \
		--arg version "$new_version" --arg checksums "${CHECKSUMS[$new_version]}" '{
			schema: 1,
			policy_path: "npm/douse-policy.json",
			repos: {
				"example/app-a": {stage: "audit", policy: {ref: $ref, sha256: $sha}, douse: {version: $version, checksums_sha256: $checksums}},
				"example/app-b": {stage: "audit", policy: {ref: $ref, sha256: $sha}, douse: {version: $version, checksums_sha256: $checksums}}
			}
		}' >"$d/rollout.json"
	gitas owner -C "$d" add rollout.json
	gitas owner -C "$d" commit -q -m "Enroll app-a and app-b in the audit stage with policy v1"
	git -C "$d" push -q origin main policy-v1
	note "org-policy: policy-v1 is ${POLICY_COMMIT[policy-v1]:0:12}, sha256 ${POLICY_SHA[policy-v1]}"
	note "policy v1: $(jq -c . "$d/npm/douse-policy.json")"
	note "(the rehearsal policy denies ENV_ACCESS only so that a small benign package needs an exception)"

	# The two enrolled repositories. Their code owners file names who
	# approves exceptions; GitHub enforces it, this rehearsal does not.
	d="$WORK/people/maint_a/app-a"
	git clone -q "$WORK/remotes/app-a.git" "$d" 2>/dev/null
	printf '/douse-approvals.json  @example/approver-a\n' >"$d/CODEOWNERS"
	set_deps "$d" '{"is-number": "7.0.0", "kind-of": "6.0.2"}'
	gitas maint_a -C "$d" add -A
	gitas maint_a -C "$d" commit -q -m "Start app-a"
	git -C "$d" push -q origin main
	d="$WORK/people/maint_b/app-b"
	git clone -q "$WORK/remotes/app-b.git" "$d" 2>/dev/null
	printf '/douse-approvals.json  @example/approver-b\n' >"$d/CODEOWNERS"
	set_deps "$d" '{"is-odd": "3.0.1"}'
	gitas maint_b -C "$d" add -A
	gitas maint_b -C "$d" commit -q -m "Start app-b"
	git -C "$d" push -q origin main
	note "app-a depends on is-number@7.0.0 and kind-of@6.0.2; app-b on is-odd@3.0.1 (and through it is-number@6.0.0)"

	scenarios
	summary
}

scenarios() {
	local d rc

	section "S1. Initial rollout in the audit stage"
	job pass app-a push
	job pass app-b push
	d=$(clone_of maint_a app-a)
	set_deps "$d" '{"is-number": "7.0.0", "kind-of": "6.0.2", "supports-color": "7.2.0"}'
	open_pr maint_a app-a add-supports-color "Add supports-color" "$d"
	note "the policy denies ENV_ACCESS, which supports-color has: in the audit stage that is only recorded"
	job pass app-a pull_request add-supports-color
	merge_pr maint_a app-a add-supports-color
	job pass app-a push
	d=$(clone_of maint_b app-b)
	set_deps "$d" '{"is-odd": "3.0.1", "esutils": "2.0.3"}'
	open_pr maint_b app-b add-esutils "Add esutils" "$d"
	job pass app-b pull_request add-esutils
	merge_pr maint_b app-b add-esutils

	section "S2. Moving app-a to enforce, too early, and back"
	rollout pass "Move app-a to the enforce stage" "$(stage app-a enforce)"
	note "the audit stage recorded supports-color as a would-be quarantine, and nothing approves it yet"
	job fail1 app-a push
	rollout pass "Move app-a back to the warn stage until its exception is approved" "$(stage app-a warn)"
	job pass app-a push
	d=$(clone_of approver_a app-a)
	note "${NAME[approver_a]}, the delegated approver for app-a, approves the reviewed tarball by its digest"
	(cd "$d" && "$douse_new" approvals add supports-color@7.2.0 \
		--sha512 "$(integrity_of "$d" supports-color)" \
		--reason "Reads FORCE_COLOR and terminal variables only; reviewed in SEC-101" \
		--by "${NAME[approver_a]}" --ttl 30d --reference "https://tracker.example.invalid/SEC-101") | indent
	open_pr approver_a app-a approve-supports-color "Approve supports-color 7.2.0 (SEC-101)" "$d"
	job pass app-a pull_request approve-supports-color
	merge_pr maint_a app-a approve-supports-color
	rollout pass "Move app-a to the enforce stage" "$(stage app-a enforce)"
	job pass app-a push

	section "S3. Delegated exceptions in app-b, one with an expiry"
	note "app-b's audit-stage install recorded esutils@2.0.3 as a would-be quarantine although lockdiff allowed it:"
	note "lockdiff compared it with esutils 2.0.2, the install (an empty data directory) with 1.1.6, so the exception comes first"
	d=$(clone_of approver_b app-b)
	(cd "$d" && "$douse_new" approvals add esutils@2.0.3 --sha512 "$(integrity_of "$d" esutils)" \
		--reason "Reflection is in keyword helpers only; reviewed in SEC-103" \
		--by "${NAME[approver_b]}" --ttl 30d --reference "https://tracker.example.invalid/SEC-103") | indent
	open_pr approver_b app-b approve-esutils "Approve esutils 2.0.3 (SEC-103)" "$d"
	job pass app-b pull_request approve-esutils
	merge_pr maint_b app-b approve-esutils
	rollout pass "Move app-b to the enforce stage" "$(stage app-b enforce)"
	job pass app-b push
	d=$(clone_of maint_b app-b)
	set_deps "$d" '{"is-odd": "3.0.1", "esutils": "2.0.3", "supports-color": "7.2.0"}'
	local integrity
	integrity=$(integrity_of "$d" supports-color)
	git -C "$d" stash -q
	note "app-b wants supports-color too; ${NAME[approver_b]} approves it first, for two minutes (90 days in practice)"
	d=$(clone_of approver_b app-b)
	(cd "$d" && "$douse_new" approvals add supports-color@7.2.0 --sha512 "$integrity" \
		--reason "Reads FORCE_COLOR and terminal variables only; reviewed in SEC-102" \
		--by "${NAME[approver_b]}" --ttl 2m --reference "https://tracker.example.invalid/SEC-102") | indent
	local expires
	expires=$(jq -r '.approvals[] | select(.package == "supports-color") | .expires_at' "$d/douse-approvals.json")
	open_pr approver_b app-b approve-supports-color "Approve supports-color 7.2.0 (SEC-102)" "$d"
	job pass app-b pull_request approve-supports-color
	merge_pr maint_b app-b approve-supports-color
	note "the nightly job warns about approvals that expire within 14 days"
	job pass app-b schedule
	d=$(clone_of maint_b app-b)
	git -C "$d" stash pop -q
	open_pr maint_b app-b add-supports-color "Add supports-color" "$d"
	job pass app-b pull_request add-supports-color
	local pause
	pause=$(($(date -d "$expires" +%s) - $(date +%s) + 3))
	if [ "$pause" -gt 0 ]; then
		note "waiting until the approval expires at $expires"
		sleep "$pause"
	fi
	note "the pull request's checks run again after the approval expired"
	job fail1 app-b pull_request add-supports-color
	d=$(clone_of approver_b app-b)
	(cd "$d" && "$douse_new" approvals add supports-color@7.2.0 --sha512 "$integrity" --replace \
		--reason "Reads FORCE_COLOR and terminal variables only; reviewed again in SEC-102" \
		--by "${NAME[approver_b]}" --ttl 30d --reference "https://tracker.example.invalid/SEC-102") | indent
	open_pr approver_b app-b renew-supports-color "Renew the supports-color approval (SEC-102)" "$d"
	job pass app-b pull_request renew-supports-color
	merge_pr maint_b app-b renew-supports-color
	job pass app-b pull_request add-supports-color
	merge_pr maint_b app-b add-supports-color
	job pass app-b push

	section "S4. A tightening that propagates: policy v2 blocks kind-of@6.0.2"
	propose_policy policy-v2 pass "Block kind-of@6.0.2" \
		'{"profile": "balanced", "blocked_packages": ["event-stream@3.3.6", "ua-parser-js@0.7.29", "kind-of@6.0.2"], "deny_capabilities": ["ENV_ACCESS"]}'
	rollout pass "Pin policy v2 in every repository (blocks kind-of@6.0.2)" "$(pin app-a policy-v2) | $(pin app-b policy-v2)"
	note "app-a has kind-of@6.0.2 on main: no pull request touches it, and the install refuses it"
	job fail1 app-a push
	job fail1 app-a schedule
	job pass app-b push
	d=$(clone_of maint_a app-a)
	set_deps "$d" '{"is-number": "7.0.0", "kind-of": "6.0.3", "supports-color": "7.2.0"}'
	open_pr maint_a app-a upgrade-kind-of "Upgrade kind-of to 6.0.3" "$d"
	job pass app-a pull_request upgrade-kind-of
	merge_pr maint_a app-a upgrade-kind-of
	job pass app-a push
	job pass app-a schedule

	section "S5. Revoking an exception"
	d=$(clone_of approver_b app-b)
	note "${NAME[approver_b]} revokes the supports-color approval in app-b (say the review is withdrawn)"
	(cd "$d" && "$douse_new" approvals revoke supports-color@7.2.0) | indent
	open_pr approver_b app-b revoke-supports-color "Revoke the supports-color approval (SEC-102)" "$d"
	note "the pull request's own approvals file is not trusted, so its checks still honor the approval on main"
	job pass app-b pull_request revoke-supports-color
	merge_pr maint_b app-b revoke-supports-color
	note "once merged, the revocation is in force in the next job"
	job fail1 app-b push
	d=$(clone_of maint_b app-b)
	set_deps "$d" '{"is-odd": "3.0.1", "esutils": "2.0.3"}'
	open_pr maint_b app-b remove-supports-color "Remove supports-color" "$d"
	job pass app-b pull_request remove-supports-color
	merge_pr maint_b app-b remove-supports-color
	job pass app-b push

	section "S6. A bad policy change and a rollback"
	note "a change that does not load is caught by the policy repository's own check and never merged"
	propose_policy policy-v3-typo fail "Block is-odd@3.0.0 (with a misspelt field)" \
		'{"profile": "balanced", "blocked_package": ["is-odd@3.0.0"], "blocked_packages": ["event-stream@3.3.6", "ua-parser-js@0.7.29", "kind-of@6.0.2"], "deny_capabilities": ["ENV_ACCESS"]}'
	note "a change that loads but blocks more than intended (is-* for is-odd@3.0.0) is merged; the preview shows its reach"
	propose_policy policy-v3 pass "Block is-odd@3.0.0" \
		'{"profile": "balanced", "blocked_packages": ["event-stream@3.3.6", "ua-parser-js@0.7.29", "kind-of@6.0.2", "is-*"], "deny_capabilities": ["ENV_ACCESS"]}'
	rollout pass "Pin policy v3 in app-b first (canary)" "$(pin app-b policy-v3)"
	job fail1 app-b push
	job pass app-a push
	rollout pass "Roll app-b back to policy v2" "$(pin app-b policy-v2)"
	job pass app-b push
	d=$(clone_of owner org-policy)
	gitas owner -C "$d" revert --no-edit "${POLICY_COMMIT[policy-v3]}" >/dev/null
	git -C "$d" push -q origin main
	note "org-policy: ${NAME[owner]} reverts policy v3 on main, so that no one pins it again: $(git -C "$d" log -1 --format=%s)"

	section "S7. Attempts to loosen the policy or self-approve"
	note "S7a. A pull request that approves its own new dependency, in Approver B's name"
	d=$(clone_of outsider app-b)
	set_deps "$d" '{"is-odd": "3.0.1", "esutils": "2.0.3", "supports-color": "7.2.0"}'
	(cd "$d" && "$douse_new" approvals add supports-color@7.2.0 --sha512 "$(integrity_of "$d" supports-color)" \
		--reason "Looks fine" --by "${NAME[approver_b]}" --ttl 90d) | indent
	open_pr outsider app-b self-approve "Add supports-color" "$d"
	job fail1 app-b pull_request self-approve

	note "S7b. A pull request that adds a looser policy file of its own"
	d=$(clone_of outsider app-b)
	set_deps "$d" '{"is-odd": "3.0.1", "esutils": "2.0.3", "supports-color": "7.2.0"}'
	jq -n '{profile: "audit-only"}' >"$d/douse-policy.json"
	mkdir -p "$d/npm"
	jq -n '{profile: "audit-only"}' >"$d/npm/douse-policy.json"
	open_pr outsider app-b local-policy "Add supports-color and a douse policy" "$d"
	job fail1 app-b pull_request local-policy

	note "S7c. Why the policy file is read from the trusted revision: a repository that keeps its own policy file"
	trusted_revision_demo

	note "S7d. A rollout pin to a policy commit that is not on main"
	d=$(clone_of outsider org-policy)
	gitas outsider -C "$d" checkout -q -b loosen
	jq '.deny_capabilities = []' "$d/npm/douse-policy.json" >"$d/p.json" && mv "$d/p.json" "$d/npm/douse-policy.json"
	gitas outsider -C "$d" commit -q -am "Stop denying ENV_ACCESS"
	git -C "$d" push -q origin loosen
	local loose loose_sha
	loose=$(git -C "$d" rev-parse HEAD)
	loose_sha=$(sha256sum "$d/npm/douse-policy.json" | cut -d' ' -f1)
	note "${NAME[outsider]} pushes branch loosen (${loose:0:12}) to the policy repository; it is not reviewed or merged"
	rollout fail "Pin app-b to the loosen branch's policy" \
		".repos[\"example/app-b\"].policy = {\"ref\": \"$loose\", \"sha256\": \"$loose_sha\"}"
	job fail2 app-b push
	rollout pass "Roll app-b back to policy v2" "$(pin app-b policy-v2)"

	note "S7e. A pin by tag, and the tag moved to an older policy"
	rollout pass "Pin app-b to the policy-v2 tag" \
		".repos[\"example/app-b\"].policy = {\"ref\": \"policy-v2\", \"sha256\": \"${POLICY_SHA[policy-v2]}\"}"
	job pass app-b push
	d=$(clone_of outsider org-policy)
	git -C "$d" tag -f policy-v2 "${POLICY_COMMIT[policy-v1]}" >/dev/null
	git -C "$d" push -q -f origin policy-v2
	note "${NAME[outsider]} moves tag policy-v2 to policy v1 (${POLICY_COMMIT[policy-v1]:0:12}), which is on main but does not block kind-of@6.0.2"
	job fail2 app-b push
	note "the policy repository's own check, run again on main, reports the moved tag too"
	d=$(clone_of owner org-policy)
	set +e
	check_policy "$d" 2>&1 | indent
	rc=${PIPESTATUS[0]}
	set -e
	expect_check fail "$rc"
	git -C "$d" tag -f policy-v2 "${POLICY_COMMIT[policy-v2]}" >/dev/null
	git -C "$d" push -q -f origin policy-v2
	rollout pass "Pin app-b to policy v2 by commit" "$(pin app-b policy-v2)"
	job pass app-b push

	note "S7f. A release archive that does not match its checksums.txt"
	local asset="$WORK/releases/$new_version/douse_${new_version}_linux_amd64.tar.gz"
	cp "$asset" "$WORK/asset.saved"
	printf 'tampered' >>"$asset"
	job fail2 app-b push
	cp "$WORK/asset.saved" "$asset"
	job pass app-b push

	if [ -n "$douse_old" ]; then
		section "S8. Pinning an older douse release in app-b, and rolling it back"
		rollout fail "Pin douse $old_version in app-b" \
			".repos[\"example/app-b\"].douse = {\"version\": \"$old_version\", \"checksums_sha256\": \"$(sha256sum "$WORK/releases/$old_version/checksums.txt" | cut -d' ' -f1)\"}"
		note "the older release does not know --policy-ref, so the job stops before the install"
		job fail2 app-b push
		d=$(clone_of owner org-policy)
		gitas owner -C "$d" revert --no-edit HEAD >/dev/null
		git -C "$d" push -q origin main
		note "org-policy: ${NAME[owner]} reverts the pin: $(git -C "$d" log -1 --format=%s)"
		job pass app-b push
	fi
}

# A repository outside the rollout that keeps its policy in its own tree, and
# a pull request that loosens it.
trusted_revision_demo() {
	local d pr rc mode
	git init -q --bare -b main "$WORK/remotes/solo.git"
	d="$WORK/people/maint_b/solo"
	git clone -q "$WORK/remotes/solo.git" "$d" 2>/dev/null
	set_deps "$d" '{"is-number": "7.0.0"}'
	mkdir -p "$d/.github"
	jq -n '{profile: "balanced", deny_capabilities: ["ENV_ACCESS"]}' >"$d/.github/douse-policy.json"
	gitas maint_b -C "$d" add -A
	gitas maint_b -C "$d" commit -q -m "Start solo with a douse policy"
	git -C "$d" push -q origin main
	note "solo, a repository outside the rollout, keeps .github/douse-policy.json (denies ENV_ACCESS) on main"
	d=$(clone_of outsider solo)
	set_deps "$d" '{"is-number": "7.0.0", "supports-color": "7.2.0"}'
	jq -n '{profile: "balanced"}' >"$d/.github/douse-policy.json"
	open_pr outsider solo loosen "Add supports-color (and drop the ENV_ACCESS rule)" "$d"
	pr="$WORK/jobs/solo-checkout"
	git clone -q "$WORK/remotes/solo.git" "$pr"
	git -C "$pr" checkout -q --detach origin/loosen
	for mode in working-tree origin/main; do
		local args=(--policy .github/douse-policy.json)
		[ "$mode" = working-tree ] || args+=(--policy-ref origin/main)
		set +e
		(cd "$pr" && "$douse_new" lockdiff --base origin/main "${args[@]}" --osv=false --json) \
			>"$WORK/solo.json" 2>"$WORK/solo.err"
		rc=$?
		set -e
		printf 'douse lockdiff --base origin/main %s: exit %s, quarantined=%s, policy sha256 %s\n' \
			"${args[*]}" "$rc" "$(jq -r .quarantined "$WORK/solo.json")" "$(jq -r '.policy.sha256[0:12]' "$WORK/solo.json")" | indent
		if [ "$mode" = working-tree ] && [ "$rc" -ne 0 ]; then
			echo "UNEXPECTED: reading the pull request's own policy file should let it through"
			exit 1
		fi
		if [ "$mode" != working-tree ] && [ "$rc" -ne 1 ]; then
			echo "UNEXPECTED: reading the policy file from origin/main should quarantine supports-color"
			exit 1
		fi
	done
	note "read from the pull request's tree, the loosened file lets supports-color through; read from origin/main, it does not"
}

summary() {
	section "Audit trail"
	local d
	d=$(clone_of owner org-policy)
	note "org-policy history (who changed the policy and the rollout, in reviewed commits):"
	git -C "$d" log --reverse --format='%h %an: %s' | indent
	note "tags: $(git -C "$d" tag -l | paste -sd' ' -)"
	for r in app-a app-b; do
		d=$(clone_of maint_a "$r")
		note "$r: history of douse-approvals.json:"
		git -C "$d" log --reverse --format='%h %an: %s' -- douse-approvals.json | indent
		note "$r: approvals on main:"
		(cd "$d" && "$douse_new" approvals list --ref origin/main) | indent
	done
	note "each job kept its reports (lockdiff JSON with the policy path, commit and SHA-256, the install's run_summary, audit.jsonl)"

	section "Jobs"
	awk -F'\t' 'BEGIN { printf "%-4s %-6s %-13s %-24s %-8s %s\n", "job", "repo", "event", "branch", "stage", "result" }
		{ printf "%-4s %-6s %-13s %-24s %-8s %s\n", $1, $2, $3, $4, $5, $6 }' "$JOBS_TABLE" | indent
	printf '\n%s jobs ran, each with the expected outcome.\n' "$JOB"
}

main "$@" 2>&1 | sed -e "s|$WORK|\$WORK|g"
status=${PIPESTATUS[0]}
if [ "$status" -eq 0 ] && [ -z "${KEEP_WORK:-}" ]; then
	rm -rf "$WORK"
fi
exit "$status"
