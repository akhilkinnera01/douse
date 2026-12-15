#!/usr/bin/env bash
# Checks install.sh end to end the way docs/INSTALL.md tells people to use it:
# check the script against checksums.txt, install a release, open a new
# terminal that finds douse, run a protected npm install through it, upgrade
# to a newer release while douse is running, and uninstall. A local web server
# stands in for GitHub, so nothing comes from a published release.
#
# Usage: bash scripts/ci/installer-smoke.sh RELEASE_DIR TAG
#
# RELEASE_DIR holds a snapshot release (the archives, checksums.txt and the
# install scripts) whose binaries report TAG, such as v1.2.0. The newer
# release for the upgrade is built from this checkout with go. The npm install
# needs node and npm on PATH and reaches the public npm registry.
#
# Everything happens under a temporary HOME, so the real shell startup files,
# ~/.local/bin and ~/.douse are left alone.

set -euo pipefail

if [ $# -ne 2 ]; then
	echo "usage: $0 RELEASE_DIR TAG" >&2
	exit 2
fi
release=$(cd "$1" && pwd)
tag=$2
repo=$(cd "$(dirname "$0")/../.." && pwd)

case $(uname -s) in
Linux)
	os=linux
	shell_name=bash
	rc_name=.bashrc
	;;
Darwin)
	os=darwin
	shell_name=zsh
	rc_name=.zshrc
	;;
*)
	echo "installer smoke: $(uname -s) is not supported; Windows uses installer-smoke.ps1" >&2
	exit 1
	;;
esac
case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*)
	echo "installer smoke: no release build for $(uname -m)" >&2
	exit 1
	;;
esac
user_shell=$(command -v "$shell_name")
node_dir=$(dirname "$(command -v node)")

step() {
	printf '\n== %s\n' "$*"
}

fail() {
	echo "installer smoke: $*" >&2
	exit 1
}

# expect_line FILE LINE fails unless FILE has LINE as a whole line.
expect_line() {
	grep -Fqx -- "$2" "$1" || fail "expected the line \"$2\" in $1"
}

# sha256_check reads "digest  name" lines and checks the named files, the way
# docs/INSTALL.md checks install.sh on each system.
sha256_check() {
	if [ "$os" = darwin ]; then
		shasum -a 256 -c -
	else
		sha256sum -c -
	fi
}

sha256_line() {
	if [ "$os" = darwin ]; then
		shasum -a 256 "$1"
	else
		sha256sum "$1"
	fi
}

# The real paths matter: install.sh reports the install directory with
# symlinks resolved, and on macOS the temporary directory is under a symlink.
work=$(mktemp -d "${TMPDIR:-/tmp}/douse-installer-smoke.XXXXXX")
work=$(cd "$work" && pwd -P)
home=$work/home
site=$work/site
download=$work/download
project=$work/project
bin_dir=$home/.local/bin
server_pid=
douse_pid=

cleanup() {
	if [ -n "$douse_pid" ]; then
		kill "$douse_pid" 2>/dev/null || true
	fi
	if [ -n "$server_pid" ]; then
		kill "$server_pid" 2>/dev/null || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$home" "$site/api" "$site/releases/download/$tag" "$download" "$project" "$work/npm" "$work/build"
: >"$work/npm/user.npmrc"
: >"$work/npm/global.npmrc"
printf '%s\n' '{"name":"douse-ci-fixture","version":"1.0.0","private":true}' >"$project/package.json"

# A new terminal starts from a clean environment and reads the shell startup
# file. Proxy and certificate settings pass through, so the npm install also
# works behind a proxy.
fresh_env=(
	HOME="$home"
	PATH="$node_dir:/usr/bin:/bin"
	SHELL="$user_shell"
	TERM=dumb
	NPM_CONFIG_USERCONFIG="$work/npm/user.npmrc"
	NPM_CONFIG_GLOBALCONFIG="$work/npm/global.npmrc"
	NPM_CONFIG_REGISTRY=https://registry.npmjs.org/
	NPM_CONFIG_CACHE="$work/npm/cache"
	NPM_CONFIG_FETCH_RETRIES=0
	NPM_CONFIG_FETCH_TIMEOUT=30000
	NPM_CONFIG_IGNORE_SCRIPTS=true
	NPM_CONFIG_AUDIT=false
	NPM_CONFIG_FUND=false
)
for name in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy NO_PROXY no_proxy SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS; do
	eval "value=\${$name:-}"
	if [ -n "$value" ]; then
		fresh_env+=("$name=$value")
	fi
done

# in_new_terminal SCRIPT [ARG...] runs SCRIPT in an interactive shell started
# from that clean environment, like a newly opened terminal window.
in_new_terminal() {
	local script=$1
	shift
	env -i "${fresh_env[@]}" "$user_shell" -ic "$script" "$shell_name" ${1+"$@"} </dev/null
}

step "Serve the $tag release from a local web server"
# Only the files: a GoReleaser dist directory also holds build directories.
for file in "$release"/*; do
	if [ -f "$file" ]; then
		cp "$file" "$site/releases/download/$tag/"
	fi
done
for file in checksums.txt install.sh "douse_${tag#v}_${os}_${arch}.tar.gz"; do
	[ -f "$site/releases/download/$tag/$file" ] || fail "$release has no $file"
done
printf '{"tag_name": "%s"}\n' "$tag" >"$site/api/latest"
python3 -I -u -m http.server --bind 127.0.0.1 --directory "$site" 0 >"$work/server.log" 2>&1 &
server_pid=$!
port=
for _ in $(seq 1 100); do
	port=$(sed -n 's/^Serving HTTP on .* port \([0-9][0-9]*\) .*/\1/p' "$work/server.log")
	if [ -n "$port" ]; then
		break
	fi
	sleep 0.1
done
[ -n "$port" ] || fail "the web server did not start: $(cat "$work/server.log")"
base_url=http://127.0.0.1:$port/releases/download
api_url=http://127.0.0.1:$port/api/latest
curl -fsS "$api_url" >/dev/null

step "Download install.sh and checksums.txt and check the script"
cd "$download"
curl -fsSLO "$base_url/$tag/install.sh"
curl -fsSLO "$base_url/$tag/checksums.txt"
grep ' install.sh$' checksums.txt | sha256_check

# install_sh runs the checked script as the user would, with the mirror URLs
# pointing at the local server. It keeps this script's PATH, so the tools it
# runs are the same as in the rest of the job.
install_sh() {
	HOME=$home SHELL=$user_shell sh "$download/install.sh" "$@" </dev/null
}

step "A new terminal has no douse yet"
if in_new_terminal 'command -v douse' >/dev/null 2>&1; then
	fail "douse is on PATH before the install"
fi

step "Install $tag"
install_sh --version "$tag" --base-url "$base_url" --api-url "$api_url" | tee "$work/install.log"
expect_line "$work/install.log" "Verified douse_${tag#v}_${os}_${arch}.tar.gz against checksums.txt (SHA-256)."
expect_line "$work/install.log" "Installed douse $tag at $bin_dir/douse."
expect_line "$work/install.log" "$bin_dir is not on your PATH yet. To use douse from new terminals, add this line to ~/$rc_name:"

step "Add the line that install.sh printed to ~/$rc_name"
path_line=$(sed -n 's/^    \(export PATH=.*\)$/\1/p' "$work/install.log")
[ -n "$path_line" ] || fail "install.sh printed no export PATH line"
printf '%s\n' "$path_line" >>"$home/$rc_name"
cat "$home/$rc_name"

step "A new terminal finds douse $tag"
in_new_terminal 'command -v douse >"$1" && douse version >"$2"' "$work/which.txt" "$work/version.txt"
cat "$work/which.txt" "$work/version.txt"
expect_line "$work/which.txt" "$bin_dir/douse"
expect_line "$work/version.txt" "douse $tag"
# A plain sh with nothing but the install directory and the system tools on
# PATH, as scripts and CI jobs run it.
env -i HOME="$home" PATH="$bin_dir:/usr/bin:/bin" sh -c 'douse version' >"$work/sh-version.txt"
cat "$work/sh-version.txt"
expect_line "$work/sh-version.txt" "douse $tag"

step "douse protects an npm install in the new terminal"
in_new_terminal 'cd "$1" &&
	douse run -- npm install --save-exact --ignore-scripts --no-audit --no-fund semver@7.7.2 &&
	douse audit --json >"$2" &&
	node node_modules/semver/bin/semver.js 1.2.3 >"$3"' "$project" "$work/audit.json" "$work/semver.txt"
jq -r '.[] | select(.package == "semver") | "audit: \(.package)@\(.new_version) \(.decision)"' "$work/audit.json"
jq -e 'any(.[]; .package == "semver" and .new_version == "7.7.2" and
	(.decision == "ALLOW_FAST_LANE" or .decision == "ALLOW_WARN" or .decision == "ALLOW_APPROVED"))' \
	"$work/audit.json" >/dev/null || fail "douse recorded no allow decision for semver@7.7.2"
cat "$work/semver.txt"
expect_line "$work/semver.txt" 1.2.3
[ -d "$home/.douse" ] || fail "douse kept no data in ~/.douse"

next=$(printf '%s\n' "${tag%%-*}" | awk -F. '{ printf "%s.%s.%d", $1, $2, $3 + 1 }')
step "Publish $next, built from this checkout"
next_archive=douse_${next#v}_${os}_${arch}.tar.gz
mkdir -p "$site/releases/download/$next"
(cd "$repo" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$next" -o "$work/build/douse" ./cmd/douse)
tar -czf "$site/releases/download/$next/$next_archive" -C "$work/build" douse
(cd "$site/releases/download/$next" && sha256_line "$next_archive" >checksums.txt)
printf '{"tag_name": "%s"}\n' "$next" >"$site/api/latest"

step "Upgrade to the latest release while douse is running"
douse_port=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
"$bin_dir/douse" start --addr "127.0.0.1:$douse_port" --data-dir "$work/start-data" --osv=false >"$work/start.log" 2>&1 &
douse_pid=$!
for _ in $(seq 1 100); do
	if curl -fsS "http://127.0.0.1:$douse_port/healthz" >/dev/null 2>&1; then
		break
	fi
	sleep 0.1
done
curl -fsS "http://127.0.0.1:$douse_port/healthz" >/dev/null || fail "douse start did not come up: $(cat "$work/start.log")"
# The terminal that runs the upgrade has the install directory on PATH now.
PATH="$bin_dir:$PATH" install_sh --base-url "$base_url" --api-url "$api_url" | tee "$work/upgrade.log"
expect_line "$work/upgrade.log" "Verified $next_archive against checksums.txt (SHA-256)."
expect_line "$work/upgrade.log" "Updated douse from $tag to $next at $bin_dir/douse."
expect_line "$work/upgrade.log" "douse is on your PATH. Check it with: douse version"
curl -fsS "http://127.0.0.1:$douse_port/healthz" >/dev/null || fail "the running douse stopped during the upgrade"
kill "$douse_pid"
wait "$douse_pid" 2>/dev/null || true
douse_pid=
in_new_terminal 'douse version >"$1"' "$work/version.txt"
cat "$work/version.txt"
expect_line "$work/version.txt" "douse $next"

step "Uninstall"
install_sh --uninstall | tee "$work/uninstall.log"
expect_line "$work/uninstall.log" "Removed $bin_dir/douse."
expect_line "$work/uninstall.log" "Your douse data (audit log, approvals and cache) is still in $home/.douse. Delete it yourself if you no longer need it."
[ ! -e "$bin_dir/douse" ] || fail "$bin_dir/douse is still there"
[ -d "$home/.douse" ] || fail "the uninstall removed the douse data"
if in_new_terminal 'command -v douse' >/dev/null 2>&1; then
	fail "a new terminal still finds douse after the uninstall"
fi

step "install.sh installed, upgraded and removed douse $tag on $os/$arch"
