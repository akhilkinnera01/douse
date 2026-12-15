#!/bin/sh
# Install, upgrade or remove douse from a published GitHub release.
#
# Verify this script before you run it: every release lists it in
# checksums.txt, and docs/INSTALL.md shows the commands. Run
# "sh install.sh --help" for the options.
#
# The script downloads the release archive and checksums.txt, checks the
# archive's SHA-256 against checksums.txt (and the cosign signature on
# checksums.txt when cosign v3 or later is installed), and only then puts the
# douse binary in place. It never needs root and never edits your shell
# startup files.
#
# Everything runs from main at the end of the file, so a partial download of
# this script cannot run half of it.

set -u
LC_ALL=C
export LC_ALL
unset CDPATH

repo=akhilkinnera01/douse
default_base_url=https://github.com/$repo/releases/download
default_api_url=https://api.github.com/repos/$repo/releases/latest
signer_prefix=https://github.com/$repo/.github/workflows/release.yml@refs/tags/
signer_issuer=https://token.actions.githubusercontent.com

tmp=
staged=

usage() {
	cat <<'EOF'
Install douse from a published GitHub release into a directory on your PATH.

Usage: sh install.sh [options]

Options:
  --version VERSION      release to install, such as v1.2.0 (default: latest)
  --dir DIR              install directory (default: $HOME/.local/bin)
  --uninstall            remove douse from the install directory
  --verify-signature     require a valid cosign signature on checksums.txt
  --no-verify-signature  skip the cosign check even when cosign is installed
  --base-url URL         download releases from this mirror instead of GitHub
  --api-url URL          look up the latest release at this URL instead
  -h, --help             show this help

Running the script again with a newer --version (or none) upgrades douse in
place. The script needs curl or wget, tar with gzip, and sha256sum, shasum or
openssl. It never needs root and never edits your shell startup files.
EOF
}

say() {
	printf '%s\n' "$*"
}

warn() {
	printf 'douse installer: warning: %s\n' "$*" >&2
}

die() {
	printf 'douse installer: error: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	if [ -n "$staged" ]; then
		rm -f "$staged"
	fi
	if [ -n "$tmp" ]; then
		rm -rf "$tmp"
	fi
}

# valid_tag accepts release tags such as v1.2.0 and v1.3.0-rc.1. The tag ends
# up in URLs and file names, so nothing else gets through.
valid_tag() {
	case $1 in
	v*) ;;
	*) return 1 ;;
	esac
	case $1 in
	*[!0-9A-Za-z.-]*) return 1 ;;
	esac
	printf '%s\n' "$1" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$'
}

# check_url refuses plain http except on the loopback interface, which the
# offline tests and local mirrors use.
check_url() {
	case $2 in
	*[[:space:]]* | *[[:cntrl:]]*)
		die "$1 contains spaces or control characters: $2"
		;;
	https://?*) ;;
	http://*@*)
		die "$1 must not carry credentials in a plain http URL: $2"
		;;
	http://127.0.0.1 | http://127.0.0.1[:/]* | http://localhost | http://localhost[:/]* | http://\[::1\] | http://\[::1\][:/]*) ;;
	*)
		die "$1 must start with https:// (plain http is accepted only for 127.0.0.1, [::1] and localhost): $2"
		;;
	esac
}

pick_downloader() {
	if command -v curl >/dev/null 2>&1; then
		downloader=curl
	elif command -v wget >/dev/null 2>&1; then
		downloader=wget
	else
		die "this script needs curl or wget to download douse"
	fi
}

# fetch URL FILE [HEADER] downloads URL to FILE. curl may follow redirects only
# over the scheme of the original URL, so an https download cannot drop to http.
fetch() {
	case $1 in
	https://*) fetch_proto='=https' ;;
	*) fetch_proto='=http' ;;
	esac
	if [ "$downloader" = curl ]; then
		if [ $# -ge 3 ]; then
			curl --proto "$fetch_proto" --tlsv1.2 --fail --silent --show-error --location \
				--retry 3 --connect-timeout 30 --header "$3" --output "$2" "$1"
		else
			curl --proto "$fetch_proto" --tlsv1.2 --fail --silent --show-error --location \
				--retry 3 --connect-timeout 30 --output "$2" "$1"
		fi
	elif [ $# -ge 3 ]; then
		wget -q --header "$3" -O "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi
}

detect_platform() {
	kernel=$(uname -s)
	case $kernel in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	MINGW* | MSYS* | CYGWIN* | Windows_NT)
		die "on Windows, install douse with install.ps1 in PowerShell (see docs/INSTALL.md)"
		;;
	*)
		die "douse publishes no build for $kernel; build it from source (see docs/INSTALL.md)"
		;;
	esac
	machine=$(uname -m)
	# A shell running under Rosetta 2 reports x86_64 on Apple silicon. The
	# native arm64 build is the better choice there.
	if [ "$os" = darwin ] && [ "$machine" = x86_64 ] &&
		[ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
		machine=arm64
	fi
	case $machine in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*)
		die "douse publishes no build for $os on $machine; build it from source (see docs/INSTALL.md)"
		;;
	esac
}

resolve_latest() {
	fetch "$api_url" "$tmp/latest.json" 'Accept: application/vnd.github+json' ||
		die "could not look up the latest release at $api_url. GitHub allows 60 unauthenticated API requests an hour; name the release with --version to skip the lookup"
	# Split the JSON at commas and braces so the lookup works whether or not
	# the response is pretty-printed. Escaped quotes inside other strings, such
	# as the release notes, cannot match.
	latest=$(tr ',{}' '\n\n\n' <"$tmp/latest.json" |
		sed -n 's/^[[:space:]]*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' |
		head -n 1)
	[ -n "$latest" ] || die "the response from $api_url names no release tag"
	valid_tag "$latest" || die "the latest release has a tag that is not a douse version: $latest"
	tag=$latest
}

# sha256_of FILE sets digest to the lowercase SHA-256 of $tmp/FILE.
sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		digest=$(cd -- "$tmp" && sha256sum "$1") || return 1
		digest=${digest%% *}
	elif command -v shasum >/dev/null 2>&1; then
		digest=$(cd -- "$tmp" && shasum -a 256 "$1") || return 1
		digest=${digest%% *}
	elif command -v openssl >/dev/null 2>&1; then
		digest=$(cd -- "$tmp" && openssl dgst -sha256 "$1") || return 1
		digest=${digest##* }
	else
		die "no SHA-256 tool found, so the download cannot be verified. Install sha256sum (coreutils), shasum (perl) or openssl and run the script again"
	fi
	digest=$(printf '%s' "$digest" | tr 'A-F' 'a-f')
}

valid_digest() {
	case $1 in
	'' | *[!0-9a-f]*) return 1 ;;
	esac
	[ ${#1} -eq 64 ]
}

verify_checksum() {
	expected=$(awk -v name="$1" '$2 == name { count++; sum = $1 } END { if (count == 1) print sum }' "$tmp/checksums.txt")
	expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
	valid_digest "$expected" || die "checksums.txt for $tag has no single SHA-256 entry for $1"
	sha256_of "$1" || die "could not compute the SHA-256 of $1"
	valid_digest "$digest" || die "the SHA-256 tool printed an unexpected digest for $1"
	if [ "$digest" != "$expected" ]; then
		die "checksum mismatch for $1: checksums.txt lists $expected but the download hashes to $digest. Nothing was installed"
	fi
	say "Verified $1 against checksums.txt (SHA-256)."
}

# cosign_version prints the version that the cosign on PATH reports, such as
# v3.1.5, or nothing when it reports none.
cosign_version() {
	cosign version </dev/null 2>/dev/null |
		sed -n 's/^GitVersion:[[:space:]]*\(v\{0,1\}[0-9][0-9.]*\).*$/\1/p' |
		sed -n 1p
}

verify_signature() {
	if [ "$signature" = skip ]; then
		return
	fi
	if ! command -v cosign >/dev/null 2>&1; then
		if [ "$signature" = require ]; then
			die "--verify-signature needs cosign v3 on your PATH: https://docs.sigstore.dev/cosign/system_config/installation/"
		fi
		say "cosign is not installed, so the signature on checksums.txt was not checked (see docs/INSTALL.md)."
		return
	fi
	# Releases are signed with cosign v3, and older cosign releases do not
	# read its signature bundles by default. A cosign that reports no version
	# still gets to check the signature.
	cosign_ver=$(cosign_version)
	cosign_major=${cosign_ver#v}
	cosign_major=${cosign_major%%.*}
	if [ -n "$cosign_major" ] && [ "$cosign_major" -lt 3 ]; then
		if [ "$signature" = require ]; then
			die "--verify-signature needs cosign v3 on your PATH, but this cosign is $cosign_ver: https://docs.sigstore.dev/cosign/system_config/installation/"
		fi
		warn "this cosign is $cosign_ver, and checking the signature on checksums.txt needs v3 or later, so only the SHA-256 checksums were checked"
		return
	fi
	if ! fetch "$release_url/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json"; then
		if [ "$signature" = require ]; then
			die "could not download checksums.txt.sigstore.json for $tag, so its signature cannot be checked"
		fi
		warn "$tag has no checksums.txt.sigstore.json, so only the SHA-256 checksums were checked"
		return
	fi
	if ! cosign verify-blob \
		--bundle "$tmp/checksums.txt.sigstore.json" \
		--certificate-identity "$signer_prefix$tag" \
		--certificate-oidc-issuer "$signer_issuer" \
		"$tmp/checksums.txt" </dev/null >"$tmp/cosign.log" 2>&1; then
		cat "$tmp/cosign.log" >&2
		die "cosign could not verify that checksums.txt for $tag was signed by the douse release workflow. Nothing was installed"
	fi
	say "Verified the cosign signature on checksums.txt."
}

# check_binary runs the staged binary from the install directory, which also
# catches a directory on a filesystem mounted noexec. Programs the script runs
# read nothing from stdin, which holds the script itself when it is piped.
check_binary() {
	output=$("$1" version </dev/null 2>&1)
	status=$?
	first=$(printf '%s\n' "$output" | head -n 1)
	if [ "$status" -ne 0 ]; then
		die "the downloaded douse does not run here (exit status $status: $first). If $dir is on a filesystem mounted noexec, choose another --dir"
	fi
	case $first in
	"douse $tag" | "douse $tag "*) ;;
	*) die "the downloaded binary reports \"$first\" instead of \"douse $tag\". Nothing was installed" ;;
	esac
}

check_dir_name() {
	case $dir in
	*:*) die "$dir contains a colon, so it can never be on PATH; choose another --dir" ;;
	esac
}

# canonical_dir DIR prints DIR with symlinks resolved, or nothing.
canonical_dir() {
	(cd -- "$1" 2>/dev/null && pwd -P)
}

report_path() {
	on_path=no
	set -f
	saved_ifs=$IFS
	IFS=:
	for entry in ${PATH:-}; do
		case $entry in
		/*) ;;
		*) continue ;;
		esac
		if [ "$(canonical_dir "$entry")" = "$dir" ]; then
			on_path=yes
			break
		fi
	done
	IFS=$saved_ifs
	set +f
	if [ "$on_path" = no ]; then
		path_advice
		return
	fi
	found=$(command -v douse 2>/dev/null)
	if [ -n "$found" ]; then
		found_dir=${found%/*}
		if [ "$(canonical_dir "${found_dir:-/}")" != "$dir" ]; then
			warn "$found comes before $dir on your PATH, so the douse command still runs that copy. Remove it or put $dir earlier in PATH"
			return
		fi
	fi
	say "douse is on your PATH. Check it with: douse version"
}

path_advice() {
	case $dir in
	*[\"\$\`\\]*)
		say "$dir is not on your PATH. Add it to PATH in your shell's startup file, then open a new terminal."
		return
		;;
	esac
	shown=$dir
	home=
	if [ -n "${HOME:-}" ]; then
		home=$(canonical_dir "$HOME")
	fi
	if [ -n "$home" ] && [ "$home" != / ]; then
		case $dir in
		"$home"/*) shown="\$HOME/${dir#"$home"/}" ;;
		esac
	fi
	shell_name=${SHELL:-}
	shell_name=${shell_name##*/}
	say ""
	if [ "$shell_name" = fish ]; then
		say "$dir is not on your PATH yet. To use douse from new terminals, run this once in fish:"
		say ""
		say "    fish_add_path \"$shown\""
	else
		case $shell_name in
		zsh) rc='~/.zshrc' ;;
		bash)
			if [ "$os" = darwin ]; then
				rc='~/.bash_profile'
			else
				rc='~/.bashrc'
			fi
			;;
		*) rc='~/.profile' ;;
		esac
		say "$dir is not on your PATH yet. To use douse from new terminals, add this line to $rc:"
		say ""
		say "    export PATH=\"$shown:\$PATH\""
	fi
	say ""
	say "Then open a new terminal and check it with: douse version"
}

install_douse() {
	pick_downloader
	detect_platform
	if [ "$version" = latest ]; then
		resolve_latest
	else
		tag=v${version#v}
		valid_tag "$tag" || die "--version needs a release such as v1.2.0, not: $version"
	fi
	archive=douse_${tag#v}_${os}_${arch}.tar.gz
	release_url=$base_url/$tag
	say "Installing douse $tag for $os/$arch."

	fetch "$release_url/checksums.txt" "$tmp/checksums.txt" ||
		die "could not download checksums.txt from $release_url. Check that $tag is a published douse release"
	verify_signature
	fetch "$release_url/$archive" "$tmp/$archive" ||
		die "could not download $archive from $release_url. Check that $tag is published with a build for $os/$arch"
	verify_checksum "$archive"
	mkdir "$tmp/extract" || die "could not create a directory in $tmp"
	tar -xzf "$tmp/$archive" -C "$tmp/extract" douse || die "could not extract douse from $archive"
	if [ ! -f "$tmp/extract/douse" ] || [ -L "$tmp/extract/douse" ]; then
		die "$archive does not contain a douse binary"
	fi

	check_dir_name
	mkdir -p -- "$dir" || die "could not create $dir"
	dir=$(canonical_dir "$dir")
	[ -n "$dir" ] || die "could not open the install directory"
	check_dir_name
	[ -w "$dir" ] || die "you cannot write to $dir. Choose a directory you own with --dir; this script never needs root"
	target=$dir/douse
	if [ -d "$target" ]; then
		die "$target is a directory, not a douse binary"
	fi
	previous=
	if [ -f "$target" ]; then
		previous=$("$target" version </dev/null 2>/dev/null | sed -n '1s/^douse //p')
	fi

	# Stage the new binary next to the old one and rename it into place. The
	# rename is atomic, so a douse that is running keeps working and the next
	# douse command starts the new version.
	staged=$dir/.douse.$$.tmp
	cp "$tmp/extract/douse" "$staged" || die "could not write to $dir"
	chmod 755 "$staged" || die "could not make $staged executable"
	check_binary "$staged"
	mv -f "$staged" "$target" || die "could not move douse into place at $target"
	staged=

	if [ -z "$previous" ]; then
		say "Installed douse $tag at $target."
	elif [ "$previous" = "$tag" ]; then
		say "Reinstalled douse $tag at $target."
	else
		say "Updated douse from $previous to $tag at $target."
	fi
	if [ "$dir_given" = no ] && [ "$(id -u 2>/dev/null)" = 0 ]; then
		say "You ran this as root, so only root gets this copy. To install douse for every user, run it again with --dir /usr/local/bin."
	fi
	report_path
}

uninstall_douse() {
	if [ ! -d "$dir" ]; then
		say "douse is not installed in $dir."
		return
	fi
	dir=$(canonical_dir "$dir")
	[ -n "$dir" ] || die "could not open the install directory"
	target=$dir/douse
	for leftover in "$dir"/.douse.*.tmp; do
		if [ -f "$leftover" ]; then
			rm -f "$leftover"
		fi
	done
	if [ -d "$target" ] && [ ! -L "$target" ]; then
		die "$target is a directory, not a douse binary"
	fi
	if [ -e "$target" ] || [ -L "$target" ]; then
		rm -f "$target" || die "could not remove $target"
		say "Removed $target."
		say "If you added $dir to PATH only for douse, you can remove that line from your shell startup file."
	else
		say "douse is not installed in $dir."
	fi
	remaining=$(command -v douse 2>/dev/null)
	if [ -n "$remaining" ]; then
		warn "another douse is still on your PATH at $remaining"
	fi
	if [ -n "${HOME:-}" ]; then
		for data in "$HOME/.douse" "$HOME/.capgate"; do
			if [ -d "$data" ]; then
				say "Your douse data (audit log, approvals and cache) is still in $data. Delete it yourself if you no longer need it."
			fi
		done
	fi
}

need_value() {
	[ $# -ge 2 ] || die "$1 needs a value (see --help)"
}

main() {
	version=latest
	dir=
	dir_given=no
	action=install
	signature=auto
	base_url=$default_base_url
	api_url=$default_api_url
	while [ $# -gt 0 ]; do
		case $1 in
		--version=*) version=${1#*=} ;;
		--version)
			need_value "$@"
			version=$2
			shift
			;;
		--dir=*)
			dir=${1#*=}
			dir_given=yes
			;;
		--dir)
			need_value "$@"
			dir=$2
			dir_given=yes
			shift
			;;
		--base-url=*) base_url=${1#*=} ;;
		--base-url)
			need_value "$@"
			base_url=$2
			shift
			;;
		--api-url=*) api_url=${1#*=} ;;
		--api-url)
			need_value "$@"
			api_url=$2
			shift
			;;
		--uninstall) action=uninstall ;;
		--verify-signature | --no-verify-signature)
			wanted=require
			if [ "$1" = --no-verify-signature ]; then
				wanted=skip
			fi
			if [ "$signature" != auto ] && [ "$signature" != "$wanted" ]; then
				die "choose either --verify-signature or --no-verify-signature, not both"
			fi
			signature=$wanted
			;;
		-h | --help)
			usage
			exit 0
			;;
		*) die "unknown option: $1 (see --help)" ;;
		esac
		shift
	done

	if [ -z "$dir" ]; then
		[ "$dir_given" = no ] || die "--dir needs a directory"
		[ -n "${HOME:-}" ] || die "HOME is not set; choose an install directory with --dir"
		dir=$HOME/.local/bin
	fi
	if [ "$action" = uninstall ]; then
		uninstall_douse
		return
	fi
	base_url=${base_url%/}
	check_url --base-url "$base_url"
	check_url --api-url "$api_url"
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/douse-install.XXXXXX") || die "could not create a temporary directory"
	install_douse
}

trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
main ${1+"$@"}
