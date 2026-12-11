#!/bin/sh
# Copyright The k3sm Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# k3sm gen-1 installer:   curl -fsSL https://k3sm.io/install.sh | sh
#
# Canonical copy: https://raw.githubusercontent.com/k3sm-io/k3sm/main/install.sh
# (repo k3sm-io/k3sm, path install.sh). The served copy at
# https://k3sm.io/install.sh MUST stay byte-identical to this file; the two are
# compared before every site publish, so read either and get the same script.
#
# What it does: preflight (Apple silicon + macOS 26+) → resolve the release to
# install → fetch its tarball + checksums from GitHub Releases → sha256-verify
# → print the pre-escalation banner → run `sudo k3sm install` (the first-class
# installer: creates /Library/k3sm, the _k3sm user, and the io.k3sm.netd +
# io.k3sm.server LaunchDaemons). Re-running upgrades in place (both daemons
# restart briefly); pin K3SM_INSTALL_VERSION to repair without moving version.
#
# Which release: the newest STABLE one, via the releases/latest redirect. That
# redirect skips prereleases by design, so until the first stable tag exists it
# resolves nothing — and the script then falls back to the newest release of any
# kind (prereleases included) from the releases API. The fallback is unreachable
# once a stable release exists, so an -rc or -dev tag can never displace one.
#
# Configuration (env only):
#   K3SM_INSTALL_VERSION        release tag to install (v0.1.0 or 0.1.0); default:
#                               newest stable, else newest prerelease
#   K3SM_INSTALL_BASE_URL       default https://github.com/k3sm-io/k3sm/releases (https-only)
#   K3SM_INSTALL_DOWNLOAD_ONLY  =1: download + verify into the current dir; never runs sudo
#
# NOTE: external commands (sudo id curl sysctl sw_vers uname shasum tar) are
# invoked by BARE NAME deliberately — the installer acceptance gate substitutes
# them via PATH. Do not absolutize them "for hardening"; it breaks the gate.
#
# The checksum verify is same-origin INTEGRITY (the tarball matches the
# checksums file published beside it), not publisher identity. The binaries
# inside are Developer ID signed and notarized; `codesign --verify --strict
# /Library/k3sm/k3sm` checks that after install. The k3sm app is the other
# install channel, a signed, notarized disk image: https://k3sm.io/download/

set -eu

info() { printf '[k3sm-install] %s\n' "$*"; }
fatal() {
	printf '[k3sm-install] ERROR: %s\n' "$*" >&2
	exit 1
}

require_darwin_arm64() {
	[ "$(uname -s)" = "Darwin" ] || fatal "k3sm is macOS-only (this host reports $(uname -s))"
	# sysctl is authoritative: under Rosetta `uname -m` lies (reports x86_64 on
	# Apple silicon), and on Intel the hw.optional.arm64 key does not exist at
	# all — so require the literal "1" and fail closed on anything else.
	arm64="$(sysctl -n hw.optional.arm64 2>/dev/null || true)"
	[ "$arm64" = "1" ] || fatal "k3sm requires Apple silicon (arm64)"
	osver="$(sw_vers -productVersion 2>/dev/null || true)"
	osmajor="${osver%%.*}"
	case "$osmajor" in
	'' | *[!0-9]*) fatal "cannot determine the macOS version (sw_vers said: '$osver')" ;;
	esac
	[ "$osmajor" -ge 26 ] || fatal "k3sm requires macOS 26 or newer (found $osver)"
}

check_base_url() {
	case "$BASE_URL" in
	https://*) ;;
	# Loopback http is the acceptance gate's mock-server seam; every other http URL
	# is refused.
	http://127.0.0.1:* | http://127.0.0.1/* | 'http://[::1]:'* | 'http://[::1]/'*) ;;
	*) fatal "K3SM_INSTALL_BASE_URL must be https:// (got: $BASE_URL)" ;;
	esac
}

# Pin HTTPS fetches (and any redirects curl follows) to https:// only, while
# keeping the loopback HTTP seam working unpinned for hack/acceptance/installer-mocked.sh.
curl_fetch() {
	case "$BASE_URL" in
	https://*) curl --proto '=https' --proto-redir '=https' "$@" ;;
	*) curl "$@" ;;
	esac
}

# The releases API for $BASE_URL. The canonical github.com/<owner>/<repo>/releases
# maps to its api.github.com form; anything else (the loopback test mock, a
# mirror) is queried at BASE_URL itself, so one code path serves both.
api_base() {
	case "$BASE_URL" in
	https://github.com/*) printf 'https://api.github.com/repos/%s' "${BASE_URL#https://github.com/}" ;;
	*) printf '%s' "$BASE_URL" ;;
	esac
}

# A tag resolved off the network is pasted into a URL path and into two asset
# filenames. Accept only what a git version tag can legitimately carry, and
# refuse anything else outright rather than quoting it into safety.
valid_tag() {
	case "$1" in
	'' | -* | *[!A-Za-z0-9.+_-]*) return 1 ;;
	esac
	return 0
}

# The newest release of ANY kind, prereleases included.
#
# Only reached when the stable channel resolved nothing, which is exactly the
# pre-stable era: `releases/latest` skips prereleases by design, so before the
# first stable tag it lands on the releases index. Once a stable release exists
# it always wins and this never runs — an -rc or -dev tag can therefore never
# displace a stable one.
#
# The list endpoint is NOT ordered newest-first (observed on this repo: two
# prereleases come back oldest-first), so the winner is chosen by published_at
# rather than by position. tag_name / draft / published_at each occur exactly
# once per release and never inside the nested asset objects, so splitting on
# commas yields one clean token stream. Drafts carry a null published_at and
# are invisible to an unauthenticated caller anyway. Bounded to one page: a
# pre-stable repo does not have a hundred releases.
latest_any_tag() {
	curl_fetch -fsSL "$(api_base)?per_page=100" 2>/dev/null | tr ',' '\n' | awk -F'"' '
		$2 == "tag_name"     { tag = $4; skip = 0; next }
		$2 == "draft"        { if ($0 ~ /true/) skip = 1; next }
		$2 == "published_at" { if (!skip && $4 > best) { best = $4; want = tag } }
		END { if (want != "") print want }
	'
}

resolve_version() {
	if [ -n "${K3SM_INSTALL_VERSION:-}" ]; then
		TAG="$K3SM_INSTALL_VERSION"
	else
		TAG=""
		# The stable channel: releases/latest 302s to /tag/<tag>.
		eff="$(curl_fetch -fsSLI -o /dev/null -w '%{url_effective}' "$BASE_URL/latest" 2>/dev/null || true)"
		case "$eff" in
		*/tag/*) TAG="${eff##*/}" ;;
		esac
		# The pre-stable channel.
		[ -n "$TAG" ] || TAG="$(latest_any_tag)"
		[ -n "$TAG" ] || fatal "no k3sm release found at $BASE_URL: has a k3sm release been published yet?"
	fi
	valid_tag "$TAG" || fatal "refusing an unusable release tag: '$TAG'"
	# Normalize both directions: goreleaser's {{ .Version }} strips the leading
	# "v" (asset names carry 0.1.0), while the tag carries it (v0.1.0).
	case "$TAG" in
	v*) VERSION="${TAG#v}" ;;
	*)
		VERSION="$TAG"
		TAG="v$TAG"
		;;
	esac
	[ -n "$VERSION" ] || fatal "empty release version (K3SM_INSTALL_VERSION='$TAG'?)"
	ARCHIVE="k3sm_${VERSION}_darwin_arm64.tar.gz"
	CHECKSUMS="k3sm_${VERSION}_checksums.txt"
}

download_and_verify() {
	info "downloading $ARCHIVE ($TAG) from $BASE_URL"
	curl_fetch -fsSL -o "$STAGE/$ARCHIVE" "$BASE_URL/download/$TAG/$ARCHIVE" ||
		fatal "download failed: $BASE_URL/download/$TAG/$ARCHIVE: has that release been published yet?"
	curl_fetch -fsSL -o "$STAGE/$CHECKSUMS" "$BASE_URL/download/$TAG/$CHECKSUMS" ||
		fatal "checksums download failed: $BASE_URL/download/$TAG/$CHECKSUMS: has that release been published yet?"
	# Exact-field match (no regex, no substrings): the shasum -c line whose
	# second field IS the archive name. Hard-fail on a missing entry BEFORE
	# shasum ever runs — never rely on a tool's empty-input verdict.
	CHECKLINE="$(awk -v f="$ARCHIVE" '$2 == f' "$STAGE/$CHECKSUMS")"
	[ -n "$CHECKLINE" ] || fatal "checksums file has no entry for $ARCHIVE; refusing to install"
	(cd "$STAGE" && printf '%s\n' "$CHECKLINE" | shasum -a 256 -c - >/dev/null 2>&1) ||
		fatal "sha256 verification FAILED for $ARCHIVE; refusing to install"
	ARCHIVE_SHA256="${CHECKLINE%% *}"
	info "sha256 verified: $ARCHIVE_SHA256"
}

print_install_banner() {
	info "about to run: $1"
	info "  version:  $TAG"
	info "  sha256:   $ARCHIVE_SHA256"
	info "  installs: /Library/k3sm (root-owned), the _k3sm service user,"
	info "            LaunchDaemons io.k3sm.netd (root) + io.k3sm.server (_k3sm),"
	info "            a k3sm symlink in /usr/local/bin (an existing non-symlink there is never replaced),"
	info "            and an admin kubeconfig in your home directory"
}

fail_install() {
	printf '[k3sm-install] ERROR: k3sm install failed.\n' >&2
	if [ -x /Library/k3sm/k3sm ]; then
		printf '[k3sm-install]   A partial install is safe to retire: sudo /Library/k3sm/k3sm uninstall (idempotent).\n' >&2
		printf '[k3sm-install]   Diagnostics: /Library/k3sm/k3sm status, then /Library/k3sm/k3sm doctor; logs: /var/log/k3sm/\n' >&2
	else
		printf '[k3sm-install]   A partial install is safe to retire by downloading k3sm and running uninstall:\n' >&2
		printf '[k3sm-install]     curl -fsSL https://k3sm.io/install.sh | K3SM_INSTALL_DOWNLOAD_ONLY=1 sh && tar -xzf "%s" k3sm && sudo ./k3sm uninstall\n' "$ARCHIVE" >&2
		printf '[k3sm-install]   Logs (if any): /var/log/k3sm/\n' >&2
	fi
	exit 1
}

run_install() {
	if [ "$(id -u)" = "0" ]; then
		if [ -z "${SUDO_USER:-}" ] || [ "${SUDO_USER:-}" = "root" ]; then
			fatal "do not run this installer from a root shell (SUDO_USER is unset or root); run as your macOS login user: curl -fsSL https://k3sm.io/install.sh | sh"
		fi
		tar -xzf "$STAGE/$ARCHIVE" -C "$STAGE" || fatal "cannot extract $ARCHIVE"
		[ -x "$STAGE/k3sm" ] || fatal "archive did not contain an executable k3sm binary"
		# Already uid 0 under `curl ... | sudo sh`: SUDO_USER holds the login user
		# and invoking inner sudo would overwrite SUDO_USER=root.
		print_install_banner "$STAGE/k3sm install (SUDO_USER=$SUDO_USER)"
		if ! "$STAGE/k3sm" install; then
			fail_install
		fi
	else
		tar -xzf "$STAGE/$ARCHIVE" -C "$STAGE" || fatal "cannot extract $ARCHIVE"
		[ -x "$STAGE/k3sm" ] || fatal "archive did not contain an executable k3sm binary"
		# The pre-escalation banner prints BEFORE any sudo invocation, so consent
		# never depends on the password prompt firing (a cached sudo timestamp
		# skips the prompt entirely).
		print_install_banner "sudo $STAGE/k3sm install"
		# Under `curl … | sh` stdin is the script stream — never read from it.
		# sudo prompts on /dev/tty; require one unless credentials are cached.
		if ! sudo -n true 2>/dev/null; then
			(exec </dev/tty) 2>/dev/null || fatal "no terminal available for the sudo password prompt.
  Re-run in an interactive terminal, or download-and-verify only:
    curl -fsSL https://k3sm.io/install.sh | K3SM_INSTALL_DOWNLOAD_ONLY=1 sh"
		fi
		# install.go copies os.Executable() into /Library/k3sm, so deleting the
		# staging dir afterwards (the EXIT trap) is safe.
		if ! sudo "$STAGE/k3sm" install; then
			fail_install
		fi
	fi
	if command -v k3sm >/dev/null 2>&1; then
		info "installed. Try: k3sm status, then k3sm kubectl get nodes"
	else
		info "installed to /Library/k3sm; /usr/local/bin/k3sm is the launcher."
		info "  Open a new terminal, or add /usr/local/bin to PATH, then: k3sm status"
	fi
}

main() {
	BASE_URL="${K3SM_INSTALL_BASE_URL:-https://github.com/k3sm-io/k3sm/releases}"
	require_darwin_arm64
	check_base_url
	resolve_version
	STAGE="$(mktemp -d "${TMPDIR:-/tmp}/k3sm-install.XXXXXX")"
	trap 'rm -rf "$STAGE"' EXIT INT TERM
	download_and_verify
	if [ "${K3SM_INSTALL_DOWNLOAD_ONLY:-0}" = "1" ]; then
		cp "$STAGE/$ARCHIVE" "$STAGE/$CHECKSUMS" "$PWD/"
		info "verified $ARCHIVE left in $PWD (sha256 $ARCHIVE_SHA256)"
		info "next: tar -xzf $ARCHIVE && sudo ./k3sm install"
		exit 0
	fi
	run_install
}

main "$@"
