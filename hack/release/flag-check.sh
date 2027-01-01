#!/usr/bin/env bash
#
# flag-check.sh: refuse a release artifact that carries a development flag.
#
#   hack/release/flag-check.sh <file-or-tree>...
#   hack/release/flag-check.sh --config <goreleaser.yaml>
#   hack/release/flag-check.sh --self-test [--no-build]
#
# The checks are hack/release/lib/devflags.sh's, the ones stage.sh, sign.sh and
# publish.sh run. This entry point is the goreleaser build hook's, and the self-test's.
#
#   --self-test   the checks, the scrubbed environment, and the refusals of stage.sh,
#                 sign.sh and publish.sh, over fixtures; then real Go builds of a
#                 throwaway module, flagged and not. No network, no credentials.
#   --no-build    with --self-test: the fixture cases only, with no compiler
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck source=hack/release/lib/devflags.sh disable=SC1091
. "$HERE/lib/devflags.sh"

die() { echo "flag-check: $*" >&2; exit 1; }

self_test() {
	local build="$1" fails=0 passes=0 T out tag canary f
	T="$(mktemp -d -t k3sm-flag-check)"
	# shellcheck disable=SC2064 # expand now: T is local
	trap "chmod -R u+w '$T'; rm -rf '$T'" EXIT
	T="$(cd "$T" && pwd -P)"
	# Assembled here, so this file names no flag.
	tag="k3sm_""flag_release_selftest"
	canary="${DEVFLAG_CANARY_PREFIX}release_selftest:v1"
	ok() { echo "  ok   $1"; passes=$((passes + 1)); }
	bad() { echo "  FAIL $1"; fails=$((fails + 1)); [ -z "${out:-}" ] || printf '%s\n' "$out" | sed 's/^/       /'; }
	# passes <name> <command...>; refuses <name> <want-substring> <command...>
	passes() {
		local n="$1"; shift
		if out="$("$@" 2>&1)"; then ok "$n"; else bad "$n"; fi
	}
	refuses() {
		local n="$1" want="$2"; shift 2
		if out="$("$@" 2>&1)"; then bad "$n: accepted"; elif grep -qF -- "$want" <<<"$out"; then ok "$n"; else bad "$n: refused without naming '$want'"; fi
	}

	local own=k3sm.io/k3sm/cmd/k3sm up=k8s.io/kubernetes/cmd/kubectl fgo="$T/fixture/go" envlog="$T/go-env.log"
	devflag_fixture_go "$fgo" "$envlog"
	check() { GO="$fgo" devflag_problems "$1"; }
	# mk_tree <dir> [tags of k3sm] [text appended to k3sm]: a small staged set
	mk_tree() {
		devflag_fixture_bin "$1/k3sm" "$own" "${2:-}" "${3:-}"
		devflag_fixture_bin "$1/k3sm-execshim" k3sm.io/runtimed/cmd/k3sm-execshim
		devflag_fixture_bin "$1/k3sm-vmhost" k3sm.io/runtimed/cmd/k3sm-vmhost
		devflag_fixture_bin "$1/cp-payload/kubectl" "$up" providerless,selinux
		cat "$BASH" >"$1/libk3sm_pathrebase_shim.dylib"
		printf 'v1.0.0\n' >"$1/cp-payload/kube.version"
	}

	echo "==> the artifact check"
	mk_tree "$T/clean"; mk_tree "$T/tagged" "$tag"; mk_tree "$T/canary" "" "$canary"
	passes "a clean tree passes, its upstream binary recording tags of its own" check "$T/clean"
	refuses "a k3sm main built with a tag is refused" "k3sm: main $own was built with -tags=$tag" check "$T/tagged"
	refuses "a canary in a binary is refused" "k3sm: carries a development flag's canary" check "$T/canary"
	refuses "one binary is checked like a tree" "was built with -tags=$tag" check "$T/tagged/k3sm"
	f="$T/up-canary"; mk_tree "$f"; devflag_fixture_bin "$f/cp-payload/kubectl" "$up" "" "$canary"
	refuses "a canary in an upstream binary is refused" "cp-payload/kubectl: carries" check "$f"
	f="$T/up-tagged"; mk_tree "$f"; devflag_fixture_bin "$f/cp-payload/kubectl" "$up" "providerless,$tag"
	refuses "an upstream binary built with a development-flag tag is refused" "cp-payload/kubectl: main $up was built with -tags=providerless,$tag" check "$f"
	f="$T/text-canary"; mk_tree "$f"; printf '%s\n' "$canary" >"$f/cp-payload/kube.version"
	refuses "a canary in a text file is refused" "cp-payload/kube.version: carries" check "$f"
	f="$T/unlisted"; mk_tree "$f"; devflag_fixture_bin "$f/k3sm" command-line-arguments "$tag"
	refuses "a tagged main no list names is refused" "main command-line-arguments was built with" check "$f"
	f="$T/noinfo"; mk_tree "$f"; cat "$BASH" >"$f/k3sm"
	refuses "a Mach-O with no build info is refused" "k3sm: a Mach-O whose Go build info cannot be read" check "$f"
	f="$T/link"; mk_tree "$f"; ln -s ../tagged/k3sm "$f/other"
	refuses "a symlink is refused" "not a regular file" check "$f"
	mkdir "$T/empty"
	refuses "an empty tree is refused" "no file under" check "$T/empty"
	refuses "a missing tree is refused" "cannot walk" check "$T/no-such-tree"
	if [ "$(id -u)" != 0 ]; then
		f="$T/unreadable"; mk_tree "$f"; chmod 000 "$f/cp-payload/kube.version"
		refuses "an unreadable file is refused" "cp-payload/kube.version: cannot be read" check "$f"
	fi
	no_go() { GO="$T/no-such-go" devflag_problems "$T/clean"; }
	refuses "a missing go command is refused" "build info cannot be read" no_go

	echo "==> the scrubbed environment"
	# The caller's environment in every case here: GOFLAGS and the checksum settings
	# exported, and a stored GOFLAGS in the go env file under its HOME.
	local hh="$T/hostile-home"
	mkdir -p "$hh/Library/Application Support/go"
	printf 'GOFLAGS=-tags=%s\n' "$tag" >"$hh/Library/Application Support/go/env"
	hostile() {
		env "PATH=${hostile_path:-$PATH}" "HOME=$hh" "GOFLAGS=-tags=$tag" GOSUMDB=off GONOSUMDB='*' GOINSECURE='*' \
			GOPRIVATE='*' GOPROXY=direct CGO_CFLAGS=-DHOSTILE "GO=$T/no-such-go" "$@"
	}
	# shellcheck disable=SC2016 # expanded by the inner shell
	local inner='set -euo pipefail; . "$1"; work="$2"; shift 2; release_scrubbed "$work" "$@"'
	out="$(hostile bash -c "$inner" _ "$HERE/lib/devflags.sh" "$T/w1" env)" || true
	if [ "$(cut -d= -f1 <<<"$out" | LC_ALL=C sort | tr '\n' ' ')" = "GOCACHE GOENV GOMODCACHE GOPATH GOTOOLCHAIN HOME K3SM_RELEASE_ENV_ROOT PATH TMPDIR " ] &&
		grep -qx GOENV=off <<<"$out" && grep -qxF "HOME=$T/w1/home" <<<"$out"; then
		ok "a scrubbed command sees nine variables, GOENV=off and a private HOME among them"
	else bad "the scrubbed environment"; fi
	# shellcheck disable=SC2016 # expanded by the inner shell
	local probe='set -euo pipefail; . "$1"; release_env_problems'
	hostile_path="$T/fixture:$PATH"
	passes "the scrubbed environment passes its own check" \
		hostile bash -c "$inner" _ "$HERE/lib/devflags.sh" "$T/w1" bash -c "$probe" _ "$HERE/lib/devflags.sh"
	# The caller exports the directory suffix, and the first env on PATH puts it back into
	# a cleared environment, as a node may. It leaves a marker when it does, so the case
	# fails if release_scrubbed stops running it.
	mkdir -p "$T/node-env"
	cat >"$T/node-env/env" <<-'EOT'
		#!/bin/bash
		if [ "${1:-}" = -i ]; then : >"$0.ran"; shift; set -- -i DIRHELPER_USER_DIR_SUFFIX=x "$@"; fi
		exec /usr/bin/env "$@"
	EOT
	chmod 0755 "$T/node-env/env"
	out="$(hostile_path="$T/node-env:$hostile_path" hostile DIRHELPER_USER_DIR_SUFFIX=x bash -c "$inner" _ "$HERE/lib/devflags.sh" "$T/w1" /usr/bin/env 2>&1)" || true
	if [ -e "$T/node-env/env.ran" ] && grep -qx GOENV=off <<<"$out" && ! grep -q '^DIRHELPER_USER_DIR_SUFFIX=' <<<"$out"; then
		ok "a directory suffix the caller or the node sets does not reach a scrubbed command"
	else bad "the directory suffix in the scrubbed environment"; fi
	refuses "the caller's environment does not" "the environment carries GOFLAGS" \
		hostile bash -c "$probe" _ "$HERE/lib/devflags.sh"
	refuses "a GOFLAGS the go command still applies is named" "the go command's GOFLAGS is '-tags=$tag'" \
		hostile bash -c "$probe" _ "$HERE/lib/devflags.sh"

	echo "==> stage.sh"
	# It stops at the missing --cp-build, after the scrub and before any build.
	: >"$envlog"
	refuses "release staging refuses a GOFLAGS the caller exports" "the caller exports GOFLAGS='-tags=$tag'" \
		hostile "$HERE/stage.sh" "$T/stage-out" --release
	refuses "the goreleaser rehearsal refuses it too" "the caller exports GOFLAGS='-tags=$tag'" \
		hostile "$REPO_ROOT/hack/acceptance/goreleaser-snapshot.sh"
	refuses "release staging refuses a build tag as an argument" "unknown flag: -tags=$tag" \
		hostile env -u GOFLAGS "$HERE/stage.sh" "$T/stage-out" --release "-tags=$tag"
	refuses "release staging without a go command is refused" "go env GOFLAGS failed" \
		hostile env -u GOFLAGS PATH=/usr/bin:/bin "$HERE/stage.sh" "$T/stage-out" --release
	refuses "release staging gets through the scrub to its first check" "--release needs --cp-build" \
		hostile env -u GOFLAGS "$HERE/stage.sh" "$T/stage-out" --release
	if [ -s "$envlog" ] && grep -qx GOENV=off "$envlog" &&
		! grep -qE "^(GOFLAGS|GOSUMDB|GONOSUMDB|GOINSECURE|GOPRIVATE|GOPROXY|CGO_CFLAGS|GO)=" "$envlog" && ! grep -qxF "HOME=$hh" "$envlog"; then
		ok "no setting of the caller's reaches the go command of release staging"
	else out="$(cat "$envlog")"; bad "the environment of release staging"; fi
	refuses "a preset scrub marker does not skip the scrub" "the environment carries GOFLAGS" \
		hostile K3SM_STAGE_SCRUBBED=1 "$HERE/stage.sh" "$T/stage-out" --release
	# The marker preset in an environment that is otherwise the scrubbed one, so only the
	# private directories can tell them apart. preset <root> [VAR=value...]
	preset() {
		local r="$1"; shift
		env -i "PATH=$hostile_path" "HOME=$r/home" "GOCACHE=$r/gocache" "GOPATH=$r/gopath" "GOMODCACHE=$r/gopath/pkg/mod" \
			"TMPDIR=$T" GOENV=off GOTOOLCHAIN=local K3SM_STAGE_SCRUBBED=1 "K3SM_RELEASE_ENV_ROOT=$r" "$@" \
			/usr/bin/env -u DIRHELPER_USER_DIR_SUFFIX -- "$HERE/stage.sh" "$T/stage-out" --release
	}
	mk_root() { mkdir -p "$1/home" "$1/gocache" "$1/gopath"; chmod 700 "$1"; }
	local cc="$T/caller-cache" r="$T/preset"
	mkdir -p "$cc/mod/cache" "$cc/build"
	mk_root "$r"
	refuses "control: a preset marker over unused private directories is the scrubbed environment" "--release needs --cp-build" preset "$r"
	refuses "a preset marker without a private root is refused" "names no private release directory" preset "$r" K3SM_RELEASE_ENV_ROOT=
	refuses "a preset marker with the caller's module cache is refused" "GOMODCACHE is '$cc/mod'" preset "$r" "GOMODCACHE=$cc/mod"
	refuses "a preset marker with the caller's build cache is refused" "GOCACHE is '$cc/build'" preset "$r" "GOCACHE=$cc/build"
	refuses "a preset marker with the caller's GOPATH is refused" "GOPATH is '$cc'" preset "$r" "GOPATH=$cc"
	refuses "a preset marker with the caller's HOME is refused" "HOME is '$hh'" preset "$r" "HOME=$hh"
	refuses "a preset marker with another toolchain setting is refused" "the go command's GOTOOLCHAIN is 'go1.0.0'" preset "$r" GOTOOLCHAIN=go1.0.0
	refuses "a preset marker with a go env file is refused" "GOENV is '$hh/env', want 'off'" preset "$r" "GOENV=$hh/env"
	r="$T/preset-mod"; mk_root "$r"; mkdir -p "$r/gopath/pkg/mod/cache"
	refuses "a private root whose module cache is not empty is refused" "$r/gopath is not an empty directory" preset "$r"
	r="$T/preset-build"; mk_root "$r"; : >"$r/gocache/entry"
	refuses "a private root whose build cache is not empty is refused" "$r/gocache is not an empty directory" preset "$r"
	r="$T/preset-link"; mk_root "$r"; rmdir "$r/gocache"; ln -s "$cc/build" "$r/gocache"
	refuses "a private root that links to a caller's cache is refused" "$r/gocache is not an empty directory" preset "$r"
	r="$T/preset-open"; mk_root "$r"; chmod 755 "$r"
	refuses "a root other users can read is refused" "is not a private directory" preset "$r"
	# --verify-release over fixtures: the signature policy is answered from captured
	# text, so the flag check is what decides. A clean tree goes on to the next check.
	# The fixture go is the one on PATH; the caller's GO names one that hides every tag.
	local hiding="$T/hiding-go"
	printf '#!/usr/bin/env bash\n%q "$@" | grep -v -- -tags=\n' "$fgo" >"$hiding"
	chmod 0755 "$hiding"
	hidden_check() { GO="$hiding" devflag_problems "$1"; }
	passes "control: a go command that hides tags hides them from the check" hidden_check "$T/tagged"
	# shellcheck disable=SC2016 # the fake's own "$1"
	printf '#!/bin/sh\ncat %q >&2\n' "$HERE/testdata/codesign-devid-synthetic.txt" >"$T/fixture/codesign"
	chmod 0755 "$T/fixture/codesign"
	stage_verify() { PATH="$T/fixture:$PATH" CODESIGN="$T/fixture/codesign" GO="$hiding" "$HERE/stage.sh" "$@"; }
	refuses "--verify-release refuses a tagged tree, whatever GO names" "was built with -tags=$tag" stage_verify "$T/tagged" --verify-release ABCDE12345
	refuses "--verify-release refuses a canary" "carries a development flag's canary" stage_verify "$T/canary" --verify-release ABCDE12345
	out="$(stage_verify "$T/clean" --verify-release ABCDE12345 2>&1)" || true
	if grep -qF "==> verify completeness" <<<"$out" && ! grep -qF "stage: development flag" <<<"$out"; then ok "--verify-release takes a clean tree past the flag check"; else bad "--verify-release over a clean tree"; fi
	# --verify-only reaches the build info after the signature and minimum-OS checks, so
	# its tools answer those as well. verify_only <GO> <tree>
	local tools="$T/verify-tools"
	devflag_fixture_tools "$tools" "$HERE/testdata/codesign-devid-synthetic.txt"
	verify_only() { PATH="$tools:$PATH" CODESIGN=codesign GO="$1" "$HERE/stage.sh" "$2" --verify-only; }
	refuses "--verify-only refuses a flagged lab tree" "k3sm: build info carries a development-flag tag: $tag" verify_only go "$T/tagged"
	refuses "a GO that hides tags does not get a flagged tree past --verify-only" "k3sm: build info carries a development-flag tag: $tag" verify_only "$hiding" "$T/tagged"
	# Release staging itself needs real builds, so here only the order is checked.
	local at_check at_sign
	# shellcheck disable=SC2016 # literal lines of stage.sh
	at_check="$(grep -nxF $'\trefuse_dev_flags "$OUT"' "$HERE/stage.sh" | tail -n 1 | cut -d: -f1)"
	at_sign="$(grep -nxF 'echo "==> ad-hoc sign"' "$HERE/stage.sh" | cut -d: -f1)"
	out=""
	if [ -n "$at_check" ] && [ -n "$at_sign" ] && [ "$at_check" -lt "$at_sign" ] && [ $((at_sign - at_check)) -lt 20 ]; then ok "release staging checks the tree right before its first signature"; else bad "stage.sh order (check=$at_check sign=$at_sign)"; fi

	echo "==> sign.sh and publish.sh"
	if "$HERE/publish.sh" --self-test-flags; then ok "publish.sh --self-test-flags"; else out=""; bad "publish.sh --self-test-flags"; fi

	echo "==> the goreleaser config"
	local cfg="$REPO_ROOT/.goreleaser.yaml"
	passes "the committed config passes" devflag_config_problems "$cfg"
	# edited <name> <want> <sed program>
	edited() {
		sed "$3" "$cfg" >"$T/edited.yaml"
		refuses "$1" "$2" devflag_config_problems "$T/edited.yaml"
	}
	edited "a tags: key is refused" "names a build tag" $'s/^    flags:$/    tags: [x]\\\n    flags:/'
	edited "a -tags flag is refused" "names a build tag" 's/^      - -trimpath$/      - -tags=x/'
	edited "a GOFLAGS value is refused" "names a build tag or Go flag source: - GOFLAGS=-tags=x" 's/^      - GOFLAGS=$/      - GOFLAGS=-tags=x/'
	edited "a config without GOENV=off is refused" "'- GOENV=off' is there 0 time(s)" '/GOENV=off/d'
	edited "a config without the hook is refused" "flag-check.sh" '/flag-check.sh/d'

	if [ "$build" = 1 ]; then real_builds; else echo "==> real Go builds: not run (--no-build)"; fi

	echo
	echo "flag-check self-test: $passes passed, $fails failed"
	[ "$fails" -eq 0 ]
}

# real_builds: the same flagged source built as the caller would and as a release
# would. Uses self_test's variables and helpers. The first two builds are the positive
# controls: they prove the flag does reach a binary, and that the check sees it there.
real_builds() {
	local m="$T/mod"
	hostile_path="$PATH"
	echo "==> real Go builds of a throwaway module"
	command -v go >/dev/null 2>&1 || { out=""; bad "go is not on PATH"; return 0; }
	mkdir -p "$m/cmd/k3sm"
	printf 'module k3sm.io/k3sm\n\ngo 1.26\n' >"$m/go.mod"
	printf 'package main\n\nvar note = "plain"\n\nfunc main() { println(note) }\n' >"$m/cmd/k3sm/main.go"
	printf '//go:build %s\n\npackage main\n\nfunc init() { note = "%s" }\n' "$tag" "$canary" >"$m/cmd/k3sm/flagged.go"
	real_check() { GO=go devflag_problems "$1"; }
	in_mod() { (cd "$m" && "$@"); }
	local build=(go build -trimpath -ldflags "-s -w" -o)
	passes "control: a build under the caller's GOFLAGS succeeds" in_mod hostile GOWORK=off "${build[@]}" "$T/r-flags/k3sm" ./cmd/k3sm
	refuses "control: its tag is refused" "was built with -tags=$tag" real_check "$T/r-flags"
	refuses "control: its canary is refused" "carries a development flag's canary" real_check "$T/r-flags"
	passes "control: a build under a stored go env GOFLAGS succeeds" in_mod env -u GOFLAGS -u GOENV "HOME=$hh" "GOCACHE=$T/gocache" GOWORK=off "${build[@]}" "$T/r-stored/k3sm" ./cmd/k3sm
	refuses "control: it is refused too" "was built with -tags=$tag" real_check "$T/r-stored"
	passes "a scrubbed build under the same settings succeeds" \
		in_mod hostile bash -c "$inner" _ "$HERE/lib/devflags.sh" "$T/w2" env GOWORK=off "${build[@]}" "$T/r-clean/k3sm" ./cmd/k3sm
	passes "it carries no tag and no canary" real_check "$T/r-clean"
	# The payload step runs with the operator's HOME, for gh; GOENV=off still holds.
	passes "a scrubbed build with that HOME put back succeeds" \
		in_mod hostile bash -c "$inner" _ "$HERE/lib/devflags.sh" "$T/w2" env "HOME=$hh" GOWORK=off "${build[@]}" "$T/r-home/k3sm" ./cmd/k3sm
	passes "it carries no tag and no canary either" real_check "$T/r-home"
	passes "the real go command's scrubbed settings are the verified ones" \
		hostile bash -c "$inner" _ "$HERE/lib/devflags.sh" "$T/w3" bash -c "$probe" _ "$HERE/lib/devflags.sh"
	refuses "release staging refuses a GOFLAGS stored with go env -w" "a go env file sets GOFLAGS='-tags=$tag'" \
		hostile env -u GOFLAGS "$HERE/stage.sh" "$T/stage-out" --release
	refuses "with the real go command, release staging gets through the scrub" "--release needs --cp-build" \
		hostile env -u GOFLAGS "HOME=$T/plain-home" "$HERE/stage.sh" "$T/stage-out" --release
}

case "${1:-}" in
--self-test)
	case "$#:${2:-}" in
	1:) self_test 1 ;;
	2:--no-build) self_test 0 ;;
	*) die "usage: flag-check.sh --self-test [--no-build]" ;;
	esac
	;;
--config)
	[ "$#" -eq 2 ] || die "usage: flag-check.sh --config <goreleaser.yaml>"
	devflag_config_problems "$2" >&2 || die "$2 can put a development flag into a build (above)"
	;;
-h | --help) sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' ;;
"" | -*) die "usage: flag-check.sh <file-or-tree>... | --config <goreleaser.yaml> | --self-test [--no-build]" ;;
*)
	for path in "$@"; do
		devflag_problems "$path" >&2 || die "$path carries a development flag, or cannot be checked for one (above)"
	done
	;;
esac
