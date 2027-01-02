# shellcheck shell=bash
#
# devflags.sh: how the release path keeps development flags out of what ships.
# Sourced, never run. A development flag is compile-time only: a Go build tag, and
# in the flagged code a canary string beginning with DEVFLAG_CANARY_PREFIX.
#
#   release_caller_problems  run first in the caller's own environment: it sets no
#                            GOFLAGS, exported or stored with `go env -w`
#   release_scrubbed         run one command under an emptied environment, so no
#                            GOFLAGS, go env file or other setting of the caller's
#                            reaches a release build
#   release_env_problems     run first inside it: the environment is the scrubbed one,
#                            its private directories are unused, and the go command's
#                            effective settings are the verified ones
#   devflag_problems         a file or tree carries no canary, no binary was built with
#                            a development-flag tag, and no main k3sm owns with any tag
#   devflag_config_problems  the goreleaser config sets no tag and keeps both guards
#
# Callers: stage.sh, sign.sh, publish.sh, flag-check.sh (all in hack/release) and
# hack/acceptance/goreleaser-snapshot.sh. Every check prints one line per problem and
# returns 0 only when there are none; whatever it cannot read is a problem.
#
# The caller sets `set -euo pipefail`; nothing here changes shell options.

DEVFLAG_CANARY_PREFIX="k3sm-flag-canary:"

# How every development-flag build tag begins; pkg/version's featureFlagTagPrefix. Read
# from the build info's -tags setting, never searched for in a file's bytes: every k3sm
# binary holds this text as a constant.
DEVFLAG_TAG_PREFIX="k3sm_flag_"

# The Go mains a release holds, one import path per line. OWN_MAINS are built from
# k3sm's own modules and carry no build tag in a release. UPSTREAM_MAINS are built
# from upstream source and may record tags of their own, but no development-flag tag.
# stage.sh refuses any main in neither list; the tag check treats such a main as k3sm's.
# shellcheck disable=SC2034 # read by stage.sh
OWN_MAINS="k3sm.io/k3sm/cmd/k3sm
k3sm.io/runtimed/cmd/k3sm-execshim
k3sm.io/runtimed/cmd/k3sm-vmhost
k3sm.io/etcd-child"
UPSTREAM_MAINS="k8s.io/kubernetes/cmd/kube-apiserver
k8s.io/kubernetes/cmd/kube-scheduler
k8s.io/kubernetes/cmd/kube-controller-manager
k8s.io/kubernetes/cmd/kubectl
github.com/k3s-io/kine
go.etcd.io/etcd/etcdutl/v3
helm.sh/helm/v4/cmd/helm"

# The Mach-Os that are not Go binaries, by path relative to the tree: the two clang
# DYLD interposers. Every other Mach-O must carry Go build info.
NON_GO_MACHOS="libk3sm_pathrebase_shim.dylib
libk3sm_getaddrinfo_shim.dylib"

# ---- the environment ----------------------------------------------------------------

# release_caller_problems: non-zero, naming the source, when the caller sets GOFLAGS.
# release_scrubbed would drop it either way; whoever set it expects it to count, so a
# release stops and says so rather than build something else. The second question also
# covers a GOFLAGS in the toolchain's own go.env file.
release_caller_problems() {
	local got
	if [ -n "${GOFLAGS:-}" ]; then
		echo "    the caller exports GOFLAGS='$GOFLAGS'; unset it"; return 1
	fi
	if ! got="$(go env GOFLAGS 2>/dev/null)"; then
		echo "    go env GOFLAGS failed (is go on PATH?)"; return 1
	fi
	[ -z "$got" ] || { echo "    a go env file sets GOFLAGS='$got'; remove it with: go env -u GOFLAGS"; return 1; }
}

# release_scrubbed <work> <command...>: run the command under `env -i` with only the
# variables below. HOME, the Go caches and TMPDIR live in <work>, which the caller
# creates and removes (the module cache is written read-only). GOENV=off is what stops
# a setting stored with `go env -w`: unsetting GOFLAGS alone would let the stored one
# apply. The module proxy and checksum database variables are left unset, so they are
# the go command's defaults, and every module is fetched and verified afresh.
# PATH is the caller's, because it selects the pinned toolchain and the release tools;
# the caller's GOPATH/bin is appended last, where govulncheck may be installed.
# K3SM_RELEASE_ENV_ROOT names <work>, so release_env_problems can check the four
# directories against it.
# The second env is there because a node may put DIRHELPER_USER_DIR_SUFFIX back into a
# cleared environment, and release_env_problems refuses it.
release_scrubbed() {
	local work="$1" path="$PATH" gopath
	shift
	mkdir -p "$work/home" "$work/gocache" "$work/gopath" "$work/tmp" && chmod 700 "$work" || return 1
	gopath="$(go env GOPATH 2>/dev/null)" || gopath=""
	[ -z "$gopath" ] || path="$path:$gopath/bin"
	env -i \
		"PATH=$path" \
		"HOME=$work/home" \
		"GOCACHE=$work/gocache" \
		"GOPATH=$work/gopath" \
		"GOMODCACHE=$work/gopath/pkg/mod" \
		"TMPDIR=$work/tmp" \
		"K3SM_RELEASE_ENV_ROOT=$work" \
		GOENV=off \
		GOTOOLCHAIN=local \
		/usr/bin/env -u DIRHELPER_USER_DIR_SUFFIX -- "$@"
}

# release_dirs_problems: non-zero, naming each problem, unless HOME, GOCACHE, GOPATH
# and GOMODCACHE are release_scrubbed's directories under one private root and nothing
# has used them yet. An empty GOPATH is an empty module cache, which sits inside it.
# Whoever sets all this up by hand has made the same empty environment, no more.
release_dirs_problems() {
	local root="${K3SM_RELEASE_ENV_ROOT:-}" name want held bad=0
	case "$root" in
	/*) ;;
	*) echo "    the environment names no private release directory"; return 1 ;;
	esac
	if [ -L "$root" ] || [ ! -d "$root" ] || [ ! -O "$root" ] || [ "$(stat -f %Lp "$root")" != 700 ]; then
		echo "    $root is not a private directory of this user"; return 1
	fi
	while IFS='|' read -r name want; do
		[ "${!name:-}" = "$root/$want" ] || { echo "    $name is '${!name:-}', want the private $root/$want"; bad=1; }
	done <<-'EOT'
		HOME|home
		GOCACHE|gocache
		GOPATH|gopath
		GOMODCACHE|gopath/pkg/mod
	EOT
	for want in home gocache gopath; do
		if [ -L "$root/$want" ] || ! held="$(ls -A "$root/$want" 2>/dev/null)" || [ -n "$held" ]; then
			echo "    $root/$want is not an empty directory"; bad=1
		fi
	done
	return "$bad"
}

# release_env_problems [extra-name...]: non-zero, naming each problem, unless the
# exported variables are only release_scrubbed's, the shell's own and the extra names,
# the private directories pass release_dirs_problems, and the go command's effective
# settings are the verified defaults. The last part also covers the toolchain's own
# go.env file, which GOENV=off does not turn off. Run it before any other go command:
# one that has run may have written to the private directories.
release_env_problems() {
	local name want got bad=0 allowed
	allowed=" PATH HOME GOCACHE GOPATH GOMODCACHE TMPDIR K3SM_RELEASE_ENV_ROOT GOENV GOTOOLCHAIN PWD OLDPWD SHLVL _ __CF_USER_TEXT_ENCODING $* "
	# Word splitting on purpose: a name holds no space, and a loop fed from /dev/fd
	# would be skipped, and so pass, in a sandbox that refuses to open it.
	for name in $(compgen -e); do
		case "$allowed" in *" $name "*) ;; *) echo "    the environment carries $name"; bad=1 ;; esac
	done
	[ -z "$(declare -Fx)" ] || { echo "    the environment carries an exported shell function"; bad=1; }
	release_dirs_problems || bad=1
	# With GOENV=off the go command reports no env file, an empty GOENV. The variable
	# is checked as well, since a go command that finds no HOME reports the same.
	[ "${GOENV:-}" = off ] || { echo "    GOENV is '${GOENV:-}', want 'off'"; bad=1; }
	while IFS='|' read -r name want; do
		if ! got="$(go env "$name" 2>/dev/null)"; then
			echo "    go env $name failed"; bad=1
		elif [ "$got" != "$want" ]; then
			echo "    the go command's $name is '$got', want '$want'"; bad=1
		fi
	done <<-'EOT'
		GOENV|
		GOTOOLCHAIN|local
		GOFLAGS|
		GOPROXY|https://proxy.golang.org,direct
		GOSUMDB|sum.golang.org
		GONOSUMDB|
		GONOPROXY|
		GOPRIVATE|
		GOINSECURE|
	EOT
	return "$bad"
}

# ---- the artifacts ------------------------------------------------------------------

# devflag_tags: the development-flag tags in the `go version -m` output on stdin, one
# per line; nothing when there are none.
devflag_tags() {
	awk -v p="$DEVFLAG_TAG_PREFIX" '$1 == "build" && sub(/^[[:space:]]*build[[:space:]]+-tags=/, "") { n = split($0, t, /[, "]+/); for (i = 1; i <= n; i++) if (index(t[i], p) == 1) print t[i] }'
}

# devflag_problems <file-or-tree>: every regular file is searched for the canary
# prefix. For every Mach-O, `go version -m` (read, never executed) must report one main
# path and no development-flag tag, whoever's main it is, and unless UPSTREAM_MAINS
# names that path, no -tags build setting at all. A Mach-O without readable build info
# passes only when NON_GO_MACHOS names it, so a missing go command is a refusal.
# Anything that is neither a file nor a directory is refused, since the scan would pass
# over it.
devflag_problems() {
	local root="${1%/}" list f rel kind text main tags flags bad=0 rc
	if ! list="$(find "$root" ! -type f ! -type d 2>&1)"; then
		echo "    cannot walk $root: $list"; return 1
	fi
	[ -z "$list" ] || { printf '%s\n' "$list" | sed 's/^/    not a regular file: /'; bad=1; }
	list="$(find "$root" -type f | LC_ALL=C sort)" || { echo "    cannot walk $root"; return 1; }
	[ -n "$list" ] || { echo "    no file under $root"; return 1; }
	while IFS= read -r f; do
		if [ "$f" = "$root" ]; then rel="${f##*/}"; else rel="${f#"$root"/}"; fi
		rc=0
		LC_ALL=C grep -aqF -- "$DEVFLAG_CANARY_PREFIX" "$f" 2>/dev/null || rc=$?
		case "$rc" in
		0) echo "    $rel: carries a development flag's canary string"; bad=1 ;;
		1) ;;
		*) echo "    $rel: cannot be read for the canary scan"; bad=1; continue ;;
		esac
		kind="$(LC_ALL=C file -b -- "$f" 2>/dev/null)" || kind=""
		case "$kind" in
		*Mach-O*) ;;
		"" | "cannot open"* | "ERROR:"* | *"no read permission"*) echo "    $rel: file(1) cannot classify it"; bad=1; continue ;;
		*) continue ;;
		esac
		text="$(GOENV=off GOFLAGS='' GOTOOLCHAIN=local "${GO:-go}" version -m "$f" 2>/dev/null)" || text=""
		main="$(awk '$1 == "path" { print $2 }' <<<"$text")"
		if [ -z "$main" ]; then
			grep -qxF -- "$rel" <<<"$NON_GO_MACHOS" ||
				{ echo "    $rel: a Mach-O whose Go build info cannot be read (is go on PATH?)"; bad=1; }
			continue
		fi
		tags="$(awk '$1 == "build" && $2 ~ /^-tags(=|$)/ { print $2 }' <<<"$text")"
		[ -n "$tags" ] || continue
		# An upstream main may record tags of its own, but never a development-flag tag.
		flags="$(devflag_tags <<<"$text")" || flags="unreadable"
		if [ -z "$flags" ]; then
			# A main path of several lines matches as any of its lines would, so it is
			# compared whole.
			case $'\n'"$UPSTREAM_MAINS"$'\n' in *$'\n'"$main"$'\n'*) [ "$(grep -c . <<<"$main")" != 1 ] || continue ;; esac
		fi
		echo "    $rel: main $(paste -sd ' ' - <<<"$main") was built with $(paste -sd ' ' - <<<"$tags")"
		bad=1
	done <<<"$list"
	return "$bad"
}

# devflag_config_problems <goreleaser.yaml>: outside whole-line comments, the config
# names no build tag and no Go flag source, except the two lines that switch them off,
# and each build has those two lines and the flag-check.sh hook over what it built. A
# text check of the forms the file uses, not a YAML parser.
devflag_config_problems() {
	local cfg="$1" lines hits builds n want bad=0
	lines="$(grep -v '^[[:space:]]*#' "$cfg")" || { echo "    cannot read $cfg"; return 1; }
	builds="$(grep -cE '^[[:space:]]*(-[[:space:]]+)?main:' <<<"$lines" || true)"
	[ "$builds" -gt 0 ] || { echo "    no build with a main: in $cfg"; bad=1; }
	for want in 'GOENV=off' 'GOFLAGS=' 'hack/release/flag-check.sh "{{ .Path }}"'; do
		n="$(sed 's/^[[:space:]]*-[[:space:]]*//; s/[[:space:]]*$//' <<<"$lines" | grep -cxF -- "$want" || true)"
		[ "$n" = "$builds" ] || { echo "    '- $want' is there $n time(s) for $builds build(s)"; bad=1; }
	done
	hits="$(grep -vE '^[[:space:]]*-[[:space:]]*(GOENV=off|GOFLAGS=)[[:space:]]*$' <<<"$lines" |
		grep -iE '(^|[^[:alnum:]_])tags([^[:alnum:]_]|$)|GOFLAGS|GOENV|k3sm_flag' || true)"
	[ -z "$hits" ] || { printf '%s\n' "$hits" | sed 's/^[[:space:]]*/    names a build tag or Go flag source: /'; bad=1; }
	return "$bad"
}

# ---- fixtures for the self-tests ------------------------------------------------------
# No compiler: a fixture binary is a copy of the running bash, which file(1) calls a
# Mach-O, with the main path and tags it should report appended to it, and the fixture
# go command reads them back in the shape `go version -m` prints.

# devflag_fixture_bin <file> <main> [tags] [extra-text]
devflag_fixture_bin() {
	mkdir -p "$(dirname "$1")"
	cat "$BASH" >"$1"
	printf '\nFIXTURE-BUILD %s %s\n%s\n' "$2" "${3:-}" "${4:-}" >>"$1"
	chmod 0755 "$1"
}

# devflag_fixture_set <tree> [flagged-path tag]: the three Go binaries k3sm builds and
# one upstream binary with tags of its own, one of which only contains the prefix of a
# development-flag tag. The file at flagged-path is built with the given tag as well,
# last in its list.
devflag_fixture_set() {
	local rel main tags
	while read -r rel main tags; do
		[ "$rel" != "${2:-}" ] || tags="${tags:-netgo},$3"
		devflag_fixture_bin "$1/$rel" "$main" "$tags"
	done <<-'EOT'
		k3sm k3sm.io/k3sm/cmd/k3sm
		k3sm-execshim k3sm.io/runtimed/cmd/k3sm-execshim
		k3sm-vmhost k3sm.io/runtimed/cmd/k3sm-vmhost
		cp-payload/kubectl k8s.io/kubernetes/cmd/kubectl providerless,not_k3sm_flag_pod_connect
	EOT
}

# devflag_fixture_tools <dir> <codesign-text>: a go, a codesign and an otool for the
# front of PATH that take a devflag_fixture_set through every check of stage.sh's verify
# modes but the build info: codesign accepts everything, displays the captured text and
# reads back the virtualization entitlement; otool reports minimum macOS 26.0.
devflag_fixture_tools() {
	devflag_fixture_go "$1/go"
	# shellcheck disable=SC2016 # the fake's own text
	printf '#!/usr/bin/env bash\ncat %q >&2\necho com.apple.security.virtualization\n' "$2" >"$1/codesign"
	printf '#!/usr/bin/env bash\nprintf "      cmd LC_BUILD_VERSION\\n platform 1\\n    minos 26.0\\n"\n' >"$1/otool"
	chmod 0755 "$1/codesign" "$1/otool"
}

# devflag_fixture_go <file> [env-log]: `version -m`, and `env` answering as the go
# command does when no file changes a default. With a log, each `env` call appends the
# environment it was given, but for the two asked in the caller's own environment.
devflag_fixture_go() {
	mkdir -p "$(dirname "$1")"
	{
		printf '#!/usr/bin/env bash\nlog=%q\n' "${2:-}"
		cat <<-'EOT'
			case "$1 ${2:-}" in
			"version -m")
				build="$(LC_ALL=C grep -a '^FIXTURE-BUILD ' "$3")" || exit 0
				read -r _ main tags <<<"$build"
				printf '%s: go1.0.0\n\tpath\t%s\n\tbuild\t-trimpath=true\n' "$3" "$main"
				[ -z "$tags" ] || printf '\tbuild\t-tags=%s\n' "$tags"
				;;
			"env GOPATH") ;;
			"env GOFLAGS") echo "${GOFLAGS:-}" ;;
			"env "*)
				[ -z "$log" ] || env >>"$log"
				case "$2" in
				GOENV) [ "${GOENV:-}" = off ] || echo "${GOENV:-$HOME/Library/Application Support/go/env}" ;;
				GOTOOLCHAIN) echo "${GOTOOLCHAIN:-auto}" ;;
				GOPROXY) echo "${GOPROXY:-https://proxy.golang.org,direct}" ;;
				GOSUMDB) echo "${GOSUMDB:-sum.golang.org}" ;;
				*) echo ;;
				esac
				;;
			*) exit 2 ;;
			esac
		EOT
	} >"$1"
	chmod 0755 "$1"
}
