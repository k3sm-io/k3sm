#!/usr/bin/env bash
# k3sm local CI — the standard CI / pre-commit gate (docs/GO-STANDARDS.md) in one
# command. Run from anywhere.
#
#   hack/ci.sh [--tier fast|full] [--edited <file>]
#              [--packages <file> [--base <sha>]] [--dry-run]
#   hack/ci.sh --flags-self-test
#
# --flags-self-test runs only the development-flag stage of the release scripts
# (hack/release/flag-check.sh --self-test) and records no gate result.
#
# --tier picks how the test stage applies hack/quarantine.txt: full (the default)
# reds on every failing test; fast excuses a listed flake outside the packages the
# change edits. --edited names a file with one edited import path per line.
#
# With no mode flag the gate is the full gate, unchanged. One explicit mode narrows
# only the go vet and go test package sets; every other stage still runs, and the
# flag-on pass (flag_on_pass below) always takes every package:
#   --packages <file>  read a k3sm-affected/v1 package list (the format the affected-set
#                      selector writes; its grammar is restated in hack/lib/affected-mode.sh).
#                      A missing, unreadable, malformed or unknown-version file, or an
#                      @full line for k3sm, runs the full gate. A list holding no k3sm
#                      package is red when the diff against --base (default: the merge
#                      base with origin/main) holds a .go file, runs the full gate when it
#                      holds any other non-doc file (the gate cannot map it to a package)
#                      or the base does not resolve, and skips vet and test when only doc
#                      files (*.md, docs/, LICENSE, NOTICE, DCO) changed.
# --dry-run resolves the mode, prints the plan (mode, reason, vet and test sets) and
# exits before any stage runs: 0 for a plan, 1 for a red verdict.
set -euo pipefail
cd "$(dirname "$0")/.."   # repo root

usage() {
	echo "usage: hack/ci.sh [--tier fast|full] [--edited <file>] [--packages <file> [--base <sha>]] [--dry-run]" >&2
	echo "       hack/ci.sh --flags-self-test" >&2
	exit 2
}
test_tier=full
edited_file=""
pkg_file="" pkg_file_set=0 diff_base="" dry_run=0
if [ $# -eq 1 ] && [ "$1" = --flags-self-test ]; then
	exec hack/release/flag-check.sh --self-test
fi
while [ $# -gt 0 ]; do
	case "$1" in
		--tier) [ $# -ge 2 ] || usage; test_tier="$2"; shift 2 ;;
		--edited) [ $# -ge 2 ] || usage; edited_file="$2"; shift 2 ;;
		--packages) [ $# -ge 2 ] || usage; pkg_file="$2"; pkg_file_set=1; shift 2 ;;
		--base) [ $# -ge 2 ] && [ -n "$2" ] || usage; diff_base="$2"; shift 2 ;;
		--dry-run) dry_run=1; shift ;;
		*) usage ;;
	esac
done
case "$test_tier" in fast|full) ;; *) echo "hack/ci.sh: --tier must be fast or full" >&2; exit 2 ;; esac
if [ -n "$diff_base" ] && [ "$pkg_file_set" = 0 ]; then
	echo "hack/ci.sh: --base goes with --packages" >&2; exit 2
fi
edited_pkgs=()
if [ -n "$edited_file" ]; then
	[ -r "$edited_file" ] || { echo "hack/ci.sh: --edited $edited_file is not readable" >&2; exit 2; }
	while IFS= read -r p; do
		case "$p" in ''|'#'*) continue ;; esac
		edited_pkgs+=("$p")
	done < "$edited_file"
fi

CGO=1   # k3sm is CGO_ENABLED=1 — it imports runtimed (cgo syscall shims). kine is a child process, not a dependency.
STATICCHECK_VERSION=2026.2.2   # keep equal to the install pin in docs/GO-STANDARDS.md §Commit gates
GOVULNCHECK_VERSION=v1.9.0   # the govulncheck the gate requires; keep equal across the k3sm repos (hack/lib/govulncheck.sh reads this line)

ci_tmp="$(mktemp -d)"
# Record this run in the gitignored .ci/last.json (read by the workspace hack/ci-last.sh), best effort,
# never changing the exit status. A stage is the text of the last `echo "==> ..."` printed;
# on a red run that stage is the one that failed. ci_cleanup is the cleanup the EXIT
# handler runs first; a stage that owns a temp dir sets it instead of calling trap.
ci_root=$PWD
ci_cleanup=""
ci_last_stage=""
ci_note_stage() {
	case ${1:-} in
	"==> "*)
		ci_last_stage=${1#"==> "}
		ci_last_stage=${ci_last_stage#\[*\] } ;;
	esac
}
# echo is wrapped (not a DEBUG trap) so PIPESTATUS survives for the stages that read it.
echo() { ci_note_stage "${1:-}"; builtin echo "$@"; }
ci_json_str() {
	local s
	s=$(printf '%s' "$1" | tr -d '[:cntrl:]')
	s=${s//\\/\\\\}
	printf '%s' "${s//\"/\\\"}"
}
ci_record_last() {
	local rc=$1 result=green failed="" sha at tmpf
	# Record only where .ci/ is gitignored: a fixture tree that runs this script (hack/verify-affected-modes.sh) must stay clean.
	git -C "$ci_root" check-ignore -q .ci/last.json 2>/dev/null || return 0
	if [ "$rc" != 0 ]; then
		result=red
		[ -z "$ci_last_stage" ] || failed="\"$(ci_json_str "$ci_last_stage")\""
	elif [ "${dry_run:-0}" = 1 ]; then
		result=skipped
	fi
	sha=$(git -C "$ci_root" rev-parse HEAD 2>/dev/null) || sha=""
	at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	mkdir -p "$ci_root/.ci" && tmpf=$(mktemp "$ci_root/.ci/last.XXXXXX") || return 0
	printf '{"repo":"%s","sha":"%s","result":"%s","at":"%s","failed":[%s]}\n' \
		"$(ci_json_str "$(basename "$ci_root")")" "$sha" "$result" "$at" "$failed" >"$tmpf"
	mv -f "$tmpf" "$ci_root/.ci/last.json" || rm -f "$tmpf"
}
ci_done=0
ci_on_exit() {
	local rc=$1
	if [ "$rc" = 0 ] && [ "$ci_done" != 1 ]; then
		rc=1
		echo "ci: stopped before the end of the script with status 0 (a set -u abort under bash 3.2?); treating it as red" >&2
		[ -n "$ci_last_stage" ] || ci_last_stage=unknown
	fi
	if [ -n "$ci_cleanup" ]; then eval "$ci_cleanup" || true; fi
	ci_record_last "$rc" || true
	exit "$rc"
}
trap 'ci_on_exit $?' EXIT
# shellcheck disable=SC2016 # the EXIT handler evals this string
ci_cleanup='rm -rf "$ci_tmp"'

# The --packages mode lives in hack/lib/affected-mode.sh, which defines read_packages
# and resolve_gate_mode and carries the k3sm-affected/v1 grammar; these two are the
# variables that make it this repository's.
gate_repo=k3sm
gate_module=k3sm.io/k3sm
. hack/lib/affected-mode.sh
resolve_gate_mode

echo "==> [k3sm] gofmt"
fmt=$(gofmt -l .) || true
[ -z "$fmt" ] || { echo "gofmt -w needed:"; echo "$fmt"; exit 1; }

echo "==> [k3sm] license headers"
hack/verify-boilerplate.sh

# The examples gate runs only in the REAL k3sm module. hack/acceptance/ci_guard_test.go
# runs this very script inside a throwaway module whose hack/ entries are symlinks back
# here; that sandbox has no examples/ and could not build the linter against
# k3sm.io/k3sm anyway. Keying on the module path — not on `[ -d examples ]` — keeps a
# DELETED examples/ a hard failure here rather than a silent skip.
if grep -qx "module k3sm.io/k3sm" go.mod 2>/dev/null; then
	echo "==> [k3sm] examples"
	# --lint-only deliberately: the gate's verdict must not depend on whether the machine
	# running it happens to have a cluster up. The server-dry-run leg is the developer's
	# stronger check (hack/verify-examples.sh with no flags), not CI's.
	hack/verify-examples.sh --lint-only
	# The etcd wrapper module (pkg/executor/etcdchild) is not a module of this repo, so
	# nothing else here verifies its lockfile or scans its dependency graph. It needs
	# the module proxy or a warm cache, like `go mod tidy` below; there is no offline
	# skip, for the same reason that stage has none. A missing or mismatched
	# govulncheck is RED inside the script, and so is a finding.
	echo "==> [k3sm] etcd wrapper"
	hack/etcd-wrapper.sh verify

	# govulncheck, pinned to an exact version like staticcheck: a different release
	# can report different findings. GOVULNCHECK_VERSION (top of file) is the one
	# place the pin is written; hack/lib/govulncheck.sh reads it from that line for
	# hack/etcd-wrapper.sh and hack/release/stage.sh, and owns the tool lookup
	# (PATH first, then $(go env GOPATH)/bin, the first reporting exactly the pin).
	# A missing or mismatched tool is RED, never a skip, and so is a finding or a
	# failure to reach the vulnerability database.
	# shellcheck source=hack/lib/govulncheck.sh
	. hack/lib/govulncheck.sh
	[ "$(gv_pin)" = "$GOVULNCHECK_VERSION" ] || { echo "==> [k3sm] govulncheck: hack/lib/govulncheck.sh reads '$(gv_pin 2>&1)' as the pin, this file says $GOVULNCHECK_VERSION" >&2; exit 1; }
	gv="$(gv_find "$GOVULNCHECK_VERSION")" || exit 1
	echo "==> [k3sm] govulncheck ${GOVULNCHECK_VERSION} ./..."
	GOWORK=off CGO_ENABLED=$CGO "$gv" ./...
	# The release's children scan (hack/release/stage.sh) reads
	# hack/release/govulncheck.allow. Rebuilding the children is release work, not
	# a gate's, so here only the file is checked: every entry well formed and none
	# expired. Stale entries are judged by the scan itself.
	echo "==> [k3sm] govulncheck allow file (format, expiry)"
	gv_allow_lint hack/release/govulncheck.allow "$(date -u +%Y-%m-%d)"
fi

# run_go_tests <go test argument>...: go test -race over the arguments, which end with
# the packages. Exits 1 on a red run.
#
# The run is a go test -json stream piped through hack/lib/testresults.go,
# which validates hack/quarantine.txt and applies it for the tier. It echoes
# the output a plain go test prints and ends with the failing tests, so a red
# run ends with them, not only a long scroll. Its exit status says whether go
# test itself should have failed (0: no failure, 3: only registry-excused
# failures), so the two statuses are checked against each other: neither can
# turn the other green. The gate runs under a minimal PATH (the staticcheck
# acceptance test); the stage needs nothing beyond go and cat.
run_go_tests() {
	local st go_rc tr_rc
	CGO_ENABLED=$CGO go build -o "$ci_tmp/testresults" hack/lib/testresults.go
	set +e
	# 20m, not the default 10m: pkg/keystore under -race runs close to 10m on a loaded build host.
	CGO_ENABLED=$CGO go test -race -count=1 -timeout 20m -json "$@" 2>"$ci_tmp/gotest.err" \
		| "$ci_tmp/testresults" -registry hack/quarantine.txt -tier "$test_tier" ${edited_pkgs[@]+"${edited_pkgs[@]}"}
	st=("${PIPESTATUS[@]}")
	set -e
	go_rc="${st[0]}" tr_rc="${st[1]}"
	if [ -s "$ci_tmp/gotest.err" ]; then
		echo "==> [k3sm] go test stderr:" >&2
		cat "$ci_tmp/gotest.err" >&2
	fi
	case "$go_rc:$tr_rc" in
		0:0) ;;
		1:3) echo "==> [k3sm] go test failed only on quarantined tests (see QUARANTINED above)" ;;
		*:1) echo "==> [k3sm] test stage RED (go test exit $go_rc); the RED lines above say why" >&2; exit 1 ;;
		*:0) echo "FAIL: [k3sm] go test exited $go_rc but its stream holds no failure; read the stderr above" >&2; exit 1 ;;
		*) echo "FAIL: [k3sm] go test exit $go_rc and testresults exit $tr_rc disagree" >&2; exit 1 ;;
	esac
}

# flag_on_files [-tags <tags>]: every package with the files and tests a build selects.
flag_on_files() {
	CGO_ENABLED=$CGO go list -f '{{.ImportPath}} {{.GoFiles}} {{.CgoFiles}} {{.TestGoFiles}} {{.XTestGoFiles}}' "$@" ./...
}

# The flag-on pass: vet, build and test once more with every development flag compiled
# in. No default build selects a file under a k3sm_flag_<id> tag, so the stages before
# it say nothing about one. hack/flags.declared lists the ids of the flags that are not
# released. The pass takes every package in every mode: an affected-package list is
# computed without the tags, so it can miss a package that only a flagged build reaches.
# TestCIGuardRequiresFlagOnPass runs this function and holds the gate to it.
flag_on_pass() {
	local id ids tags="" off on
	echo "==> [k3sm] flag-on pass"
	ids="$(cat hack/flags.declared)" || { echo "FAIL: [k3sm] flag-on pass: cannot read hack/flags.declared" >&2; exit 1; }
	for id in $ids; do
		[[ "$id" =~ ^[a-z0-9_]+$ ]] || { echo "FAIL: [k3sm] flag-on pass: hack/flags.declared holds '$id', which is no flag id" >&2; exit 1; }
		tags="${tags:+$tags,}k3sm_flag_$id"
	done
	if [ -z "$tags" ]; then
		echo "==> [k3sm] flag-on pass: no flags"
		return 0
	fi
	# Tags that select nothing would make this pass a repeat of the default one.
	off="$(flag_on_files)" || { echo "FAIL: [k3sm] flag-on pass: go list failed" >&2; exit 1; }
	on="$(flag_on_files -tags "$tags")" || { echo "FAIL: [k3sm] flag-on pass: go list -tags $tags failed" >&2; exit 1; }
	if [ "$on" = "$off" ]; then
		echo "FAIL: [k3sm] flag-on pass: -tags $tags selects the same packages, files and tests as no tag" >&2
		exit 1
	fi
	echo "==> [k3sm] flag-on pass: go vet -tags $tags"
	CGO_ENABLED=$CGO go vet -tags "$tags" ./...
	echo "==> [k3sm] flag-on pass: go build -tags $tags"
	CGO_ENABLED=$CGO go build -tags "$tags" ./...
	echo "==> [k3sm] flag-on pass: go test -race -tags $tags (quarantine tier: $test_tier)"
	run_go_tests -tags "$tags" ./...
}

# Enumerate the Go packages BEFORE deciding to skip anything. Exit 0 with empty
# output means "no Go packages yet" — the legitimate skip this guard was written
# for. A NON-ZERO exit (broken go.mod, unresolvable dependency, bad GOWORK, absent
# toolchain) is a HARD ERROR: the old `[ -n "$(go list ./... 2>/dev/null)" ]` could
# not tell the two apart, so it silently skipped vet/build/test and still reported
# green — a gate that cannot even enumerate its packages must go RED.
golist_err="$ci_tmp/golist.err"
if ! go_pkgs="$(CGO_ENABLED=$CGO go list ./... 2>"$golist_err")"; then
	echo "FAIL: [k3sm] go list ./... failed — cannot enumerate packages; refusing to skip vet/build/test:" >&2
	cat "$golist_err" >&2
	exit 1
fi

if [ -n "$go_pkgs" ]; then
	if [ ${#vet_set[@]} -gt 0 ]; then
		echo "==> [k3sm] go vet";   CGO_ENABLED=$CGO go vet "${vet_set[@]}"
	else
		echo "==> [k3sm] go vet: skipped (no affected package)"
	fi
	echo "==> [k3sm] go build"; CGO_ENABLED=$CGO go build ./...
	# -race, because docs/GO-STANDARDS.md promises it three times ("CI runs
	# -race", "CI adds -race") and this gate did not deliver it. The A1 and A2
	# audit passes both found races that the gate had let through; both were
	# caught by running -race by hand, which is exactly the work a gate exists
	# to stop repeating.
	if [ ${#test_set[@]} -gt 0 ]; then
		echo "==> [k3sm] go test -race (quarantine tier: $test_tier)"
		run_go_tests "${test_set[@]}"   # e2e/ is //go:build e2e, excluded here
	else
		echo "==> [k3sm] go test: skipped (no affected package)"
		# The test stage is also where hack/quarantine.txt is validated: a malformed
		# or expired entry reds every run. With no test to stream, the committed
		# registry is checked by the test that runs hack/lib/testresults.go on it.
		echo "==> [k3sm] quarantine registry (format, expiry)"
		CGO_ENABLED=$CGO go test -count=1 -run '^TestCommittedRegistryIsValid$' ./hack/lib
	fi

	# The race witness: a planted race that go test -race must catch. If the
	# toolchain's race detector is not live, this goes red instead of the gate
	# passing races silently.
	echo "==> [k3sm] race witness"
	if CGO_ENABLED=$CGO go test -race -count=1 ./hack/testdata/racewitness > "$ci_tmp/witness.log" 2>&1; then
		echo "FAIL: [k3sm] the planted race in hack/testdata/racewitness passed; go test -race does not detect races" >&2
		exit 1
	fi
	if ! grep -q 'WARNING: DATA RACE' "$ci_tmp/witness.log"; then
		echo "FAIL: [k3sm] the race witness failed without a race report:" >&2
		cat "$ci_tmp/witness.log" >&2
		exit 1
	fi

	# Wall-clock waits and fixed ports in tests, outside hack/test-sleeps.allow.
	echo "==> [k3sm] test-sleep lint"
	hack/verify-test-sleeps.sh --self-test
	hack/verify-test-sleeps.sh

	# The integration tier is NOT run here (it needs darwin + a real socket), but
	# nothing else in this repo COMPILES the `integration` build tag, so the
	# privilege-premise canary would rot invisibly. Vet it.
	# Every build tag this repo defines gets vetted, not just the ones a stage runs.
	# A tagged file that no stage COMPILES can break on main invisibly: a helper added
	# under no tag collided with one under `kinecompat`, and the compat gate could not
	# build for a full day because nothing here ever tried.
	for tag in integration kinecompat e2e k3sm_flag_pod_connect k3sm_flag_namespace_expiry k3sm_flag_namespace_bounds k3sm_flag_cluster_member; do
		echo "==> [k3sm] go vet -tags $tag"; CGO_ENABLED=$CGO go vet -tags "$tag" ./...
	done

	flag_on_pass

	# staticcheck, scoped to non-test code with -tests=false.
	#
	# The scope is deliberate and worth stating, because an unscoped run is not
	# gateable today: it reports 11 findings, every one in a _test.go file:
	# three deprecations (tar.Header.Xattrs, go/parser.ParseDir), six unused
	# test helpers (U1000), one dead store (SA4006), and one known false
	# positive (SA4000 at pkg/provider/probe_test.go, refuted in
	# docs/audits/audit-findings.md — feed() mutates via m.observe(), so the two
	# operands are different state transitions). Gating on non-test code is
	# achievable NOW at zero findings; widening it to tests is a separate
	# mechanical sweep, and gating on something unachievable is how a gate ends
	# up permanently bypassed.
	#
	# Note for anyone adding a suppression: bare staticcheck honours exactly one
	# syntax, `//lint:ignore <Check> <reason>` on the PRECEDING line, reason
	# required. It does NOT honour `//nolint:...`, which is golangci-lint's
	# spelling and suppresses nothing here.
	#
	# The version is pinned EXACTLY (STATICCHECK_VERSION, top of file): a
	# different staticcheck reports different findings, so an unpinned stage's
	# verdict would depend on whichever binary the host happens to have. Each
	# candidate ($(go env GOPATH)/bin/staticcheck-<pin> first, so two pins can be
	# installed side by side while the repos switch, then staticcheck on PATH, then
	# $(go env GOPATH)/bin/staticcheck) is probed and the first reporting exactly
	# the pin is used, so a stale copy cannot shadow a correct one. Bump the pin together with the Go toolchain (an older
	# staticcheck cannot read a newer Go's export data) and with
	# docs/GO-STANDARDS.md, keeping it in step with the other k3sm repos.
	#
	# A missing or mismatched tool is a RED, not a SKIP: a gate that can silently
	# not run and still print green is the failure class the go-list guard above
	# exists to stop.
	sc_gopath="$(go env GOPATH)"
	sc_hint="runs in a k3sm pod, never installed on the host (containers only, CONTRIBUTING.md); the pinned build in the pod: go install honnef.co/go/tools/cmd/staticcheck@${STATICCHECK_VERSION}; or, beside another pin: GOBIN=<tmp> go install honnef.co/go/tools/cmd/staticcheck@${STATICCHECK_VERSION} && mv <tmp>/staticcheck ${sc_gopath}/bin/staticcheck-${STATICCHECK_VERSION}"
	sc=""
	sc_seen=""
	sc_prev=""
	for c in "${sc_gopath}/bin/staticcheck-${STATICCHECK_VERSION}" "$(command -v staticcheck || true)" "${sc_gopath}/bin/staticcheck"; do
		[ -n "$c" ] && [ -x "$c" ] && [ "$c" != "$sc_prev" ] || continue
		sc_prev="$c"
		c_ver=""
		read -r _ c_ver _ <<<"$("$c" -version 2>/dev/null || true)" || true
		if [ "$c_ver" = "$STATICCHECK_VERSION" ]; then
			sc="$c"
			break
		fi
		sc_seen="${sc_seen}    $c reports ${c_ver:-no version}"$'\n'
	done
	if [ -z "$sc" ] && [ -z "$sc_seen" ]; then
		echo "==> [k3sm] staticcheck: not installed; the gate needs ${STATICCHECK_VERSION} (${sc_hint})" >&2
		exit 1
	elif [ -z "$sc" ]; then
		echo "==> [k3sm] staticcheck: wrong version; the gate needs ${STATICCHECK_VERSION} (${sc_hint}). Found:" >&2
		printf '%s' "$sc_seen" >&2
		exit 1
	fi
	echo "==> [k3sm] staticcheck ${STATICCHECK_VERSION} (non-test)"; CGO_ENABLED=$CGO "$sc" -tests=false ./...
else
	echo "==> [k3sm] (no Go packages yet — skipping vet/build/test)"
fi

echo "==> [k3sm] go mod tidy (no-diff)"
go mod tidy
if [ -n "$(git status --porcelain -- go.mod go.sum 2>/dev/null)" ]; then
	echo "go.mod/go.sum not tidy after 'go mod tidy':"; git --no-pager diff -- go.mod go.sum; exit 1
fi
# Keep the genproto replace (resolves the monolith-vs-split ambiguous import).
grep -q 'replace google.golang.org/genproto' go.mod || { echo "missing genproto replace in go.mod"; exit 1; }

# The dependency supply-chain check (hack/verify-deps.sh): the go environment
# cannot weaken verification, go mod verify, the hack/deps.lock module graph,
# the 14-day cooldown on new versions, the OSV malicious-package query, go.mod
# replace discipline, and exact pins on every remote go install / go run. It
# needs proxy.golang.org and api.osv.dev; there is no offline skip, because a
# network failure there is RED by design. Like the examples gate, it runs only in
# the real module: hack/acceptance/ci_guard_test.go runs this script in a
# throwaway module whose graph the lock could never describe.
if grep -qx "module k3sm.io/k3sm" go.mod 2>/dev/null; then
	if [ "$(uname -s)" = Darwin ]; then
		echo "==> [k3sm] macOS app bundle artifact"
		hack/test-app-bundle.sh
	fi
	# The native metrics-server image recipe (hack/images/metrics-server): its
	# pins, records and refusals, hermetically. The build itself is operator-run.
	echo "==> [k3sm] metrics-server image recipe (self-test)"
	hack/images/metrics-server/selftest.sh
	# Development flags stay out of a release: the refusals of the three release
	# scripts, the scrubbed build environment, and real flagged and clean builds.
	echo "==> [k3sm] release development flags (self-test)"
	hack/release/flag-check.sh --self-test
	# The release publisher's hermetic self-test (refusals, promote check,
	# the final-release disk-image requirement). set -e reads its exit code.
	echo "==> [k3sm] release publish (self-test)"
	hack/release/publish.sh --self-test
	# The stager's hermetic self-test: the manifest, the signature policy, the
	# release refusal, the children's build stamps and the children vuln scan
	# against a planted local database. set -e reads its exit code.
	echo "==> [k3sm] release stage (self-test)"
	hack/release/stage.sh --self-test
	# The registry against the OCI distribution-spec suite: the launcher stopped
	# starting once with nothing noticing, because no gate ran it. About 20 s, and
	# the run itself is network-confined.
	echo "==> [k3sm] OCI conformance"
	hack/acceptance/registry-oci-conformance.sh --run
	echo "==> [k3sm] verify-deps (self-test)"
	hack/verify-deps.sh --self-test
	echo "==> [k3sm] verify-deps"
	hack/verify-deps.sh
fi

# DCO sign-off (there is no CI on GitHub: this stage is the check). Every commit this
# branch adds over origin/main must carry a Signed-off-by line whose email is the
# author's, matched as a FIXED string (an ERE breaks on id+user@users.noreply addresses).
# A lone clone without origin/main skips, saying so; a synced main checks nothing.
echo "==> [k3sm] DCO sign-off (commits not on origin/main)"
dco_signed() { # <author-email> <message>: exit 0 iff a Signed-off-by line names the email
	# With pipefail, grep -q can close a pipe early and turn a match into SIGPIPE.
	local so
	so="$(grep -iE '^Signed-off-by: ' <<<"$2")" || return 1
	grep -qiF "<$1>" <<<"$so"
}
# Put the match before more trailers than fit in a pipe.
dco_signed 'a@example.com' "$(awk 'BEGIN {
	print "Signed-off-by: A <a@example.com>"
	for (i = 0; i < 4096; i++) print "Signed-off-by: B <b@example.com>"
}')" || { echo "FAIL: [k3sm] DCO self-test: early sign-off in a long message rejected"; exit 1; }
dco_signed 'a+b@users.noreply.github.com' 'x

Signed-off-by: A <a+b@users.noreply.github.com>' || { echo "FAIL: [k3sm] DCO self-test: a signed commit was rejected"; exit 1; }
! dco_signed 'a@example.com' 'x

Co-authored-by: A <a@example.com>' || { echo "FAIL: [k3sm] DCO self-test: an unsigned commit passed"; exit 1; }
# hack/dco-exceptions is the reviewed list of commits the check skips, one per line:
# "<full 40-hex sha> <reason of at least 20 characters>"; blank lines and # comments are
# allowed. Every entry is printed as EXEMPT on every run (an exemption nobody sees is an
# exemption nobody reviews), and an entry that is malformed or whose commit is not
# reachable from HEAD (stale) fails the stage, naming it.
dco_exceptions_valid() { # <file> <rev>: exit 0 iff every entry is well formed and reachable from rev; prints each
	local line re='^([0-9a-f]{40})[[:space:]]+([^[:space:]].{18,}[^[:space:]])[[:space:]]*$' skip='^[[:space:]]*(#.*)?$' bad=0
	[ -f "$1" ] || return 0
	while IFS= read -r line || [ -n "$line" ]; do
		[[ $line =~ $skip ]] && continue
		if ! [[ $line =~ $re ]]; then
			echo "    MALFORMED: $line"; bad=1
		elif ! git cat-file -e "${BASH_REMATCH[1]}^{commit}" 2>/dev/null \
			|| ! git merge-base --is-ancestor "${BASH_REMATCH[1]}" "$2" 2>/dev/null; then
			echo "    STALE: ${BASH_REMATCH[1]} is not reachable from $2"; bad=1
		else
			echo "    EXEMPT: $(git rev-parse --short "${BASH_REMATCH[1]}") ${BASH_REMATCH[2]}"
		fi
	done <"$1"
	return "$bad"
}
dco_exempt() { # <file> <sha>: exit 0 iff the file lists the full sha
	[ -f "$1" ] && awk -v s="$2" '"x" $1 == "x" s { found = 1; exit } END { exit !found }' "$1"
}
dco_check() { # <file> <range>: exit 0 iff every non-merge commit in range is signed off or listed; names each that is not
	local sha commits bad=0
	commits="$(git rev-list --no-merges "$2")" || return 1
	for sha in $commits; do
		dco_exempt "$1" "$sha" && continue
		dco_signed "$(git show -s --format='%ae' "$sha")" "$(git show -s --format='%B' "$sha")" \
			|| { echo "    UNSIGNED: $(git show -s --format='%h %s' "$sha")"; bad=1; }
	done
	return "$bad"
}
dco_fixture_config() { export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null; }
dco_fx="$(mktemp -d "${TMPDIR:-/tmp}/dco-exceptions.XXXXXX")"
( # hermetic fixture: m <- u1 (unsigned, listed) <- s (signed) = ok <- u2 (unsigned, unlisted) = bad; m <- z = off
	mkdir "$dco_fx/r" && cd "$dco_fx/r" || exit 1
	dco_fixture_config
	export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
	git init -q . && t="$(git hash-object -t tree -w /dev/null)" \
		&& m="$(git commit-tree -m m "$t")" \
		&& u1="$(git commit-tree -p "$m" -m u1 "$t")" \
		&& s="$(printf 's\n\nSigned-off-by: t <t@example.com>\n' | git commit-tree -p "$u1" "$t")" \
		&& u2="$(git commit-tree -p "$s" -m u2 "$t")" \
		&& z="$(git commit-tree -p "$m" -m z "$t")" \
		&& git update-ref refs/heads/m "$m" && git update-ref refs/heads/ok "$s" && git update-ref refs/heads/bad "$u2" \
		&& printf '# reviewed\n\n%s fixture: an unsigned commit kept on purpose\n' "$u1" >"$dco_fx/listed" \
		&& printf '%s fixture: a commit no branch under test reaches\n' "$z" >"$dco_fx/stale" \
		&& printf '%s short                    \n' "$u1" >"$dco_fx/malformed"
) >/dev/null 2>&1 || { rm -rf "$dco_fx"; echo "FAIL: [k3sm] DCO self-test: could not build the exceptions fixture"; exit 1; }
dco_fx_run() { (cd "$dco_fx/r" && dco_fixture_config && "$@") >/dev/null 2>&1; }
{ dco_fx_run dco_exceptions_valid "$dco_fx/listed" ok && dco_fx_run dco_check "$dco_fx/listed" m..ok; } \
	|| { rm -rf "$dco_fx"; echo "FAIL: [k3sm] DCO self-test: a listed commit was not skipped"; exit 1; }
! dco_fx_run dco_check "$dco_fx/listed" m..missing \
	|| { rm -rf "$dco_fx"; echo "FAIL: [k3sm] DCO self-test: invalid range passed"; exit 1; }
! dco_fx_run dco_check "$dco_fx/listed" m..bad \
	|| { rm -rf "$dco_fx"; echo "FAIL: [k3sm] DCO self-test: an unlisted unsigned commit passed"; exit 1; }
! dco_fx_run dco_exceptions_valid "$dco_fx/stale" ok \
	|| { rm -rf "$dco_fx"; echo "FAIL: [k3sm] DCO self-test: a stale exception passed"; exit 1; }
! dco_fx_run dco_exceptions_valid "$dco_fx/malformed" ok \
	|| { rm -rf "$dco_fx"; echo "FAIL: [k3sm] DCO self-test: a malformed exception passed"; exit 1; }
rm -rf "$dco_fx"
dco_exceptions_valid hack/dco-exceptions HEAD \
	|| { echo "FAIL: [k3sm] fix or remove the hack/dco-exceptions entries above"; exit 1; }
if git rev-parse --verify -q origin/main >/dev/null 2>&1; then
	dco_bad=0
	dco_check hack/dco-exceptions origin/main..HEAD || dco_bad=1
	[ "$dco_bad" = 0 ] || { echo "FAIL: [k3sm] sign off the commits above: git commit -s (see CONTRIBUTING.md)"; exit 1; }
	echo "    sign-off OK ($(git rev-list --no-merges --count origin/main..HEAD) new commit(s))"
else
	echo "    SKIP: no origin/main ref in this clone, nothing to compare against"
fi

echo "OK: k3sm ci green"
ci_done=1
