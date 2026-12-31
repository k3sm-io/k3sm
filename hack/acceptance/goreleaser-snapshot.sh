#!/usr/bin/env bash
#
# k3sm goreleaser snapshot acceptance gate — the runnable proof of the UNSIGNED goreleaser
# SNAPSHOT config (.goreleaser.yaml): the single k3sm Mach-O plus its renamed
# k3sm-netd copy, LICENSE and NOTICE, staged into a darwin/arm64 tarball with a
# checksums file. Signing and notarization are the human release-signing slice and are
# stubbed-disabled in the config, so this gate proves BUILD SHAPE only.
#
# This is an integration-tier, lab-pending gate: goreleaser is not installed in
# the lab. When absent the gate reports PENDING and exits NON-ZERO (it must never
# falsely pass, or red-at-main becomes unprovable). In CI (${CI} set) goreleaser
# MUST be present — its absence is a hard FAIL.
#
# Usage: hack/acceptance/goreleaser-snapshot.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
CONFIG="$REPO_ROOT/.goreleaser.yaml"
# shellcheck source=hack/release/lib/devflags.sh disable=SC1091
. "$REPO_ROOT/hack/release/lib/devflags.sh"

# As stage.sh --release does, before anything is built.
if ! release_caller_problems >&2; then
	echo "FAIL  goreleaser-snapshot  refusing the caller's Go flags (above); a release build takes none" >&2
	exit 1
fi

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }

echo "==> k3sm goreleaser snapshot acceptance (goreleaser unsigned-snapshot build shape)"

# snapshot.0 — the config exists (independent of the tool being installed).
if [ -f "$CONFIG" ]; then
	ladder ok "goreleaser-snapshot.0  .goreleaser.yaml present"
else
	ladder no "goreleaser-snapshot.0  .goreleaser.yaml present"
fi

# snapshot.1 — the supporting artifacts are LIVE manifest members (they were commented
# "DEFERRED" while no in-tree producer existed; hack/release/stage.sh is that
# producer now). The payload members must carry BOTH dst: cp-payload and
# strip_parent — with either missing, the members land at the wrong path and
# `k3sm install` fail-fasts on a user's Mac while every build check stays green.
#
# The archive's member set as a whole is asserted against
# `k3sm install --print-required-artifacts` by the release gate; this row only
# pins the two encodings that are easy to mis-fix.
if grep -q 'build/stage/k3sm-execshim' "$CONFIG" \
	&& grep -q 'build/stage/cp-payload/\*' "$CONFIG" \
	&& grep -q 'dst: cp-payload' "$CONFIG"; then
	ladder ok "goreleaser-snapshot.1  supporting artifacts + cp-payload are live manifest members (dst + strip_parent)"
else
	ladder no "goreleaser-snapshot.1  supporting artifacts + cp-payload are live manifest members (dst + strip_parent)"
fi

# snapshot.5 (the config half): this build path refuses development flags as the
# published one does (hack/release/lib/devflags.sh).
if devflag_config_problems "$CONFIG"; then
	ladder ok "goreleaser-snapshot.5  the config sets no build tag and refuses a flagged binary"
else
	ladder no "goreleaser-snapshot.5  the config sets no build tag and refuses a flagged binary"
fi

# ---- goreleaser presence gate -----------------------------------------------
if ! command -v goreleaser >/dev/null 2>&1; then
	echo "----------------------------------------"
	if [ -n "${CI:-}" ]; then
		echo "FAIL  goreleaser-snapshot  goreleaser not installed — CI MUST have the release tool" >&2
		echo "goreleaser snapshot: goreleaser absent under CI — hard FAIL" >&2
		exit 1
	fi
	echo "PENDING (lab-tier): goreleaser not installed — the archive proof runs in CI." >&2
	echo "goreleaser snapshot: build-shape checks passed ($PASS ok); the live snapshot/archive proof is deferred to CI." >&2
	# Non-zero so an un-run archive proof never falsely passes the gate.
	exit 3
fi

# ---- live snapshot proof (goreleaser present) -------------------------------
# Use `release --snapshot` (not `build`): only the release pipeline exercises the
# archives: stanza and produces the tarball + checksums this gate asserts.
DIST="$REPO_ROOT/dist"
rm -rf "$DIST"

# The archive now references the supporting artifacts hack/release/stage.sh
# produces. This gate proves the manifest SHAPE, not the artifacts' contents, so
# it stages STUBS: nothing here needs a real Mach-O or a ~250 MB control-plane
# download, and keeping the network out is what lets this run anywhere. The
# release pipeline stages the real thing and verifies digests.
#
# The stub set is DERIVED IN FULL from `k3sm install --print-required-artifacts`
# — the same witness goreleaser-snapshot.3 asserts the archive's members against, and the same
# contract hack/release/stage.sh produces into build/stage/ for a real release.
# ONE witness, both sides: an artifact added to pkg/install.RequiredSiblings is
# staged here and demanded there in the same edit, so this gate can only ever go
# red for a MISSING MANIFEST MEMBER — never for a stale stub list.
#
# FIXED 2026-09-03. This loop previously derived only the cp-payload half and
# re-typed the root-level half by hand, which is the second copy that went stale:
# the vm path added k3sm-vmhost to RequiredSiblings and to .goreleaser.yaml, no
# stub was staged for it, and goreleaser aborted the whole release with
# "globbing failed for pattern build/stage/k3sm-vmhost" — reddening 15 rungs for
# a defect in this gate's own fixture rather than in the manifest it gates.
#
# Fail-closed: the derivation's exit status is captured (never swallowed with
# 2>/dev/null) and an empty set is a hard FAIL. A silent derivation failure would
# stage nothing, and "goreleaser could not find its inputs" must not be reported
# as a manifest defect.
STAGE="$REPO_ROOT/build/stage"
rm -rf "$REPO_ROOT/build"
mkdir -p "$STAGE"
# Both Go runs below get the release environment. The module cache stays the
# caller's, so a warm one keeps this gate off the network; go.sum vouches for it.
SCRUB="$(mktemp -d -t k3sm-goreleaser)"
trap 'rm -rf "$REPO_ROOT/build"; chmod -R u+w "$SCRUB"; rm -rf "$SCRUB"' EXIT
MODCACHE="$(go env GOMODCACHE)"
scrubbed() { release_scrubbed "$SCRUB" env "GOMODCACHE=$MODCACHE" GOWORK=off "$@"; }
REQ_RC=0
REQUIRED="$( (cd "$REPO_ROOT" && scrubbed go run ./cmd/k3sm install --print-required-artifacts) )" || REQ_RC=$?
if [ "$REQ_RC" -ne 0 ] || [ -z "$REQUIRED" ]; then
	ladder no "goreleaser-snapshot.2  derive the required-artifact set (k3sm install --print-required-artifacts exited $REQ_RC) — the staging fixture cannot be built, so the archive proof MEASURED NOTHING"
	echo "----------------------------------------"
	echo "goreleaser snapshot: $PASS passed, $FAIL failed" >&2
	exit 1
fi
while IFS= read -r rel; do
	[ -n "$rel" ] || continue
	mkdir -p "$STAGE/$(dirname "$rel")"
	printf 'stub\n' >"$STAGE/$rel"
done <<EOF
$REQUIRED
EOF

if ( cd "$REPO_ROOT" && scrubbed goreleaser release --snapshot --clean --skip=publish,sign,notarize ); then
	ladder ok "goreleaser-snapshot.2  goreleaser snapshot release succeeded"
else
	ladder no "goreleaser-snapshot.2  goreleaser snapshot release succeeded"
fi

# snapshot.3 — the archive carries every artifact `k3sm install` resolves beside the
# binary, at the path it resolves it. The expected set is DERIVED from
# pkg/install.RequiredSiblings via the binary's own flag, so adding an artifact
# there reddens this gate until a manifest member appears for it.
TARBALL="$(find "$DIST" -name '*darwin*arm64*.tar.gz' -print -quit 2>/dev/null || true)"
if [ -n "$TARBALL" ] && [ -f "$TARBALL" ]; then
	ladder ok "goreleaser-snapshot.3  darwin/arm64 archive produced ($(basename "$TARBALL"))"
	mkdir "$SCRUB/archive"
	if tar xzf "$TARBALL" -C "$SCRUB/archive" && devflag_problems "$SCRUB/archive"; then
		ladder ok "goreleaser-snapshot.5  the archive carries no development flag"
	else
		ladder no "goreleaser-snapshot.5  the archive carries no development flag"
	fi
	members="$(tar tzf "$TARBALL")"
	# The SAME derived set the stubs were staged from — re-running the binary here
	# could only introduce a skew between what was staged and what is demanded.
	required="$REQUIRED"
	# k3sm/k3sm-netd/LICENSE/NOTICE are the manifest's own members; the rest are
	# derived. cp-payload members are asserted with their DIRECTORY prefix, since
	# landing them at the archive root is the exact mis-encoding that breaks install.
	for want in k3sm k3sm-netd LICENSE NOTICE; do
		if grep -qE "(^|/)${want}$" <<<"$members"; then
			ladder ok "goreleaser-snapshot.3  archive contains $want"
		else
			ladder no "goreleaser-snapshot.3  archive contains $want"
		fi
	done
	for want in $required; do
		case "$want" in
		cp-payload/*) pat="(^|/)$(printf '%s' "$want" | sed 's|/|/|g')$" ;;
		*) pat="(^|/)${want}$" ;;
		esac
		if grep -qE "$pat" <<<"$members"; then
			ladder ok "goreleaser-snapshot.3  archive contains $want"
		else
			ladder no "goreleaser-snapshot.3  archive contains $want (required by pkg/install.RequiredSiblings)"
		fi
	done
else
	ladder no "goreleaser-snapshot.3  darwin/arm64 archive produced"
fi

# snapshot.4 — a checksums file is produced.
if grep -q . <<<"$(find "$DIST" -name '*checksums.txt' -print -quit)"; then
	ladder ok "goreleaser-snapshot.4  checksums file produced"
else
	ladder no "goreleaser-snapshot.4  checksums file produced"
fi

echo "----------------------------------------"
echo "goreleaser snapshot: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
echo "================ goreleaser snapshot GREEN ================"
