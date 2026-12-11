#!/usr/bin/env bash
# Copyright The k3sm Authors.
# SPDX-License-Identifier: Apache-2.0
#
# The docs describe the cluster registry as k3sm's own.
#
# --check asserts that docs/DESIGN.md, docs/user/** and README.md say what the
# registry serves, that it collects its own garbage, and that the push gate fronts
# its writes, with no mention of the third-party registry it replaces, and that
# CHANGELOG.md has an entry saying so under Unreleased or the newest release
# (history below it may still name the old one).
#
# Usage: hack/acceptance/registry-docs.sh [--check]
# No argument and --check are the same run.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"

case "${1:-}:$#" in
:0 | --check:1) ;;
*) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

cd "$K3SM_ROOT"
fail() { echo "registry-docs: FAIL: $1"; exit 1; }

if grep -rniE '\bzot\b' docs/DESIGN.md docs/user README.md; then
	fail "a doc still names zot"
fi
grep -qi "k3sm's own" docs/DESIGN.md || fail "DESIGN.md does not call the registry k3sm's own"
grep -qiE 'registry.*(OCI|distribution)|(OCI|distribution).*registry' docs/DESIGN.md || fail "DESIGN.md does not say what the registry serves"
grep -qi 'garbage' docs/DESIGN.md || fail "DESIGN.md does not describe registry GC"
grep -qi 'push gate' docs/DESIGN.md || fail "DESIGN.md does not describe the push gate"
grep -qi "k3sm's own" docs/user/registry.md || fail "registry.md does not call the registry k3sm's own"
grep -qi 'garbage collection' docs/user/registry.md || fail "registry.md does not describe GC"
grep -qi 'push gate' docs/user/registry.md || fail "registry.md does not describe the push gate"
grep -qi "registry" README.md || fail "README.md does not mention the registry"

# The newest entries: Unreleased plus the newest stamped release. Stamping a
# release moves the Unreleased entries under "## vX.Y.Z" (17af5cd1 stamped
# v0.3.0) and leaves Unreleased empty, so the entry lives in one or the other.
newest="$(awk '/^## /{ if ($2 == "Unreleased") { f = 1; next } if (rel++) exit; f = 1; next } f' CHANGELOG.md)"
grep -qi "registry" <<<"$newest" && grep -qi "k3sm's own" <<<"$newest" ||
	fail "CHANGELOG.md has no entry under Unreleased or the newest release saying the registry is k3sm's own"
echo "registry-docs: PASS"
