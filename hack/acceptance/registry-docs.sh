#!/usr/bin/env bash
# Copyright The k3sm Authors.
# SPDX-License-Identifier: Apache-2.0
#
# The docs describe the cluster registry as k3sm's own.
#
# --check asserts that docs/DESIGN.md, docs/user/** and README.md say what the
# registry serves, that it collects its own garbage, and that the push gate fronts
# its writes, with no mention of the third-party registry it replaces, and that
# CHANGELOG.md has an entry saying so above the v0.2.3 section, the last release
# that shipped the registry it replaces (history from there down may still name
# the old one).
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

# Every section newer than v0.2.3, the last release that shipped the registry
# this one replaces. The entry was written under Unreleased and stamped into
# v0.3.0; a later release adds sections above it, so "the newest release" stops
# holding it after one release. A changelog with no v0.2.3 heading is refused,
# so the check cannot pass by reading the whole file.
grep -q '^## v0\.2\.3 ' CHANGELOG.md || fail "CHANGELOG.md has no v0.2.3 section to bound the search"
newest="$(awk '/^## v0\.2\.3 /{ exit } { print }' CHANGELOG.md)"
grep -qi "registry" <<<"$newest" && grep -qi "k3sm's own" <<<"$newest" ||
	fail "CHANGELOG.md has no entry above the v0.2.3 section saying the registry is k3sm's own"
echo "registry-docs: PASS"
