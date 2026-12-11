#!/usr/bin/env bash
#
# k3sm privilege-model doc acceptance gate — the runnable proof that docs/privilege-model.md
# no longer claims the io.k3sm.* pf anchor survives uninstall.
#
# The defect this documents against: the doc's Uninstall bullet said the
# anchor "is not removed" and uninstall "does *not* flush all privileged
# state" — stale since the uninstall pf-anchor gate, which added FlushMeshPFAnchor
# (pkg/install/install_darwin.go) as an unconditional, best-effort uninstall
# backstop (pkg/install/install.go wires it into every Uninstall call). This
# gate asserts the corrected sentence is present, the stale claim is gone, and
# the doc now says k3sm never enables, disables or configures the packet
# filter, so its enable state is whatever the Mac's owner set.
#
# CI TIER ONLY — no rig, no cluster, nothing runs. Every rung but the voice
# lint is a grep over checked-in text; content-anchored per the node-ip docs gate idiom
# (never heading-only).
#
# Usage:  hack/acceptance/privilege-model-doc.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"
SELF="$HERE/privilege-model-doc.sh"
DOC="$K3SM_ROOT/docs/privilege-model.md"
# The voice lint is not part of this repo. The rung runs only when the caller
# names the lint through K3SM_VOICE_LINT; otherwise it SKIPs.
VOICE_LINT="${K3SM_VOICE_LINT:-}"

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }

echo "==> k3sm privilege-model doc acceptance (privilege-model.md: uninstall flushes the mesh pf anchor)"

# ---- privilege-model-doc.0 — the gate parses and its source exists -------------------------
b0=ok
[ -f "$SELF" ] && bash -n "$SELF" || b0=no
[ -f "$DOC" ] || b0=no
ladder "$b0" "privilege-model-doc.0  gate parses (bash -n) + docs/privilege-model.md present"
if [ "$b0" != ok ]; then
	echo "----------------------------------------"
	echo "privilege-model doc: the gate or its source is missing/unparseable — nothing else can run" >&2
	echo "privilege-model doc: $PASS passed, $FAIL failed" >&2
	exit 1
fi

# ---- privilege-model-doc.1 — the stale "anchor is not removed" claim is gone ---------------
stale=ok
grep -qi 'anchor is not removed' "$DOC" && stale=no
grep -qi 'does .\{0,4\}not\* flush all privileged state' "$DOC" && stale=no
grep -qi 'flush the anchor by hand' "$DOC" && stale=no
ladder "$stale" "privilege-model-doc.1  the stale not-removed / does-not-flush claim is gone"

# ---- privilege-model-doc.2 — the corrected sentence: uninstall flushes the anchor ----------
fixed=ok
grep -qi 'flushes the mesh' "$DOC" || fixed=no
grep -qF 'io.k3sm.mesh' "$DOC" || fixed=no
grep -qi 'best-effort backstop' "$DOC" || fixed=no
grep -qi 'pfctl.*failure is reported' "$DOC" || fixed=no
grep -qi 'never stops the rest of uninstall' "$DOC" || fixed=no
ladder "$fixed" "privilege-model-doc.2  the corrected sentence names the best-effort pfctl flush and its failure handling"

# ---- privilege-model-doc.3: the doc states who owns pf's enable state --------------------
# Joined into one line first: the sentence legitimately wraps across the
# markdown source's soft line breaks, and a per-line grep would be fooled by
# reflowing prose that says nothing at all. The resolved sentence: k3sm never
# enables, disables or configures pf, so pf's state is the Mac owner's.
deferred=ok
JOINED="$(tr '\n' ' ' < "$DOC" | tr -s ' ')"
grep -qi 'never enables, disables or configures' <<<"$JOINED" || deferred=no
grep -qi 'whatever the Mac.s owner set' <<<"$JOINED" || deferred=no
ladder "$deferred" "privilege-model-doc.3  the doc states k3sm never enables or configures pf"

# ---- privilege-model-doc.4 — the workspace voice lint, fatal-only --------------------------
v=ok
if [ -z "$VOICE_LINT" ] || [ ! -f "$VOICE_LINT" ]; then
	echo "SKIP  privilege-model-doc.4  voice lint not named (set K3SM_VOICE_LINT); the workspace ci owns it at publish"
	v=skip
else
	if ! bash "$VOICE_LINT" --stdin --tier source --as docs/privilege-model.md < "$DOC" >/tmp/privilege-model-doc-voice.$$ 2>&1; then
		v=no
		echo "  ---- voice lint output ----"
		sed 's/^/  /' /tmp/privilege-model-doc-voice.$$
		echo "  ----------------------------"
	fi
	rm -f /tmp/privilege-model-doc-voice.$$
fi
if [ "$v" != skip ]; then
	ladder "$v" "privilege-model-doc.4  the voice lint reports no fatal finding over the changed file"
fi

echo "----------------------------------------"
echo "privilege-model doc: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
echo "================ privilege-model doc GREEN ================"
