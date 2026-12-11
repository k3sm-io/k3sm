#!/usr/bin/env bash
#
# k3sm node runbook acceptance gate — the runnable proof that
# docs/user/troubleshooting.md carries a real runbook for a node that went
# offline while it was running Pods, not just a pointer at kubectl.
#
# The defect this documents against: a Pod bound to a Mac that goes away stays
# `Terminating` forever, because nothing on that Mac can confirm the container
# is gone. The only escape is the upstream `node.kubernetes.io/out-of-service`
# taint (podgc then force-deletes the stuck Pods), and the doc has to say so
# with the exact taint key, its `NoExecute` effect, the force-delete fallback,
# and the asleep-vs-actually-off distinction first, or a reader tells a
# sleeping Mac it is out of service.
#
# CI TIER ONLY — no rig, no cluster, nothing runs. Every rung but the voice
# lint is a grep over checked-in text; content-anchored per the node-ip docs gate idiom
# (never heading-only), so a heading with no real content under it still fails.
#
# Usage:  hack/acceptance/node-offline-runbook.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"
SELF="$HERE/node-offline-runbook.sh"
DOC="$K3SM_ROOT/docs/user/troubleshooting.md"
MULTINODE_DOC="$K3SM_ROOT/docs/user/multi-node.md"
# The voice lint is not part of this repo. The rung runs only when the caller
# names the lint through K3SM_VOICE_LINT; otherwise it SKIPs.
VOICE_LINT="${K3SM_VOICE_LINT:-}"

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }

echo "==> k3sm node runbook acceptance (offline-node stuck-terminating runbook)"

# ---- node-offline-runbook.0 — the gate parses and its sources exist -------------------------
b0=ok
[ -f "$SELF" ] && bash -n "$SELF" || b0=no
[ -f "$DOC" ] || b0=no
[ -f "$MULTINODE_DOC" ] || b0=no
ladder "$b0" "node-offline-runbook.0  gate parses (bash -n) + both docs present"
if [ "$b0" != ok ]; then
	echo "----------------------------------------"
	echo "node runbook: the gate or its sources are missing/unparseable — nothing else can run" >&2
	echo "node runbook: $PASS passed, $FAIL failed" >&2
	exit 1
fi

# ---- node-offline-runbook.1 — the section heading exists -------------------------------------
h=ok
grep -qE '^## .*Node Went Offline.*Stuck Terminating' "$DOC" || h=no
ladder "$h" "node-offline-runbook.1  troubleshooting.md has an offline-node/stuck-terminating heading"

# Scope every remaining troubleshooting.md rung to the section body, from that
# heading to the next H2 (or EOF) — never the whole file, or a coincidental hit
# elsewhere (or the gate's own comment header) would pass a missing section.
start_line="$(grep -nE '^## .*Node Went Offline.*Stuck Terminating' "$DOC" | sed -n 1p | cut -d: -f1)"
if [ -n "$start_line" ]; then
	end_line="$(awk -v s="$start_line" 'NR>s && /^## /{print NR; exit}' "$DOC")"
	[ -n "$end_line" ] || end_line=$(( $(wc -l < "$DOC") + 1 ))
	SECTION="$(sed -n "${start_line},$((end_line-1))p" "$DOC")"
else
	SECTION=""
fi

# ---- node-offline-runbook.2 — asleep-vs-actually-off comes FIRST, before any escape ----------
a=ok
if [ -z "$SECTION" ]; then
	a=no
else
	grep -qi 'asleep' <<<"$SECTION" || a=no
	grep -qi 'ping its LAN address\|ping.*LAN' <<<"$SECTION" || a=no
	# It must precede the taint command, or a reader could act before checking.
	asleep_pos="$(printf '%s\n' "$SECTION" | grep -ni 'asleep' | sed -n 1p | cut -d: -f1)"
	taint_pos="$(printf '%s\n' "$SECTION" | grep -ni 'kubectl taint node' | sed -n 1p | cut -d: -f1)"
	if [ -z "$asleep_pos" ] || [ -z "$taint_pos" ] || [ "$asleep_pos" -ge "$taint_pos" ]; then
		a=no
	fi
fi
ladder "$a" "node-offline-runbook.2  the asleep/off-network check precedes the taint escape, with the LAN-ping check named"

# ---- node-offline-runbook.3 — the branch: a Mac coming back stops after the taint -----------
br=ok
if [ -z "$SECTION" ]; then
	br=no
else
	grep -qi 'coming back' <<<"$SECTION" || br=no
	grep -qi 'stop after' <<<"$SECTION" || br=no
	grep -qi 'leaving the cluster' <<<"$SECTION" || br=no
	grep -q 'multi-node.md#removing-a-worker' <<<"$SECTION" || br=no
fi
ladder "$br" "node-offline-runbook.3  the section names the coming-back-vs-leaving branch and cross-links the removal flow"

# ---- node-offline-runbook.4 — the exact taint key and NoExecute effect ----------------------
t=ok
if [ -z "$SECTION" ]; then
	t=no
else
	grep -qF 'kubectl taint node <name> node.kubernetes.io/out-of-service=nodeshutdown:NoExecute' <<<"$SECTION" || t=no
	grep -qF 'kubectl taint node <name> node.kubernetes.io/out-of-service:NoExecute-' <<<"$SECTION" || t=no
fi
ladder "$t" "node-offline-runbook.4  the section gives the exact apply and remove out-of-service NoExecute taint commands"

# ---- node-offline-runbook.5 — the force-delete fallback, in the split-brain-safe form -------
f=ok
if [ -z "$SECTION" ]; then
	f=no
else
	grep -qF -- '--grace-period=0' <<<"$SECTION" || f=no
	grep -qi 'force' <<<"$SECTION" || f=no
	grep -qi 'two copies can run at once' <<<"$SECTION" || f=no
	# No em dash anywhere in the section, per the public-tier voice rule; the
	# voice lint below also catches this, but pinning it here names WHY. The
	# literal byte match (not -P, absent from BSD grep) is portable to macOS.
	grep -qF $'\xe2\x80\x94' <<<"$SECTION" && f=no
fi
ladder "$f" "node-offline-runbook.5  the force-delete escape names --grace-period=0 and the split-brain caveat without an em dash"

# ---- node-offline-runbook.6 — the k3sm status pointer ---------------------------------------
s=ok
if [ -z "$SECTION" ]; then
	s=no
else
	grep -qi 'k3sm status' <<<"$SECTION" || s=no
fi
ladder "$s" "node-offline-runbook.6  the section points at the k3sm status workloads-row pointer"

# ---- node-offline-runbook.7 — the DaemonSet rollout prevention advice -----------------------
d=ok
if [ -z "$SECTION" ]; then
	d=no
else
	grep -qi 'maxSurge' <<<"$SECTION" || d=no
	grep -qi 'maxUnavailable' <<<"$SECTION" || d=no
	grep -qi 'DaemonSet' <<<"$SECTION" || d=no
fi
ladder "$d" "node-offline-runbook.7  the section covers DaemonSet surge settings so one offline node cannot freeze a rollout"

# ---- node-offline-runbook.8 — multi-node.md carries the cross-link back ---------------------
m=ok
grep -q 'troubleshooting.md#a-node-went-offline-and-pods-are-stuck-terminating' "$MULTINODE_DOC" || m=no
ladder "$m" "node-offline-runbook.8  multi-node.md cross-links the new troubleshooting section"

# ---- node-offline-runbook.9 — the workspace voice lint, fatal-only --------------------------
v=ok
if [ -z "$VOICE_LINT" ] || [ ! -f "$VOICE_LINT" ]; then
	echo "SKIP  node-offline-runbook.9  voice lint not named (set K3SM_VOICE_LINT); the workspace ci owns it at publish"
	v=skip
else
	if ! bash "$VOICE_LINT" --stdin --tier source --as docs/user/troubleshooting.md < "$DOC" >/tmp/node-offline-runbook-voice.$$ 2>&1; then
		v=no
		echo "  ---- voice lint output ----"
		sed 's/^/  /' /tmp/node-offline-runbook-voice.$$
		echo "  ----------------------------"
	fi
	rm -f /tmp/node-offline-runbook-voice.$$
fi
if [ "$v" != skip ]; then
	ladder "$v" "node-offline-runbook.9  the voice lint reports no fatal finding over the changed file"
fi

echo "----------------------------------------"
echo "node runbook: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
echo "================ node runbook GREEN ================"
