#!/usr/bin/env bash
#
# k3sm kubelet serving cert acceptance gate — the runnable proof that a node's kubelet SERVING cert
# chains to the CA the apiserver was told to verify it against.
#
# The defect (lab D6, observed on a live two-Mac cluster): `k3sm server --mesh-ip`
# starts the apiserver with --kubelet-certificate-authority=<cluster CA>, but
# kubeletServingTLS ALWAYS minted certs.SelfSignedServing and never consumed the
# cluster-CA-issued keypair the join wire had been delivering since the multi-node join work. Every node
# therefore presented a cert chaining to nothing:
#
#   Error from server: Get "https://<node>:10250/containerLogs/...":
#   x509: certificate signed by unknown authority
#
# — kubectl logs/exec broken CLUSTER-WIDE while every node reported Ready. It was
# proven on the control-plane node's own kubelet, which is the half the original
# prescription missed: that node never joins, so consuming the join response repairs
# only WORKERS. The server must mint its own from the same cluster CA.
#
# The fix, in one sentence per role: a worker uses the pair its join delivered; a
# server mints its own (365d, in memory, SANs covering every address the apiserver
# may dial it at), on every topology, because a single-node server's metrics-server
# verifies the kubelet against the cluster CA too; only the standalone node and dev
# paths self-sign. Neither role falls back: a missing pair or a failed mint stops
# the node.
#
# TWO TIERS, split by what can be proven without booting a cluster:
#
#   CI TIER (always runs, GOARCH=arm64 CGO_ENABLED=1 pinned) — the unit-provable
#   half: the issued pair is what :10250 presents and it chains to the cluster CA;
#   the client-auth stamping survives on the same config; the half-pair refusal
#   names the SERVER as the cause; the join-delivered pair reaches the worker's node
#   and an empty one refuses the start; the server's own mint chains to the cluster
#   CA and its SAN set covers the divergent registered InternalIP of the no-datapath
#   posture; a CA that cannot issue FAILS CLOSED rather than degrading to
#   self-signed; --kubelet-certificate-authority is emitted IFF Config.KubeletCAFile
#   is set (the DESIGN §5c divergence this change is most likely to perturb); and the
#   rotation report lists the newly re-minted artifact. Plus structural pins, so the
#   gate reddens if a call site is deleted or a second self-signing path appears.
#   RED BEFORE: on the unmodified tree kubeletServingTLS takes no pair and
#   setServerKubeletServing does not exist, so the Go legs fail to build and every
#   structural pin fails.
#
#   LAB TIER (K3SM_LAB=1, a dev Mac; NO root) — the live proof, over the real TLS
#   handshake: boot `k3sm server --mesh-ip 127.0.0.1 --network none` — the FLAG
#   alone, no mesh device, so this gate does not secretly depend on the server-mesh
#   server-side mesh bring-up — verify the cert :10250 actually presents against
#   <workDir>/tls/cluster-ca.crt and that its SANs cover the address the node
#   REGISTERED, then run `kubectl logs` on a Running pod, which is the apiserver
#   making that judgement itself rather than openssl making it. Then the same boot
#   WITHOUT --mesh-ip must present a cert that verifies against its own cluster CA
#   and names only the node's own addresses, which keeps the single-node posture
#   pinned rather than merely unbroken. It needs no root (the datapath is
#   off and every port is off-default), but it downloads the control-plane payload on
#   a cold cache and mutates host listeners, so it is opt-in. Without K3SM_LAB the
#   lab rungs are announced LAB-PENDING and never silently pass.
#
# WHAT THIS GATE DOES NOT PROVE: the round trip against a JOINED WORKER. One Mac has
# no second node, so the worker path — the join-delivered pair, d3 — is exercised
# here only in unit form. That leg is the two-Mac session; it is announced
# LAB-PENDING below and never counted as a pass.
#
# The GOARCH=arm64 pin is a CORRECTNESS requirement, not hygiene: this Mac's Go
# toolchain may itself be x86_64-under-Rosetta, and the product is darwin/arm64-only.
#
# Usage:  hack/acceptance/kubelet-serving-cert.sh            # CI tier only
#         K3SM_LAB=1 hack/acceptance/kubelet-serving-cert.sh # + the live mesh/single-node boots
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"
SELF="$HERE/kubelet-serving-cert.sh"
NODE_GO="$K3SM_ROOT/cmd/k3sm/node.go"
AGENT_GO="$K3SM_ROOT/cmd/k3sm/agent.go"
SERVER_GO="$K3SM_ROOT/cmd/k3sm/server.go"
SERVING_GO="$K3SM_ROOT/pkg/certs/serving.go"
ROTATE_GO="$K3SM_ROOT/pkg/executor/rotate.go"
DESIGN_MD="$K3SM_ROOT/docs/DESIGN.md"

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }
lab_pending() { echo "LAB-PENDING  $1"; }

echo "==> k3sm kubelet serving cert acceptance (the kubelet serving cert chains to the cluster CA the apiserver verifies against)"

# ---- kubelet-serving-cert.0 — the gate parses and every wiring source exists ----------------
b0=ok
[ -f "$SELF" ] && bash -n "$SELF" || b0=no
for f in "$NODE_GO" "$AGENT_GO" "$SERVER_GO" "$SERVING_GO" "$ROTATE_GO" "$DESIGN_MD"; do
	[ -f "$f" ] || b0=no
done
ladder "$b0" "kubelet-serving-cert.0  gate parses (bash -n) + node.go, agent.go, server.go, certs/serving.go, executor/rotate.go, DESIGN.md present"
if [ "$b0" != ok ]; then
	echo "----------------------------------------"
	echo "kubelet serving cert: the gate or a wiring source is missing/unparseable — nothing else can run" >&2
	echo "kubelet serving cert: $PASS passed, $FAIL failed" >&2
	exit 1
fi

# ---- kubelet-serving-cert.1 — the serving cert is a PARAMETER, not always self-signed -------
# The shipped bug was a single unconditional certs.SelfSignedServing call. It may
# now appear only inside the fallback, and only in that one file: a second call site
# in server.go or agent.go would be the defect re-entering through another door.
p=ok
grep -qE 'func kubeletServingTLS\(auth \*provider\.KubeletEndpointAuth, servingCertPEM, servingKeyPEM \[\]byte' "$NODE_GO" || p=no
grep -qE 'tls\.X509KeyPair\(servingCertPEM, servingKeyPEM\)' "$NODE_GO" || p=no
grep -qE 'errHalfKubeletServingPair' "$NODE_GO" || p=no
# The CALL form (a trailing paren), so a doc comment naming the function — which
# both files legitimately do — is not mistaken for a second self-signing path.
[ "$(grep -c 'certs\.SelfSignedServing(' "$NODE_GO")" = 1 ] || p=no
grep -q 'certs\.SelfSignedServing(' "$SERVER_GO" && p=no
grep -q 'certs\.SelfSignedServing(' "$AGENT_GO" && p=no
ladder "$p" "kubelet-serving-cert.1  kubeletServingTLS consumes an issued keypair; self-signing survives as the single dev fallback and nowhere else"

# ---- kubelet-serving-cert.2 — the worker hop (join response -> in-process node) -------------
a=ok
grep -qE 'kubeletServingCertPEM: res\.KubeletServingCertPEM' "$AGENT_GO" || a=no
grep -qE 'kubeletServingKeyPEM:  res\.KubeletServingKeyPEM' "$AGENT_GO" || a=no
grep -qE 'if err := requireJoinedServingPair\(res\); err != nil' "$AGENT_GO" || a=no
ladder "$a" "kubelet-serving-cert.2  agentNodeOptions passes the join-delivered pair through, and runAgent refuses a join that carried none"

# ---- kubelet-serving-cert.3 — the control-plane half (the observed defect) -----------------
s=ok
# The CA it signs with is the hierarchy serverNodeOptions loads on EVERY topology
# (nodeHierarchy), never plan.hierarchy, which is set on the mesh path only.
grep -qE 'nodeHierarchy, err := certs\.EnsureHierarchy\(opts\.workDir, opts\.role\(\), opts\.posture\(\)\)' "$SERVER_GO" || s=no
grep -qE 'if err := setServerKubeletServing\(&nodeOpts, nodeHierarchy, opts\.meshIP\); err != nil' "$SERVER_GO" || s=no
grep -qE 'hierarchy\.Cluster\.IssueServing\(' "$SERVER_GO" || s=no
grep -qE 'kubeletServingValidFor = 365 \* 24 \* time\.Hour' "$SERVER_GO" || s=no
grep -qE 'proxyableNodeIP\(advertised\)' "$SERVER_GO" || s=no
ladder "$s" "kubelet-serving-cert.3  a mesh server mints its OWN cluster-CA serving cert (365d, SANs including the derived InternalIP)"

# The ORDER: the mint reads the finished nodeOpts, so it must sit after the literal
# and before the node starts. A mint placed earlier would compute its SAN set off
# fields that are not filled in yet — the SAN-mismatch reproduction of this defect.
# Since the server decomposition the literal, the mint and startNode live in two
# functions, so the order is pinned structurally, never by line numbers across
# functions: (i) serverNodeOptions builds the literal, mints on it, and its ONLY
# success return hands back that minted value; (ii) runServer takes nodeOpts from
# serverNodeOptions, never reassigns it, and passes it to startNode.
func_body() { awk -v re="$2" '$0 ~ re {on=1} on {print} on && /^}/ {exit}' "$1"; }
build_body="$(func_body "$SERVER_GO" '^func serverNodeOptions[(]')"
drive_body="$(func_body "$SERVER_GO" '^func runServer[(]')"
lit_ln="$(printf '%s\n' "$build_body" | grep -n 'nodeOpts := nodeOptions{' | sed -n 1p | cut -d: -f1 || true)"
mint_ln="$(printf '%s\n' "$build_body" | grep -n 'setServerKubeletServing(&nodeOpts, nodeHierarchy' | sed -n 1p | cut -d: -f1 || true)"
ret_ln="$(printf '%s\n' "$build_body" | grep -n 'return nodeOpts, nil' | sed -n 1p | cut -d: -f1 || true)"
ret_n="$(printf '%s\n' "$build_body" | grep -c 'return nodeOpts' || true)"
if [ -n "$lit_ln" ] && [ -n "$mint_ln" ] && [ -n "$ret_ln" ] && [ "$ret_n" = 1 ] &&
	[ "$lit_ln" -lt "$mint_ln" ] && [ "$mint_ln" -lt "$ret_ln" ]; then
	ladder ok "kubelet-serving-cert.3  serverNodeOptions: nodeOptions literal(+$lit_ln) < setServerKubeletServing(+$mint_ln) < its only success return(+$ret_ln)"
else
	ladder no "kubelet-serving-cert.3  serverNodeOptions ordering: literal(+${lit_ln:-none}) < setServerKubeletServing(+${mint_ln:-none}) < sole 'return nodeOpts, nil'(+${ret_ln:-none}, count=${ret_n:-0})"
fi
call_ln="$(printf '%s\n' "$drive_body" | grep -n 'nodeOpts, err := serverNodeOptions(' | sed -n 1p | cut -d: -f1 || true)"
start_ln="$(printf '%s\n' "$drive_body" | grep -n 'return startNode(ctx, nodeOpts)' | sed -n 1p | cut -d: -f1 || true)"
reassign="$(printf '%s\n' "$drive_body" | grep -cE '(^|[^.[:alnum:]_])nodeOpts(\.[[:alnum:]_]+)?(, [[:alnum:]_]+)?[[:space:]]*(=[^=]|:=)' || true)"
if [ -n "$call_ln" ] && [ -n "$start_ln" ] && [ "$call_ln" -lt "$start_ln" ] && [ "$reassign" = 1 ]; then
	ladder ok "kubelet-serving-cert.3  runServer: nodeOpts from serverNodeOptions(+$call_ln) reaches startNode(+$start_ln) unreassigned"
else
	ladder no "kubelet-serving-cert.3  runServer: serverNodeOptions(+${call_ln:-none}) < startNode(ctx, nodeOpts)(+${start_ln:-none}), assignments to nodeOpts=${reassign:-0} (want 1)"
fi

# ---- kubelet-serving-cert.4 — the rotation report stays complete ---------------------------
# Every server topology mints the pair, so reissuedArtifacts lists it and reports
# it present unconditionally (pinned inside each function's own body, so a call
# elsewhere in the file cannot stand in for the listing).
r=ok
grep -qE '^[[:space:]]*kubeletServingArtifact\(\),' <<<"$(func_body "$ROTATE_GO" '^func reissuedArtifacts[(]')" || r=no
grep -qE 'Present:[[:space:]]+true,' <<<"$(func_body "$ROTATE_GO" '^func kubeletServingArtifact[(][)] RotationArtifact')" || r=no
ladder "$r" "kubelet-serving-cert.4  reissuedArtifacts lists the newly re-minted kubelet serving pair (the report's completeness contract)"

# ---- kubelet-serving-cert.5 — the docs describe the mechanism, not the aspiration ----------
d=ok
grep -q 'two mint sites and one anchor' "$DESIGN_MD" || d=no
grep -q 'setServerKubeletServing' "$DESIGN_MD" || d=no
grep -q 'SCOPE — this is the standalone `k3sm node` and dev cert, and nothing else' "$SERVING_GO" || d=no
grep -q 'No `k3sm server` cluster uses it, on any topology' "$SERVING_GO" || d=no
grep -q 'kubelet-certificate-authority' "$SERVING_GO" || d=no   # the mechanism, not a backlog id (public code carries no ids since #319)
ladder "$d" "kubelet-serving-cert.5  DESIGN §5c names both mint sites, and SelfSignedServing's doc scopes itself to the dev posture"

# ---- Go leg runner (GOARCH=arm64 CGO_ENABLED=1) ----------------------------
GOFLAGS_ENV=(env GOARCH=arm64 CGO_ENABLED=1)

# run_test <id> <min-subtests> <TestName> <pkg> [extra go test flags...]
# Asserts the leg actually RAN: `go test -run <filter>` EXITS 0 on a zero-match
# filter, so a renamed test would read PASS forever.
run_test() {
	local id="$1" min="$2" name="$3" pkg="$4"; shift 4
	local out rc=0 ran
	out="$(cd "$K3SM_ROOT" && "${GOFLAGS_ENV[@]}" go test -count=1 -v "$@" -run "^${name}\$" "$pkg" 2>&1)" || rc=$?
	if [ "$rc" -ne 0 ]; then
		printf '%s\n' "$out" | tail -30
		ladder no "$id  $name ($pkg) passed"
		return
	fi
	if grep -qE 'no tests to run|no test files' <<<"$out"; then
		ladder no "$id  $name ($pkg) actually RAN — go test reported no tests to run (renamed test?)"
		return
	fi
	if ! grep -qE "^[[:space:]]*--- PASS: ${name}( |\$)" <<<"$out"; then
		ladder no "$id  $name ($pkg) actually RAN — no top-level --- PASS line"
		return
	fi
	ran="$(printf '%s\n' "$out" | grep -cE "^[[:space:]]*--- PASS: ${name}/" || true)"
	if [ "$ran" -ge "$min" ]; then
		ladder ok "$id  $name ($pkg): $ran subtests passed (min $min)"
	else
		ladder no "$id  $name ($pkg): only $ran subtests passed, want >= $min"
	fi
}

# ---- kubelet-serving-cert.6 — the serving half of :10250 (d1/d2) ---------------------------
run_test "kubelet-serving-cert.6" 0 TestKubeletServingTLSUsesIssuedPair        ./cmd/k3sm/
run_test "kubelet-serving-cert.6" 0 TestKubeletServingTLSSelfSignedDefault     ./cmd/k3sm/
run_test "kubelet-serving-cert.6" 2 TestKubeletServingTLSRejectsHalfPair       ./cmd/k3sm/

# ---- kubelet-serving-cert.7 — the worker path (d3) -----------------------------------------
run_test "kubelet-serving-cert.7" 4 TestAgentNodeOptionsCarriesServingPair     ./cmd/k3sm/

# ---- kubelet-serving-cert.8 — the control-plane path, incl. fail-closed (d4) ---------------
# The mesh mint (the mesh and no-datapath legs). The non-mesh leg is its own test
# since every server topology mints: the single-node mint chains to the cluster CA,
# its SANs equal the mesh SANs minus the mesh IP, and it fails closed too.
run_test "kubelet-serving-cert.8" 2 TestServerMeshNodeOptionsMintFromClusterCA ./cmd/k3sm/
run_test "kubelet-serving-cert.8" 4 TestSingleNodeKubeletServingCertChainsToClusterCA ./cmd/k3sm/
run_test "kubelet-serving-cert.8" 3 TestServerMeshMintFailsClosedWithoutCA     ./cmd/k3sm/

# ---- kubelet-serving-cert.9 — the apiserver flag pin + the rotation report (d5) ------------
run_test "kubelet-serving-cert.9" 2 TestApiserverKubeletCAFlagIffConfigured    ./pkg/executor/
run_test "kubelet-serving-cert.9" 2 TestRotationReportsTheKubeletServingPair   ./pkg/executor/

# ---- kubelet-serving-cert.10 — the client-cert neighbour, unchanged -------------------------------
# This change edits the function that carries the CLIENT half. Presenting a
# verifiable serving cert while losing tls.RequireAndVerifyClientCert would trade
# this defect for a worse one, so the end-to-end authn proof runs here too.
run_test "kubelet-serving-cert.10" 5 TestKubeletEndpointRequiresClientCert     ./pkg/provider/ -race

# ============================================================================
# LAB TIER — live TLS against a real :10250 (K3SM_LAB=1, a dev Mac; no root).
# ============================================================================
if [ "${K3SM_LAB:-}" != 1 ]; then
	echo "----------------------------------------"
	echo "LAB tier (set K3SM_LAB=1 on a dev Mac to run; no root needed, ~5 min on a cold payload cache):"
	lab_pending "kubelet-serving-cert.L1  \`k3sm server --mesh-ip 127.0.0.1 --network none\` reaches apiserver healthz AND registers a node serving :10250"
	lab_pending "kubelet-serving-cert.L2  the cert :10250 presents VERIFIES against <workDir>/tls/cluster-ca.crt (RED before: self-signed certificate — the client-cert requirement does not hide this, the server cert is sent before client auth completes)"
	lab_pending "kubelet-serving-cert.L3  that leaf's SANs cover the address the node REGISTERED as its InternalIP"
	lab_pending "kubelet-serving-cert.L4  kubectl logs on a Running pod completes the apiserver->:10250 round trip (RED before: x509: certificate signed by unknown authority — the exact lab symptom)"
	lab_pending "kubelet-serving-cert.L5  a SINGLE-NODE boot's :10250 cert VERIFIES against its own <workDir>/tls/cluster-ca.crt and its IP SANs are the node's own (registered InternalIP + 127.0.0.1), no mesh address"
	lab_pending "kubelet-serving-cert.L6  [two-Mac harness] the same round trip against a JOINED WORKER — hack/lab/m3.sh at the two-Mac session, NOT provable on one Mac"
else
	LAB_ROOT="${K3SM_KUBELET_SERVING_CERT_LAB_ROOT:-/tmp/k3sm-kubelet-serving-cert}"
	LAB_BIN="$LAB_ROOT/k3sm"
	LAB_API_PORT=6457; LAB_KINE_PORT=2397; LAB_KUBELET_PORT=10267
	LAB_SCHED_PORT=11271; LAB_KCM_PORT=11269
	LAB_PID=""
	lab_down() {
		if [ -n "$LAB_PID" ] && kill -0 "$LAB_PID" 2>/dev/null; then
			kill -TERM "$LAB_PID" 2>/dev/null || true
			local n=0
			while kill -0 "$LAB_PID" 2>/dev/null; do
				n=$((n+1)); [ "$n" -gt 20 ] && { kill -9 "$LAB_PID" 2>/dev/null || true; break; }
				sleep 1
			done
		fi
		LAB_PID=""
	}
	trap lab_down EXIT INT TERM

	mkdir -p "$LAB_ROOT" "$LAB_ROOT/pod-logs"
	if (cd "$K3SM_ROOT" && "${GOFLAGS_ENV[@]}" go build -o "$LAB_BIN" ./cmd/k3sm); then
		ladder ok "kubelet-serving-cert.L0  built the k3sm binary under test"
	else
		ladder no "kubelet-serving-cert.L0  built the k3sm binary under test"
	fi

	# lab_boot <workdir> <node-name> [extra flags...] — boots a control plane and
	# waits for healthz. The bin/ payload cache is preserved across boots (a fresh
	# download per posture would double a cold run for no added proof), while the
	# datastore and the PKI are removed: a work dir that once booted the OTHER
	# posture carries the other posture's CA, which is exactly the confusion these
	# rungs exist to detect.
	lab_boot() {
		local wd="$1" node="$2"; shift 2
		mkdir -p "$wd/bin"
		find "$wd" -mindepth 1 -maxdepth 1 ! -name bin -exec rm -rf {} + 2>/dev/null || true
		nohup env CGO_ENABLED=1 "$LAB_BIN" server \
			--work-dir "$wd" --node-name "$node" --node-ip 127.0.0.1 \
			--runtime hostprocess --network none --pod-root "$LAB_ROOT/pods" \
			--pod-logs-dir "$LAB_ROOT/pod-logs" \
			--api-port "$LAB_API_PORT" --kine-port "$LAB_KINE_PORT" \
			--kubelet-port "$LAB_KUBELET_PORT" \
			--scheduler-port "$LAB_SCHED_PORT" --controller-manager-port "$LAB_KCM_PORT" \
			--ingress-http-port 0 --ingress-https-port 0 \
			"$@" > "$wd.log" 2>&1 &
		LAB_PID=$!
		# healthz alone is NOT the readiness this gate needs, for two reasons the
		# m14-servermesh gate learned the hard way. A `k3sm server` that dies
		# mid-bring-up can leave an apiserver child answering "ok" — a healthz-only
		# wait reports a healthy cluster over a corpse — and the in-process node's
		# :10250 listener comes up several steps AFTER healthz, so probing the
		# certificate at healthz races bring-up and reads nothing.
		local kc="$wd/bin/kubectl" n=0 healthy=no
		while [ "$n" -lt 200 ]; do
			kill -0 "$LAB_PID" 2>/dev/null || return 1
			if [ -x "$kc" ] && [ "$("$kc" --kubeconfig "$wd/k3sm.kubeconfig" get --raw /healthz 2>/dev/null)" = ok ]; then
				healthy=ok; break
			fi
			sleep 3; n=$((n+1))
		done
		[ "$healthy" = ok ] || return 1
		n=0
		while [ "$n" -lt 100 ]; do
			kill -0 "$LAB_PID" 2>/dev/null || return 1
			if [ "$("$kc" --kubeconfig "$wd/k3sm.kubeconfig" get node "$node" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = "True" ] &&
				nc -z 127.0.0.1 "$LAB_KUBELET_PORT" 2>/dev/null; then
				return 0
			fi
			sleep 3; n=$((n+1))
		done
		return 1
	}

	# presented_leaf <outfile> — the certificate :10250 actually sends. openssl's
	# handshake FAILS here by design (the apiserver requires a client cert this gate does not
	# hold), and that is irrelevant: the server certificate is sent before client
	# auth completes, so the chain is on the wire either way.
	presented_leaf() {
		local n=0
		while [ "$n" -lt 10 ]; do
			kill -0 "$LAB_PID" 2>/dev/null || return 1
			openssl s_client -connect "127.0.0.1:$LAB_KUBELET_PORT" -showcerts </dev/null 2>/dev/null \
				| openssl x509 -outform pem > "$1" 2>/dev/null || true
			[ -s "$1" ] && return 0
			sleep 2; n=$((n+1))
		done
		return 1
	}

	if [ "$FAIL" -eq 0 ]; then
		MESH_WD="$LAB_ROOT/mesh"
		echo "----------------------------------------"
		echo "LAB tier: booting a MESH-PATH control plane (mutates this Mac's :$LAB_API_PORT/:$LAB_KINE_PORT/:$LAB_KUBELET_PORT listeners)"
		if lab_boot "$MESH_WD" serving-cert-mesh --mesh-ip 127.0.0.1; then
			ladder ok "kubelet-serving-cert.L1  \`k3sm server --mesh-ip 127.0.0.1 --network none\` reached healthz and registered a Ready node serving :$LAB_KUBELET_PORT"
		else
			tail -25 "$MESH_WD.log" >&2
			ladder no "kubelet-serving-cert.L1  \`k3sm server --mesh-ip 127.0.0.1 --network none\` reached healthz and registered a Ready node serving :$LAB_KUBELET_PORT"
		fi

		LEAF="$LAB_ROOT/kubelet-leaf.pem"
		CLUSTER_CA="$MESH_WD/tls/cluster-ca.crt"
		if [ -n "$LAB_PID" ] && presented_leaf "$LEAF" && [ -s "$CLUSTER_CA" ]; then
			if openssl verify -CAfile "$CLUSTER_CA" "$LEAF" >/dev/null 2>&1; then
				ladder ok "kubelet-serving-cert.L2  the cert :10250 presents VERIFIES against $CLUSTER_CA"
			else
				ladder no "kubelet-serving-cert.L2  the cert :10250 presents VERIFIES against $CLUSTER_CA — $(openssl verify -CAfile "$CLUSTER_CA" "$LEAF" 2>&1 | tail -1)"
			fi
			# The address the node told the apiserver to dial. The apiserver runs
			# --kubelet-preferred-address-types=InternalIP, so a SAN that misses it is
			# the same broken logs/exec with a different error string.
			KC="$MESH_WD/bin/kubectl"
			internal="$("$KC" --kubeconfig "$MESH_WD/k3sm.kubeconfig" get node serving-cert-mesh -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}' 2>/dev/null || true)"
			if [ -n "$internal" ] && grep -qE "IP Address:${internal}\$" <<<"$(openssl x509 -in "$LEAF" -noout -text | tr ',' '\n')"; then
				ladder ok "kubelet-serving-cert.L3  the presented leaf's SANs cover the registered InternalIP $internal"
			else
				ladder no "kubelet-serving-cert.L3  the presented leaf's SANs cover the registered InternalIP ${internal:-<unread>} — SANs: $(openssl x509 -in "$LEAF" -noout -ext subjectAltName 2>/dev/null | tail -1)"
			fi
		else
			ladder no "kubelet-serving-cert.L2  read the certificate :10250 presents (no leaf on the wire)"
			ladder no "kubelet-serving-cert.L3  the presented leaf's SANs cover the registered InternalIP"
		fi

		# L4 — the END-TO-END round trip, and the one rung that speaks the language of
		# the bug report: `kubectl logs` goes apiserver -> node :10250 over exactly the
		# TLS the rungs above inspect. It is a stronger statement than either of them,
		# because it is the apiserver's own verification rather than openssl's.
		if [ -n "$LAB_PID" ]; then
			KC="$MESH_WD/bin/kubectl"
			kcm() { "$KC" --kubeconfig "$MESH_WD/k3sm.kubeconfig" "$@"; }
			logs_out=""
			if kcm apply -f "$K3SM_ROOT/examples/hello-native.yaml" >/dev/null 2>&1; then
				n=0
				while [ "$n" -lt 45 ] && [ "$(kcm get pod hello-native -o jsonpath='{.status.phase}' 2>/dev/null)" != Running ]; do
					sleep 2; n=$((n+1))
				done
				logs_out="$(kcm logs hello-native 2>&1 | sed -n 1,5p)"
			fi
			case "$logs_out" in
			*"hello from a k3sm native pod"*)
				ladder ok "kubelet-serving-cert.L4  kubectl logs completed the apiserver->:10250 round trip on the mesh path" ;;
			*"unknown authority"*)
				ladder no "kubelet-serving-cert.L4  kubectl logs: $logs_out — this IS the symptom; the node's serving cert does not chain to the CA the apiserver verifies against" ;;
			*)
				ladder no "kubelet-serving-cert.L4  kubectl logs completed the apiserver->:10250 round trip — got: ${logs_out:-<no output>}" ;;
			esac
			kcm delete pod hello-native --wait=false >/dev/null 2>&1 || true
		else
			ladder no "kubelet-serving-cert.L4  kubectl logs completed the apiserver->:10250 round trip (no live server)"
		fi
		lab_down

		# The single-node posture, pinned. A server without --mesh-ip mints its kubelet
		# serving pair from its OWN cluster CA too (metrics-server verifies the kubelet
		# against kube-root-ca.crt, the cluster CA, on every topology), so the leaf
		# :10250 presents must verify against <solo workDir>/tls/cluster-ca.crt, and
		# its IP SANs must be the node's own addresses only: the registered InternalIP
		# and the 127.0.0.1 same-host dial. Any other IP SAN is a mesh address leaking
		# into the single-node set. On one Mac the mesh boot above uses 127.0.0.1 as
		# its mesh IP, so this rung pins the SAN set exactly rather than looking for
		# that address by value.
		SOLO_WD="$LAB_ROOT/solo"
		echo "LAB tier: booting a SINGLE-NODE control plane (the cluster-CA posture, pinned)"
		if lab_boot "$SOLO_WD" serving-cert-solo; then
			SOLO_LEAF="$LAB_ROOT/kubelet-leaf-solo.pem"
			SOLO_CA="$SOLO_WD/tls/cluster-ca.crt"
			solo_internal="$("$SOLO_WD/bin/kubectl" --kubeconfig "$SOLO_WD/k3sm.kubeconfig" get node serving-cert-solo -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}' 2>/dev/null || true)"
			if presented_leaf "$SOLO_LEAF" && [ -s "$SOLO_CA" ] && [ -n "$solo_internal" ]; then
				solo_sans="$(openssl x509 -in "$SOLO_LEAF" -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/^[[:space:]]*IP Address:[[:space:]]*//p' | sort -u)"
				want_sans="$(printf '%s\n' "$solo_internal" 127.0.0.1 | sort -u)"
				if ! openssl verify -CAfile "$SOLO_CA" "$SOLO_LEAF" >/dev/null 2>&1; then
					ladder no "kubelet-serving-cert.L5  the single-node boot's :10250 cert VERIFIES against $SOLO_CA, openssl says: $(openssl verify -CAfile "$SOLO_CA" "$SOLO_LEAF" 2>&1 | tail -1)"
				elif [ "$solo_sans" != "$want_sans" ]; then
					ladder no "kubelet-serving-cert.L5  the single-node leaf's IP SANs are the node's own (InternalIP $solo_internal + 127.0.0.1), no mesh address; got: $(printf '%s ' $solo_sans)"
				else
					ladder ok "kubelet-serving-cert.L5  the single-node boot's :10250 cert VERIFIES against $SOLO_CA and its IP SANs are the node's own ($(printf '%s ' $want_sans)), no mesh address"
				fi
			else
				ladder no "kubelet-serving-cert.L5  read the single-node leaf, its cluster CA and its registered InternalIP (leaf on the wire, $SOLO_CA, InternalIP=${solo_internal:-<unread>})"
			fi
		else
			tail -25 "$SOLO_WD.log" >&2
			ladder no "kubelet-serving-cert.L5  the single-node boot reached healthz and registered a Ready node"
		fi
		lab_down
	fi
	lab_pending "kubelet-serving-cert.L6  [two-Mac harness] the same round trip against a JOINED WORKER — the two-Mac session, NOT provable on one Mac"
fi

echo "----------------------------------------"
echo "kubelet serving cert: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
if [ "${K3SM_LAB:-}" = 1 ]; then
	echo "================ kubelet serving cert GREEN (CI + LAB tiers) ================"
else
	echo "================ kubelet serving cert GREEN (CI tier; the lab rungs are owed) ================"
fi
