#!/usr/bin/env bash
#
# k3sm root CA acceptance gate — the runnable proof that the kube-controller-manager's
# --root-ca-file names the CA that anchors the serving cert the apiserver ACTUALLY
# presents, in both postures. That flag is what the root-ca-cert-publisher republishes
# into every namespace's kube-root-ca.crt ConfigMap, i.e. every Pod's trust anchor for
# the in-cluster API, so naming the wrong CA breaks in-pod API TLS cluster-wide.
#
# The defect (lab D2): --root-ca-file was PINNED at <workDir>/apiserver-certs/apiserver.crt
# — the apiserver's SELF-SIGNED --cert-dir material. That is right single-node and wrong on
# the mesh path, where cmd/k3sm issues a cluster-CA-signed leaf and passes it as
# --tls-cert-file; an apiserver given a serving cert never self-signs, so on a mesh boot
# that file does not exist at all. Observed directly on a `--mesh-ip 127.0.0.1
# --network none` boot of the unfixed tree:
#
#   E controllermanager.go:637] "Error initializing a controller"
#     err="error parsing root-ca-file at <wd>/apiserver-certs/apiserver.crt: no such file
#     or directory" controller="serviceaccount-token-controller"
#
# — the controller-manager never starts and takes the whole bring-up down. On a work dir
# that had previously booted single-node the same pin comes up "healthy" and publishes a
# stale, unrelated CA, which is the quieter half of the same bug.
#
# The fix derives the flag from the SAME predicate that gates --tls-cert-file
# (Config.clusterSignedServing), so the pair can never name CAs from two different postures.
#
# TWO TIERS, split by what can be proven without booting a cluster:
#
#   CI TIER (always runs, GOARCH=arm64 CGO_ENABLED=1 pinned) — the argv-provable half:
#   the single-node argv is byte-unchanged, the mesh argv names the cluster CA, the
#   cross-flag invariant holds for every row of the table, the explicit Config.RootCAFile
#   is posture-locked (and Validate rejects it without a serving keypair), and the
#   security-relevant NEIGHBOUR rendered by the same function — the scoped --controllers
#   set — is untouched. Plus structural pins so the gate reddens if the derivation is
#   re-pinned at a literal path or the two flags are split onto different predicates.
#
#   LAB TIER (K3SM_LAB=1, a dev Mac) — the live proof: a real `--mesh-ip 127.0.0.1
#   --network none` boot, then kube-root-ca.crt's bytes in the default namespace must
#   equal <workDir>/tls/cluster-ca.crt, the apiserver's live serving cert must VERIFY
#   against those published bytes, and the self-signed --cert-dir must be empty (which is
#   what makes the old pin's target provably absent, not merely wrong). It needs no root —
#   it boots on non-default ports with the datapath off — but it takes minutes, downloads
#   the control-plane payload unless a warm bin cache is supplied, and mutates host
#   listeners, so it is opt-in. Without K3SM_LAB the lab rungs are announced LAB-PENDING
#   and never silently pass.
#
# The GOARCH=arm64 pin is a CORRECTNESS requirement, not hygiene: this Mac's Go toolchain
# is itself x86_64-under-Rosetta (`go env GOARCH` -> amd64), and the product is
# darwin/arm64-only.
#
# Usage:  hack/acceptance/controller-manager-root-ca.sh            # CI tier only
#         K3SM_LAB=1 hack/acceptance/controller-manager-root-ca.sh # + the live mesh boot
#         K3SM_LAB=1 K3SM_CONTROLLER_MANAGER_ROOT_CA_BIN_CACHE=/tmp/k3sm-cluster/server/bin hack/acceptance/controller-manager-root-ca.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"
SELF="$HERE/controller-manager-root-ca.sh"
EXECUTOR="$K3SM_ROOT/pkg/executor/executor.go"
SUPERVISED="$K3SM_ROOT/pkg/executor/supervised.go"
SERVER="$K3SM_ROOT/cmd/k3sm/server.go"
SERVER_PROVISION="$K3SM_ROOT/cmd/k3sm/serverprovision.go"

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }

echo "==> k3sm root CA acceptance (KCM --root-ca-file follows the apiserver serving posture)"

# ---- controller-manager-root-ca.0 — the gate parses and every wiring source exists ----------------
b0=ok
[ -f "$SELF" ] && bash -n "$SELF" || b0=no
for f in "$EXECUTOR" "$SUPERVISED" "$SERVER" "$SERVER_PROVISION"; do [ -f "$f" ] || b0=no; done
ladder "$b0" "controller-manager-root-ca.0  gate parses (bash -n) + executor.go, supervised.go, cmd/k3sm/server.go, cmd/k3sm/serverprovision.go present"
if [ "$b0" != ok ]; then
	echo "----------------------------------------"
	echo "root CA: the gate or a wiring source is missing/unparseable — nothing else can run" >&2
	echo "root CA: $PASS passed, $FAIL failed" >&2
	exit 1
fi

# ---- controller-manager-root-ca.1 — ONE posture predicate, consumed by BOTH flags ------------------
# The crux of the item. --tls-cert-file (what the apiserver presents) and --root-ca-file
# (the CA published to every Pod) must come from the SAME posture; two independent
# conditions are exactly how they come to disagree. Since the apiserver serves a
# cluster-CA-issued leaf on every topology, that posture is Config.clusterSignedServing:
# it gates --tls-cert-file, Validate requires it before Start (controller-manager-root-ca.4), and
# rootCAFile defaults to the cluster CA that issued the leaf (controller-manager-root-ca.2). These pins
# redden if --tls-cert-file is re-split onto its own condition.
p=ok
grep -qE 'func \(c Config\) clusterSignedServing\(\) bool' "$EXECUTOR" || p=no
grep -qE 'c\.ServingCertFile != "" && c\.ServingKeyFile != ""' "$EXECUTOR" || p=no
grep -qE '"--tls-cert-file", cfg\.ServingCertFile' <<<"$(grep -A1 -E 'if cfg\.clusterSignedServing\(\) \{' "$SUPERVISED")" || p=no
ladder "$p" "controller-manager-root-ca.1  clusterSignedServing is the ONE posture predicate, and --tls-cert-file is gated on it"

# ---- controller-manager-root-ca.2 — --root-ca-file is DERIVED, never re-pinned at a literal --------
# The mutant check: the shipped bug was a literal filepath.Join(certDir(wd),
# "apiserver.crt") in the argv. It may appear only inside the derivation (which owns the
# single-node branch), never at the flag site.
d=ok
grep -qE '"--root-ca-file", cfg\.rootCAFile\(\)' "$SUPERVISED" || d=no
if grep -qE '"--root-ca-file", filepath\.Join' "$SUPERVISED"; then d=no; fi
grep -qE 'func \(c Config\) rootCAFile\(\) string' "$EXECUTOR" || d=no
grep -qE 'certs\.ClusterCACertPath\(c\.WorkDir\)' "$EXECUTOR" || d=no
ladder "$d" "controller-manager-root-ca.2  --root-ca-file renders cfg.rootCAFile() (derived), not a literal cert-dir path"

# ---- controller-manager-root-ca.3 — the mesh call site names the issuing CA explicitly -------------
# cmd/k3sm sets RootCAFile beside ServingCertFile: one posture, set in one place, so a
# reader sees which CA the cluster publishes. The serving leaf is issued by
# provisionServingLeaf on every topology, so "beside" is pinned as both assignments
# living in that one function's body; the mesh block (provisionMeshPKI) must reach it
# and must not re-assign RootCAFile afterwards.
fn_body() { awk -v f="^func $1[(]" '$0 ~ f {on=1} on {print} on && /^}/ {exit}' "$SERVER_PROVISION"; }
c=ok
leaf_body="$(fn_body provisionServingLeaf)"
mesh_body="$(fn_body provisionMeshPKI)"
[ -n "$leaf_body" ] && [ -n "$mesh_body" ] || c=no
grep -qE 'cfg\.RootCAFile = certs\.ClusterCACertPath\(opts\.workDir\)' <<<"$leaf_body" || c=no
grep -qE 'cfg\.ServingCertFile = servingCert' <<<"$leaf_body" || c=no
grep -qE 'provisionServingLeaf\(\*opts, cfg, logger\)' <<<"$mesh_body" || c=no
if grep -qE 'cfg\.RootCAFile =' <<<"$mesh_body"; then c=no; fi
ladder "$c" "controller-manager-root-ca.3  provisionServingLeaf sets cfg.RootCAFile = certs.ClusterCACertPath beside the serving cert, and provisionMeshPKI reaches it"

# ---- controller-manager-root-ca.4 — the misconfiguration is LOUD, not silently ignored -------------
# Validate refuses ANY Config without the serving keypair, first and unconditionally,
# so a RootCAFile with no serving keypair can never reach Start (controller-manager-root-ca.7 runs it).
v=ok
grep -qE '^var ErrNoServingCert = errors\.New' "$EXECUTOR" || v=no
validate_body="$(awk '/^func \(c Config\) Validate\(\) error/ {on=1} on {print} on && /^}/ {exit}' "$EXECUTOR")"
grep -qE '^[[:space:]]*if !c\.clusterSignedServing\(\) \{' <<<"$(printf '%s\n' "$validate_body" | sed -n 2p)" || v=no
grep -qE '^[[:space:]]*return ErrNoServingCert$' <<<"$(printf '%s\n' "$validate_body" | sed -n 3p)" || v=no
ladder "$v" "controller-manager-root-ca.4  Validate fails closed on a RootCAFile with no serving keypair"

# ---- Go leg runner (GOARCH=arm64 CGO_ENABLED=1) ----------------------------
GOFLAGS_ENV=(env GOARCH=arm64 CGO_ENABLED=1)

# run_test <id> <min-subtests> <TestName> <pkg>
# Asserts the leg actually RAN its subtests: `go test -run <filter>` EXITS 0 on a
# zero-match filter, so a renamed test would read PASS forever. Each leg fails unless
# "no tests to run" is ABSENT and the count of `--- PASS: <TestName>/` subtest lines
# meets the pinned minimum.
run_test() {
	local id="$1" min="$2" name="$3" pkg="$4" out rc=0 ran
	out="$(cd "$K3SM_ROOT" && "${GOFLAGS_ENV[@]}" go test -count=1 -v -run "^${name}\$" "$pkg" 2>&1)" || rc=$?
	if [ "$rc" -ne 0 ]; then
		printf '%s\n' "$out" | tail -30
		ladder no "$id  $name ($pkg) passed"
		return
	fi
	if grep -qE 'no tests to run|no test files' <<<"$out"; then
		ladder no "$id  $name ($pkg) actually RAN — go test reported no tests to run (renamed test?)"
		return
	fi
	ran="$(printf '%s\n' "$out" | grep -cE "^[[:space:]]*--- PASS: ${name}/" || true)"
	if [ "$ran" -ge "$min" ]; then
		ladder ok "$id  $name ($pkg): $ran subtests passed (min $min)"
	else
		ladder no "$id  $name ($pkg): only $ran subtests passed, want >= $min"
	fi
}

# ---- controller-manager-root-ca.5 — the posture table + the cross-flag invariant -------------------
# 3 single-node rows (byte-unchanged argv) + 2 mesh rows (cluster CA). Every row also
# asserts the invariant against apiServerArgs' own --tls-cert-file, and that the scoped
# --controllers neighbour is intact. RED on the unfixed tree: the two mesh rows fail with
# `--root-ca-file = "/wd/apiserver-certs/apiserver.crt", want "/wd/tls/cluster-ca.crt"`.
run_test "controller-manager-root-ca.5" 5 TestControllerManagerRootCAFollowsServingPosture ./pkg/executor/

# ---- controller-manager-root-ca.6 — the explicit field is posture-LOCKED ---------------------------
run_test "controller-manager-root-ca.6" 4 TestRootCAFileIsPostureLocked ./pkg/executor/

# ---- controller-manager-root-ca.7 — the fail-closed Validate guard --------------------------------
run_test "controller-manager-root-ca.7" 4 TestValidateRejectsRootCAWithoutServingCert ./pkg/executor/

# ---- controller-manager-root-ca.8 — the pre-existing argv guards still hold ------------------------
# The same two renderers this change touched are the ones the earlier RBAC and HA work pinned. If this
# change perturbed the client-CA wiring or the loopback bind/port posture, these redden.
run_test "controller-manager-root-ca.8" 2 TestLoopbackComponentsBindLoopbackOnly ./pkg/executor/
out=""; rc=0
out="$(cd "$K3SM_ROOT" && "${GOFLAGS_ENV[@]}" go test -count=1 -run '^TestClientCAFileAlwaysSet$|^TestApiserverFlagsMeshBindAnonOff$|^TestApiserverArgsSingleNodeDefault$' ./pkg/executor/ 2>&1)" || rc=$?
if [ "$rc" -eq 0 ]; then
	ladder ok "controller-manager-root-ca.8  the apiserver client-CA / mesh-bind / single-node argv guards still pass"
else
	printf '%s\n' "$out" | tail -20
	ladder no "controller-manager-root-ca.8  the apiserver client-CA / mesh-bind / single-node argv guards still pass"
fi

# ============================================================================
# LAB TIER — the live mesh boot (K3SM_LAB=1, a dev Mac; no root required).
# ============================================================================
lab_pending() { echo "LAB-PENDING  $1"; }

if [ "${K3SM_LAB:-}" != 1 ]; then
	echo "----------------------------------------"
	echo "LAB tier (set K3SM_LAB=1 on a dev Mac to run; no root needed, ~3 min):"
	lab_pending "controller-manager-root-ca.L1  a --mesh-ip 127.0.0.1 --network none boot reaches healthz (RED before: the KCM dies on 'error parsing root-ca-file ... no such file or directory')"
	lab_pending "controller-manager-root-ca.L2  default/kube-root-ca.crt bytes == <workDir>/tls/cluster-ca.crt"
	lab_pending "controller-manager-root-ca.L3  the live apiserver serving cert VERIFIES against the published CA bytes"
	lab_pending "controller-manager-root-ca.L4  <workDir>/apiserver-certs is empty — the old pin's target does not exist on a mesh boot"
else
	# Self-contained: hack/lib/clusterup.sh's server_up has no --mesh-ip, and mesh is the
	# whole point here, so the boot is spelled out. Non-default ports throughout so it
	# cannot contend with a dev cluster; --network none keeps it rootless.
	LAB_ROOT="${K3SM_CONTROLLER_MANAGER_ROOT_CA_LAB_ROOT:-/tmp/k3sm-controller-manager-root-ca}"
	LAB_WD="$LAB_ROOT/server"
	LAB_BIN="/tmp/k3sm-controller-manager-root-ca-k3sm"
	LAB_API_PORT=6455; LAB_KINE_PORT=2399; LAB_KUBELET_PORT=10265
	LAB_SCHED_PORT=11259; LAB_KCM_PORT=11257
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
	}
	trap lab_down EXIT INT TERM

	echo "----------------------------------------"
	echo "LAB tier: booting a MESH single-node control plane (mutates this Mac's :$LAB_API_PORT/:$LAB_KINE_PORT listeners)"
	# A fresh work dir is load-bearing: on a dir that once booted single-node the stale
	# self-signed apiserver.crt exists, and the unfixed pin would come up "healthy"
	# publishing it — the quiet half of the bug, which controller-manager-root-ca.L2 catches but controller-manager-root-ca.L1 would
	# not. Starting clean makes L1 sharp too.
	rm -rf "$LAB_WD"; mkdir -p "$LAB_WD/bin" "$LAB_ROOT/pods"
	if [ -n "${K3SM_CONTROLLER_MANAGER_ROOT_CA_BIN_CACHE:-}" ] && [ -d "$K3SM_CONTROLLER_MANAGER_ROOT_CA_BIN_CACHE" ]; then
		cp "$K3SM_CONTROLLER_MANAGER_ROOT_CA_BIN_CACHE"/* "$LAB_WD/bin/" 2>/dev/null || true
		echo "seeded the control-plane payload from $K3SM_CONTROLLER_MANAGER_ROOT_CA_BIN_CACHE"
	fi
	if (cd "$K3SM_ROOT" && env GOARCH=arm64 CGO_ENABLED=1 go build -o "$LAB_BIN" ./cmd/k3sm); then
		ladder ok "controller-manager-root-ca.L0  built the k3sm binary under test"
	else
		ladder no "controller-manager-root-ca.L0  built the k3sm binary under test"
	fi

	if [ "$FAIL" -eq 0 ]; then
		nohup env CGO_ENABLED=1 "$LAB_BIN" server \
			--work-dir "$LAB_WD" --node-name root-ca-lab --node-ip 127.0.0.1 --mesh-ip 127.0.0.1 \
			--runtime hostprocess --network none \
			--api-port "$LAB_API_PORT" --kine-port "$LAB_KINE_PORT" --kubelet-port "$LAB_KUBELET_PORT" \
			--scheduler-port "$LAB_SCHED_PORT" --controller-manager-port "$LAB_KCM_PORT" \
			--ingress-http-port 0 --ingress-https-port 0 \
			--pod-root "$LAB_ROOT/pods" > "$LAB_ROOT/server.log" 2>&1 &
		LAB_PID=$!

		KC="$LAB_WD/bin/kubectl"
		export KUBECONFIG="$LAB_WD/k3sm.kubeconfig"
		healthy=no; n=0
		while [ "$n" -lt 120 ]; do
			if ! kill -0 "$LAB_PID" 2>/dev/null; then break; fi
			if [ -x "$KC" ] && [ "$("$KC" get --raw /healthz 2>/dev/null)" = ok ]; then healthy=ok; break; fi
			sleep 3; n=$((n+1))
		done
		if [ "$healthy" = ok ]; then
			ladder ok "controller-manager-root-ca.L1  mesh boot reached apiserver healthz (the controller-manager started)"
		else
			tail -25 "$LAB_ROOT/server.log" >&2
			ladder no "controller-manager-root-ca.L1  mesh boot reached apiserver healthz (the controller-manager started)"
		fi

		if [ "$healthy" = ok ]; then
			# The published anchor. Poll: the root-ca-cert-publisher writes it shortly
			# after the KCM's caches sync.
			pub="$LAB_ROOT/published-ca.crt"; n=0; got=no
			while [ "$n" -lt 40 ]; do
				if "$KC" get configmap kube-root-ca.crt -n default -o "jsonpath={.data.ca\\.crt}" > "$pub" 2>/dev/null && [ -s "$pub" ]; then got=ok; break; fi
				sleep 3; n=$((n+1))
			done
			if [ "$got" = ok ] && cmp -s "$pub" "$LAB_WD/tls/cluster-ca.crt"; then
				ladder ok "controller-manager-root-ca.L2  default/kube-root-ca.crt bytes == $LAB_WD/tls/cluster-ca.crt"
			else
				ladder no "controller-manager-root-ca.L2  default/kube-root-ca.crt bytes == $LAB_WD/tls/cluster-ca.crt (got $(wc -c < "$pub" 2>/dev/null || echo 0) bytes)"
			fi

			# The end-to-end property the ConfigMap exists FOR: a client holding only the
			# published bytes can verify the live apiserver. Byte-equality alone would
			# still pass if both files were the wrong CA.
			if [ -s "$pub" ] && grep -q "Verify return code: 0 (ok)" <<<"$(openssl s_client -connect "127.0.0.1:$LAB_API_PORT" -CAfile "$pub" -servername kubernetes </dev/null 2>/dev/null)"; then
				ladder ok "controller-manager-root-ca.L3  the live apiserver serving cert VERIFIES against the published CA bytes"
			else
				ladder no "controller-manager-root-ca.L3  the live apiserver serving cert VERIFIES against the published CA bytes"
			fi

			# The old pin's target. Empty here is why the unfixed tree could not even start
			# the controller-manager on a fresh mesh work dir.
			if [ -z "$(ls -A "$LAB_WD/apiserver-certs" 2>/dev/null)" ]; then
				ladder ok "controller-manager-root-ca.L4  $LAB_WD/apiserver-certs is EMPTY — a mesh apiserver never self-signs, so the old --root-ca-file target does not exist"
			else
				ladder no "controller-manager-root-ca.L4  $LAB_WD/apiserver-certs is EMPTY (found: $(ls -A "$LAB_WD/apiserver-certs" | tr '\n' ' '))"
			fi
		fi
		lab_down
	fi
fi

echo "----------------------------------------"
echo "root CA: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
if [ "${K3SM_LAB:-}" = 1 ]; then
	echo "================ root CA GREEN (CI + LAB tiers) ================"
else
	echo "================ root CA GREEN (CI tier) ================"
fi
