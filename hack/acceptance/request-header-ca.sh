#!/usr/bin/env bash
#
# k3sm request-header CA acceptance gate — the apiserver aggregation layer's request-header
# trust: a fifth CA, k3sm-request-header-ca, issuing only the front-proxy client
# leaf (CN system:auth-proxy), and the eight kube-apiserver flags k3s sets
# (--requestheader-*, --proxy-client-*, --enable-aggregator-routing=false).
#
# TWO TIERS:
#
#   UNIT TIER (always runs; GOARCH=arm64 CGO_ENABLED=1) — the named unit gates in
#   pkg/certs, pkg/bootstrap, pkg/executor, pkg/rbac and cmd/k3sm, with -race.
#
#   LAB TIER (K3SM_LAB=1, on the SERVER Mac of the lab host; uses sudo for reads of the
#   0600 key files only) — against the installed, running server:
#
#     request-header-ca.L0  the e2e suite compiles (`go test -c -tags e2e`); a build failure
#              fails the gate, it never skips.
#     request-header-ca.L1  <work-dir>/client-auth-proxy.key is mode 0600 and owned by the
#              daemon user (the owner of the work dir).
#     request-header-ca.L2  the three live tests, none of which may SKIP:
#                TestRequestHeaderCA_ExtensionAPIServerAuthenticationCarriesRequestHeaderCA
#                TestRequestHeaderCA_AggregatorPresentsProxyClientCert (backend pinned to
#                  $K3SM_REQUEST_HEADER_CA_SERVER_NODE, so the dial never crosses server->worker)
#                TestRequestHeaderCA_ForgedFrontProxyRejected (forged signing-CA and
#                  cluster-CA proxy certs, minted in the test process from the
#                  host's CA keys and never written anywhere)
#     request-header-ca.L3  kube-scheduler and kube-controller-manager still healthy after the
#              request-header keys appeared (their /healthz, and /readyz?verbose).
#     request-header-ca.L4  `k3sm status -o json` request-header row is ok: this server's pin,
#              and a trusted count of 1.
#     request-header-ca.L5  `k3sm certificate rotate --restart` once, then L2's first two tests
#              again (the request-header CA pin must survive the rotation).
#
#   Without K3SM_LAB=1 the lab tier is announced LAB-PENDING and the gate exits 3: it
#   NEVER passes without the lab host run.
#
#   --rollback-check (K3SM_LAB=1): after a rollback to a release without the
#   aggregation layer, asserts kube-system/extension-apiserver-authentication
#   carries no requestheader- key (the runbook deletes it once; this is how the
#   step is not skipped silently).
#
# Environment (lab tier):
#   KUBECONFIG          the admin kubeconfig for the cluster (required)
#   K3SM_REQUEST_HEADER_CA_SERVER_NODE    the server's node name (required)
#   K3SM_REQUEST_HEADER_CA_WORK_DIR       the server work dir (default /var/lib/k3sm/server)
#   K3SM_REQUEST_HEADER_CA_K3SM           the k3sm binary (default: k3sm on PATH)
#   K3SM_REQUEST_HEADER_CA_SCHEDULER_PORT / K3SM_REQUEST_HEADER_CA_KCM_PORT  loopback health ports (10259 / 10257)
#   K3SM_REQUEST_HEADER_CA_EVIDENCE       where the transcripts go (default: a mktemp dir)
#
# Usage:  hack/acceptance/request-header-ca.sh [--help]
#         K3SM_LAB=1 hack/acceptance/request-header-ca.sh
#         K3SM_LAB=1 hack/acceptance/request-header-ca.sh --rollback-check
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SELF="$HERE/request-header-ca.sh"
K3SM_ROOT="$(cd "$HERE/../.." && pwd)"

mode=gate
case "${1:-}" in
-h | --help)
	sed -n '2,/^set -euo pipefail$/p' "$SELF" | sed '$d' | sed 's/^# \{0,1\}//'
	exit 0 ;;
--rollback-check) mode=rollback ;;
"") ;;
*) echo "usage: $0 [--help | --rollback-check]" >&2; exit 2 ;;
esac

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }
summary() { echo "----------------------------------------"; echo "request-header CA: $PASS passed, $FAIL failed"; }

WORK_DIR="${K3SM_REQUEST_HEADER_CA_WORK_DIR:-/var/lib/k3sm/server}"
K3SM="${K3SM_REQUEST_HEADER_CA_K3SM:-k3sm}"

if [ "$mode" = rollback ]; then
	if [ "${K3SM_LAB:-}" != 1 ]; then
		echo "PENDING  request-header-ca --rollback-check needs K3SM_LAB=1 and the rolled-back cluster"
		exit 2
	fi
	: "${KUBECONFIG:?KUBECONFIG must name the admin kubeconfig}"
	data="$(kubectl -n kube-system get cm extension-apiserver-authentication -o jsonpath='{.data}')"
	if grep -q 'requestheader-' <<<"$data"; then
		ladder no "request-header-ca.R  extension-apiserver-authentication still carries requestheader- keys after the rollback (delete the ConfigMap once; the old apiserver recreates it)"
	else
		ladder ok "request-header-ca.R  extension-apiserver-authentication carries no requestheader- key"
	fi
	summary
	[ "$FAIL" -eq 0 ] || exit 1
	exit 0
fi

echo "==> k3sm request-header CA acceptance (the aggregation layer's request-header trust) [$K3SM_ROOT]"

# ---- unit tier ---------------------------------------------------------------
b0=ok
bash -n "$SELF" || b0=no
ladder "$b0" "request-header-ca.0  the gate parses (bash -n)"

unit() {
	local pkg="$1" run="$2" label="$3"
	if (cd "$K3SM_ROOT" && GOARCH=arm64 CGO_ENABLED=1 go test -race -count=1 -run "$run" "$pkg" >/dev/null 2>&1); then
		ladder ok "$label"
	else
		ladder no "$label (rerun: cd $K3SM_ROOT && go test -race -run '$run' $pkg)"
	fi
}
unit ./pkg/certs '^(TestRequestHeaderCA.*|TestEnsureHierarchyJoinedNeverMints|TestHalfPresentPairIsIncompleteNotMissing|TestBundleV2DecodesV3CarriesRequestHeaderCA|TestBundleV2RoundTripCarriesEtcdCAs|TestBundleRefusesSchemaV1WithoutWriting|TestBundleSchemaVersionSingleSourced|TestReconcileImportedHierarchy|TestReconcileInstallIsKeyThenCertAtomic|TestLoadCARejectsMismatchedKey|TestLoadRequestHeaderPinIsReadOnly|TestNewCertErrorsCarryNoKeyMaterial)$' \
	"request-header-ca.1  pkg/certs: the request-header CA, role-gated mint, schema 3, reconcile, pins"
unit ./pkg/bootstrap '^(TestImportCABundleRefusesBundleWithoutRequestHeaderCA|TestImportCABundleBackfillsOnlyMissingCA)$' \
	"request-header-ca.2  pkg/bootstrap: a v2 bundle refused before any write; the backfill"
unit ./cmd/k3sm '^(TestServerJoinFetchesBundleOnlyWhenCAMissing|TestServerJoinSavesSecretBeforeFetch|TestServerJoinWaitsOnOlderBundleSource|TestRunServerTraceImportPrecedesMeshPKI|TestEnsureCallersPassRole|TestServerExecutorConfigCarriesServerJoin|TestRunServerUnder150Lines|TestCertificateRotatePreservesCAPin)$' \
	"request-header-ca.3  cmd/k3sm: the join, the bounded wait, role sources, rotation pins"
unit ./pkg/executor '^(TestAPIServerArgsCarryAggregatorFlags|TestProxyClientCertIdentity|TestProvisionPassesRole|TestRotationReportListsProxyClientCert|TestApiserverArgsSingleNodeDefault)$' \
	"request-header-ca.4  pkg/executor: the eight flags, the proxy leaf, the role, the rotation rows"
unit ./pkg/rbac '^TestProvisionSubjectsUnchanged$' \
	"request-header-ca.5  pkg/rbac: no grant added or widened"

if [ "${K3SM_LAB:-}" != 1 ]; then
	echo "LAB-PENDING  request-header-ca.L0-L5 lab tier: run on the server Mac with K3SM_LAB=1, KUBECONFIG and K3SM_REQUEST_HEADER_CA_SERVER_NODE set"
	summary
	[ "$FAIL" -eq 0 ] || exit 1
	echo "request-header CA: LAB-PENDING: not a pass (the lab tier needs K3SM_LAB=1 on the server Mac)" >&2
	exit 3
fi

# ---- lab tier ----------------------------------------------------------------
: "${KUBECONFIG:?KUBECONFIG must name the admin kubeconfig}"
: "${K3SM_REQUEST_HEADER_CA_SERVER_NODE:?K3SM_REQUEST_HEADER_CA_SERVER_NODE must name the server node the backend is pinned to}"
EVIDENCE="${K3SM_REQUEST_HEADER_CA_EVIDENCE:-$(mktemp -d "${TMPDIR:-/tmp}/request-header-ca-evidence.XXXXXX")}"
mkdir -p "$EVIDENCE"
echo "    evidence: $EVIDENCE"

cleanup() {
	# The tests clean up after themselves (the APIService first); this catches a
	# killed run.
	kubectl delete apiservice v1alpha1.request-header-ca.test.k3sm.io --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

# request-header-ca.L0 — the e2e suite builds.
if (cd "$K3SM_ROOT" && GOARCH=arm64 CGO_ENABLED=1 go test -c -tags e2e -o "$EVIDENCE/e2e.test" ./e2e) >"$EVIDENCE/L0-build.log" 2>&1; then
	ladder ok "request-header-ca.L0  the e2e suite compiles"
else
	ladder no "request-header-ca.L0  the e2e suite does not compile (see $EVIDENCE/L0-build.log)"
	summary; exit 1
fi

# request-header-ca.L1 — the proxy key's mode and owner.
owner="$(sudo stat -f '%Su' "$WORK_DIR")"
got="$(sudo stat -f '%Lp %Su' "$WORK_DIR/client-auth-proxy.key" 2>/dev/null || echo absent)"
if [ "$got" = "600 $owner" ]; then
	ladder ok "request-header-ca.L1  client-auth-proxy.key is 0600 and owned by the daemon user ($owner)"
else
	ladder no "request-header-ca.L1  client-auth-proxy.key is '$got', want '600 $owner'"
fi

# run_live <label> <regexp> <log> <TestName>...: the named e2e tests, which must all run
# (no SKIP) and each print `--- PASS: <TestName>`. `go test -run` exits 0 when the filter
# matches nothing, so a renamed test would otherwise pass vacuously.
run_live() {
	local label="$1" run="$2" log="$3" t
	shift 3
	local expected=("$@")
	if (cd "$K3SM_ROOT" && K3SM_REQUEST_HEADER_CA_WORK_DIR="$WORK_DIR" K3SM_REQUEST_HEADER_CA_SERVER_NODE="$K3SM_REQUEST_HEADER_CA_SERVER_NODE" \
		GOARCH=arm64 CGO_ENABLED=1 go test -tags e2e -count=1 -v -timeout 20m -run "$run" ./e2e) >"$log" 2>&1 &&
		! grep -q -- '--- SKIP' "$log"; then
		local missing=""
		for t in "${expected[@]}"; do
			grep -q -- "--- PASS: $t " "$log" || missing="$missing $t"
		done
		if [ -n "$missing" ]; then
			ladder no "$label (no PASS line for:$missing; see $log)"
			return 0
		fi
		ladder ok "$label"
	else
		ladder no "$label (see $log)"
	fi
}
run_live "request-header-ca.L2  the request-header trust, the aggregator's proxy cert, the forged-proxy negatives" \
	'^TestRequestHeaderCA_(ExtensionAPIServerAuthenticationCarriesRequestHeaderCA|AggregatorPresentsProxyClientCert|ForgedFrontProxyRejected)$' \
	"$EVIDENCE/L2-e2e.log" TestRequestHeaderCA_ExtensionAPIServerAuthenticationCarriesRequestHeaderCA TestRequestHeaderCA_AggregatorPresentsProxyClientCert TestRequestHeaderCA_ForgedFrontProxyRejected

# request-header-ca.L3 — scheduler and controller-manager healthy with request-header authn on.
health() { curl -sk --max-time 5 "https://127.0.0.1:$1/healthz" 2>/dev/null || true; }
l3=ok
[ "$(health "${K3SM_REQUEST_HEADER_CA_SCHEDULER_PORT:-10259}")" = ok ] || { l3=no; echo "  kube-scheduler /healthz is not ok"; }
[ "$(health "${K3SM_REQUEST_HEADER_CA_KCM_PORT:-10257}")" = ok ] || { l3=no; echo "  kube-controller-manager /healthz is not ok"; }
kubectl get --raw '/readyz?verbose' >"$EVIDENCE/L3-readyz.txt" 2>&1 || l3=no
grep -q 'readyz check passed' "$EVIDENCE/L3-readyz.txt" || l3=no
ladder "$l3" "request-header-ca.L3  kube-scheduler and kube-controller-manager healthy; apiserver /readyz passed"

# request-header-ca.L4 — the status row: this server's pin and a trusted count of 1.
# shellcheck disable=SC2024 # the evidence file is this user's; only the read needs root
sudo "$K3SM" status -o json >"$EVIDENCE/L4-status.json" 2>"$EVIDENCE/L4-status.err" || true
l4=no
i=0
while name="$(plutil -extract "rows.$i.name" raw -o - "$EVIDENCE/L4-status.json" 2>/dev/null)"; do
	if [ "$name" = request-header ]; then
		sev="$(plutil -extract "rows.$i.severity" raw -o - "$EVIDENCE/L4-status.json" 2>/dev/null || true)"
		detail="$(plutil -extract "rows.$i.detail" raw -o - "$EVIDENCE/L4-status.json" 2>/dev/null || true)"
		echo "  request-header row: $sev: $detail"
		case "$detail" in *" 1 trusted in extension-apiserver-authentication"*) [ "$sev" = ok ] && l4=ok ;; esac
		break
	fi
	i=$((i + 1))
done
ladder "$l4" "request-header-ca.L4  k3sm status: request-header row ok with a trusted count of 1"

# request-header-ca.L5 — a rotation keeps the request-header CA, and the trust still works.
pre="$(sudo "$K3SM" certificate rotate --work-dir "$WORK_DIR" 2>&1 | sed -n 's/.*request-header CA *sha256:\([0-9a-f]*\).*/\1/p' | sed -n 1p)"
# shellcheck disable=SC2024 # the evidence file is this user's; only the rotation needs root
if sudo "$K3SM" certificate rotate --work-dir "$WORK_DIR" --restart >"$EVIDENCE/L5-rotate.log" 2>&1; then
	post="$(sed -n 's/.*request-header CA *sha256:\([0-9a-f]*\).*/\1/p' "$EVIDENCE/L5-rotate.log" | sed -n 1p)"
	if [ -n "$pre" ] && [ "$pre" = "$post" ]; then
		ladder ok "request-header-ca.L5a k3sm certificate rotate --restart kept the request-header CA ($pre)"
	else
		ladder no "request-header-ca.L5a the request-header CA pin moved or was not reported ('$pre' -> '$post')"
	fi
else
	ladder no "request-header-ca.L5a k3sm certificate rotate --restart failed (see $EVIDENCE/L5-rotate.log)"
fi
run_live "request-header-ca.L5b after the rotation: the request-header trust and the aggregator's proxy cert" \
	'^TestRequestHeaderCA_(ExtensionAPIServerAuthenticationCarriesRequestHeaderCA|AggregatorPresentsProxyClientCert)$' \
	"$EVIDENCE/L5-e2e.log" TestRequestHeaderCA_ExtensionAPIServerAuthenticationCarriesRequestHeaderCA TestRequestHeaderCA_AggregatorPresentsProxyClientCert

summary
[ "$FAIL" -eq 0 ] || exit 1
