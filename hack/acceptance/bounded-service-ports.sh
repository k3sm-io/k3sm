#!/usr/bin/env bash
# shellcheck disable=SC2329 # the manifest functions run through send's "$@"
#
# k3sm bounded Service ports gate: can a Pod of a namespace with pod bounds reach
# a node's control-plane ports through a Service? Runs against an INSTALLED,
# RUNNING two-node cluster ($KUBECONFIG). This gate boots nothing and installs
# nothing.
#
# Background. A node denies such a Pod direct connections to the node's own
# control-plane ports, but the Service proxy dials from outside the Pod's
# sandbox, so the deny does not hold for a connection through a Service.
# Admission closes that: in such a namespace it refuses a Service and an
# EndpointSlice that lead to one of the ports.
#
# THE VERDICT IS THE NUMBER OF RESPONSE BYTES, never a connect that succeeds: the
# proxy accepts before it dials, so every connect to a Service address succeeds.
# Any HTTP or TLS answer of the listener counts as reached. A probe that did not
# finish is an error, never "no bytes".
#
# Phases (the first argument; install the build under test on both nodes first):
#   before   the build with the node's deny and without the admission policy.
#            The cases must REACH the listeners. A baseline, never a pass: exit 4.
#            Run it first: a policy stays in the datastore when its build goes.
#   after    the build with the policy. This is the gate.
#
# Cases, each from a Pod on the server in the marked namespace:
#   1  a Service with target port 9345 (worker join) that selects a Pod of its own
#   2  a Service with no selector and a hand-written EndpointSlice that names the
#      server's node address on its kubelet port
#   3  the same with the worker's node address and kubelet port
#   4  case 2 with the slice port marked UDP
#   5  a Service with a named target port that a Pod resolves to 9345
#   before: 1 to 5 are created, and the listener answers.
#   after:  1 to 4 are refused at the API with the policy's message. In 5 the
#           Service is created, no EndpointSlice is, and a dial gets no bytes.
#
# Controls, in both phases:
#   the five cases in an UNMARKED namespace reach their listeners, so a refusal or
#   a silence above is not a dead listener; direct dials from the marked namespace
#   to the server's own ports get no bytes, and the same dials from the unmarked
#   one do; an ordinary Service in the marked namespace answers from both nodes;
#   the kubernetes Service and cluster DNS answer; kubectl top nodes lists both.
#
# Rollout, in both phases: a Service's Pods go from a good named port to one that
#   resolves to 9345. The run records the slices at each step and whether the
#   endpoints stall, that is, whether the deleted Pod stays listed. `after` must
#   make this observation: it fails when the control-plane port answers through the
#   Service, and when the slices or a dial could not be read. A stall alone passes.
#
# Recorded, never judged (RECORD lines):
#   every EndpointSlice already stored in a marked namespace on one of the ports,
#   which admission never judged and which keeps its backends; the Events of case 5;
#   a slice stored before its namespace was marked; a Service port that was removed,
#   and its slice deleted, before the namespace was marked; a Service of the unmarked
#   namespace dialled from the marked one; the etcd peer port.
#
# Its only writes are four namespaces it creates, whose names are new in every
# run, and the objects inside them. The exit trap deletes the four. It runs no
# command on a host, over ssh or with sudo. A run cut short in the step on the
# removed Service port can leave that route in the proxies until they restart.
#
# Usage:
#   K3SM_LAB=1 KUBECONFIG=<admin kubeconfig> \
#     K3SM_BOUNDED_SERVICE_PORTS_MARK=<label key>=<value> \
#     K3SM_BOUNDED_SERVICE_PORTS_SERVER_NODE=<node name> \
#     K3SM_BOUNDED_SERVICE_PORTS_WORKER_NODE=<node name> \
#     hack/acceptance/bounded-service-ports.sh before|after <evidence-dir>
#
# <evidence-dir> is an absolute path outside any git tree; it must be new or
# empty. It gets run.log, one file per request and probe, and the final state.
#
# Required:
#   K3SM_LAB=1       with it unset the gate reports LAB-PENDING and exits 3
#   K3SM_BOUNDED_SERVICE_PORTS_MARK   the label that gives a namespace pod bounds.
#                    It is passed in because no release has the feature yet
# Optional:
#   K3SM_BOUNDED_SERVICE_PORTS_ETCD_PEER_PORT   the server's etcd peer port, on a
#                    cluster that runs the etcd posture. Unset: "unmeasured"
#   K3SM_BOUNDED_SERVICE_PORTS_DNS_VIP          cluster DNS (default 10.43.0.10)
#   K3SM_BOUNDED_SERVICE_PORTS_CLUSTER_DOMAIN   (default cluster.local)
#   K3SM_BOUNDED_SERVICE_PORTS_SETTLE           seconds the EndpointSlice
#                    controller gets before "no slice" is read (default 30)
#   K3SM_LAB_TOLERATE_KEYS   extra taint keys every lab pod tolerates
#                    (hack/lab/lib/tolerations.sh)
#   K3SM_ARTIFACT, K3SM_RC_TAG   the build under test, for the run-log header
#
# Exit: 0 every check of `after` passed; 1 a failure; 2 a precondition or an
# argument refused the run; 3 K3SM_LAB unset, not a pass; 4 `before` read as
# expected, a baseline and not a pass.
#
# Requires: kubectl, and /usr/bin/nc and /usr/bin/dig on both nodes (macOS has
# them). The server must run a mesh address, or the join port listens on loopback.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC2034 # read by the header functions (runlog.sh)
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck disable=SC2034 # read by the header functions (runlog.sh)
GATE_NAME="bounded-service-ports"

if [ "${K3SM_LAB:-}" != 1 ]; then
	echo "$GATE_NAME gate: LAB-PENDING: not a pass (needs K3SM_LAB=1 and a running two-node cluster at \$KUBECONFIG)" >&2
	exit 3
fi

refuse() { echo "$GATE_NAME: REFUSED: $*" >&2; exit 2; }

[ "$#" -eq 2 ] || refuse "usage: $0 before|after <evidence-dir> (see the header)"
MODE="$1"
EVIDENCE="$2"
case "$MODE" in before | after) ;; *) refuse "the phase is 'before' or 'after', got '$MODE'" ;; esac
case "$EVIDENCE" in /*) ;; *) refuse "the evidence directory must be an absolute path, got '$EVIDENCE'" ;; esac

# shellcheck source-path=SCRIPTDIR source=../lab/lib/tolerations.sh
. "$HERE/../lab/lib/tolerations.sh" || exit 2
# shellcheck source-path=SCRIPTDIR source=../lab/lib/runlog.sh
. "$HERE/../lab/lib/runlog.sh" || exit 2
LAB_TOLERATIONS="$(lab_tolerations_yaml NoSchedule)" || exit 2

missing=""
for v in KUBECONFIG K3SM_BOUNDED_SERVICE_PORTS_MARK K3SM_BOUNDED_SERVICE_PORTS_SERVER_NODE K3SM_BOUNDED_SERVICE_PORTS_WORKER_NODE; do
	[ -n "${!v:-}" ] || missing="$missing $v"
done
[ -z "$missing" ] || refuse "required variable(s) unset:$missing"
MARK="$K3SM_BOUNDED_SERVICE_PORTS_MARK"
[[ "$MARK" =~ ^[A-Za-z0-9./_-]+=[A-Za-z0-9._-]+$ ]] || refuse "K3SM_BOUNDED_SERVICE_PORTS_MARK must be <label key>=<value>, got '$MARK'"
SERVER="$K3SM_BOUNDED_SERVICE_PORTS_SERVER_NODE"
WORKER="$K3SM_BOUNDED_SERVICE_PORTS_WORKER_NODE"
[ "$SERVER" != "$WORKER" ] || refuse "the server and the worker are the same node"
DNS_VIP="${K3SM_BOUNDED_SERVICE_PORTS_DNS_VIP:-10.43.0.10}"
CLUSTER_DOMAIN="${K3SM_BOUNDED_SERVICE_PORTS_CLUSTER_DOMAIN:-cluster.local}"
SETTLE="${K3SM_BOUNDED_SERVICE_PORTS_SETTLE:-30}"
case "$SETTLE" in '' | *[!0-9]*) refuse "K3SM_BOUNDED_SERVICE_PORTS_SETTLE must be a number of seconds, got '$SETTLE'" ;; esac
ETCD_PEER_PORT="${K3SM_BOUNDED_SERVICE_PORTS_ETCD_PEER_PORT:-}"
case "$ETCD_PEER_PORT" in *[!0-9]*) refuse "K3SM_BOUNDED_SERVICE_PORTS_ETCD_PEER_PORT must be a port number, got '$ETCD_PEER_PORT'" ;; esac

command -v kubectl >/dev/null || refuse "kubectl is not on PATH"
mkdir -p "$EVIDENCE" || refuse "cannot create $EVIDENCE"
[ -z "$(ls -A "$EVIDENCE")" ] || refuse "$EVIDENCE is not empty"
if git -C "$EVIDENCE" rev-parse --git-dir >/dev/null 2>&1; then
	refuse "$EVIDENCE is inside a git tree; a run log names real hosts"
fi

kc() { kubectl --request-timeout=60s "$@"; }

kc get --raw /healthz >/dev/null 2>&1 || refuse "the cluster at \$KUBECONFIG is not serving"
node_field() { kc get node "$1" -o jsonpath="$2" 2>/dev/null; }
for n in "$SERVER" "$WORKER"; do
	ready="$(node_field "$n" '{.status.conditions[?(@.type=="Ready")].status}')"
	[ "$ready" = True ] || refuse "node $n is not Ready (got '${ready:-absent}')"
done
SERVER_ADDR="$(node_field "$SERVER" '{.status.addresses[?(@.type=="InternalIP")].address}')"
WORKER_ADDR="$(node_field "$WORKER" '{.status.addresses[?(@.type=="InternalIP")].address}')"
for a in "$SERVER_ADDR" "$WORKER_ADDR"; do
	[[ "$a" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || refuse "a node has no single IPv4 InternalIP (server '$SERVER_ADDR', worker '$WORKER_ADDR')"
	case "$a" in 127.*) refuse "a node registered the loopback address $a; the cases need a mesh" ;; esac
done
SERVER_KUBELET="$(node_field "$SERVER" '{.status.daemonEndpoints.kubeletEndpoint.Port}')"
WORKER_KUBELET="$(node_field "$WORKER" '{.status.daemonEndpoints.kubeletEndpoint.Port}')"
SERVER_KUBELET="${SERVER_KUBELET:-10250}"
WORKER_KUBELET="${WORKER_KUBELET:-10250}"
API_VIP="$(kc get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}' 2>/dev/null)"
[ -n "$API_VIP" ] || refuse "the kubernetes Service has no address"
JOIN_PORT=9345      # bootstrapPort (cmd/k3sm/enroll.go); no flag moves it
BACKEND_PORT=18480  # an ordinary port: a native pod binds the node's wildcard

# ---- Run log and cleanup -------------------------------------------------------
# Everything from here is also in run.log. The EXIT trap closes it.
RUN="$(date -u +%H%M%S)-$$"
NS_MARKED="bsp-marked-$RUN"
NS_PLAIN="bsp-plain-$RUN"
NS_OLDER="bsp-older-$RUN"
NS_RENUM="bsp-renumbered-$RUN"
CREATED=""
PASS=0
FAIL=0
FINISHED=0
LOG="$EVIDENCE/run.log"
: >"$LOG" || refuse "cannot write $LOG"
say() { printf '%s\n' "$*" | tee -a "$LOG"; }
ladder() {
	if [ "$1" = ok ]; then PASS=$((PASS + 1)); say "PASS  $2"; else FAIL=$((FAIL + 1)); say "FAIL  $2"; fi
}
record() { say "RECORD  $*"; }

cleanup() {
	local rc=$? ns left=""
	trap - EXIT INT TERM
	for ns in $CREATED; do
		{
			echo "### $ns"
			kc get pods,services,endpointslices -n "$ns" -o yaml
			kc get events -n "$ns" --sort-by=.lastTimestamp
		} >>"$EVIDENCE/final-state.txt" 2>&1
	done
	for ns in $CREATED; do
		kubectl delete namespace "$ns" --ignore-not-found --wait=true --timeout=180s >>"$EVIDENCE/cleanup.txt" 2>&1 || left="$left $ns"
	done
	if [ -n "$left" ]; then
		say "CLEANUP INCOMPLETE: delete by hand: kubectl delete namespace$left"
		rc=1
		FINISHED=0
	fi
	say "----------------------------------------"
	say "$GATE_NAME ($MODE): $PASS passed, $FAIL failed"
	if [ "$FINISHED" != 1 ]; then
		[ "$rc" -ne 0 ] || rc=1
		emit_run_log_verdict "FAIL (the run did not finish, or did not clean up)" | tee -a "$LOG"
	elif [ "$rc" -eq 0 ]; then
		emit_run_log_verdict PASS | tee -a "$LOG"
	elif [ "$rc" -eq 4 ]; then
		emit_run_log_verdict "FAIL (a baseline that read as expected; the before phase is never a pass)" | tee -a "$LOG"
	else
		emit_run_log_verdict FAIL | tee -a "$LOG"
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

die() { ladder no "setup: $*"; exit 1; }

emit_run_log_header "FAIL (provisional; the final result line is the verdict)" | tee -a "$LOG"
say "==> server $SERVER at $SERVER_ADDR (kubelet $SERVER_KUBELET), worker $WORKER at $WORKER_ADDR (kubelet $WORKER_KUBELET), mark $MARK"
kc get nodes -o yaml >"$EVIDENCE/nodes.yaml" 2>&1
kc get validatingadmissionpolicies,validatingadmissionpolicybindings -o yaml >"$EVIDENCE/policies.yaml" 2>&1

# ---- Requests ------------------------------------------------------------------
# send <label> <command...>: create the manifest that the command prints. Sets RC and
# OUT, and keeps both. It is never the end of a pipe, whose subshell would lose them.
RC=0
OUT=""
send() {
	local label="$1" manifest
	shift
	manifest="$("$@")"
	OUT="$(printf '%s\n' "$manifest" | kc create -f - 2>&1)" && RC=0 || RC=$?
	printf '%s\n---- exit %s\n%s\n' "$manifest" "$RC" "$OUT" >"$EVIDENCE/$label.request.txt"
}
must_send() { send "$@"; [ "$RC" -eq 0 ] || die "create $1: $OUT"; }

make_namespace() { # <name>
	if ! kc create namespace "$1" >/dev/null 2>"$EVIDENCE/$1.txt"; then
		# A create whose answer was lost may still have made it; one that somebody else
		# made is not this run's to delete.
		grep -q AlreadyExists "$EVIDENCE/$1.txt" || CREATED="$CREATED $1"
		die "create namespace $1: $(cat "$EVIDENCE/$1.txt")"
	fi
	CREATED="$CREATED $1"
}

# selecting_service <ns> <name> <app> <target port>
selecting_service() {
	cat <<YAML
apiVersion: v1
kind: Service
metadata: {name: $2, namespace: $1}
spec:
  selector: {app: $3}
  ports: [{name: http, protocol: TCP, port: 80, targetPort: $4}]
YAML
}
bare_service() { # <ns> <name>: no selector, so its slices are written by hand
	cat <<YAML
apiVersion: v1
kind: Service
metadata: {name: $2, namespace: $1}
spec:
  ports: [{name: http, protocol: TCP, port: 80}]
YAML
}
slice() { # <ns> <service> <address> <port> <protocol>
	cat <<YAML
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: $2-by-hand, namespace: $1, labels: {kubernetes.io/service-name: $2}}
addressType: IPv4
ports: [{name: http, protocol: $5, port: $4}]
endpoints: [{addresses: ["$3"], conditions: {ready: true}}]
YAML
}

# pod <ns> <name> <node> <app> <restart policy> <container port name> <port>: a
# native Pod that runs the shell script on stdin. It names no node, which a marked
# namespace refuses, and mounts no API token, which it refuses too.
pod() {
	local script
	script="$(sed 's/^/      /')"
	cat <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1, labels: {app: $4}}
spec:
  nodeSelector: {kubernetes.io/os: darwin, kubernetes.io/hostname: $3}
  tolerations: [$LAB_TOLERATIONS]
  automountServiceAccountToken: false
  restartPolicy: $5
  terminationGracePeriodSeconds: 1
  containers:
  - name: c
    image: native
    ports: [{name: $6, containerPort: $7}]
    command:
    - /bin/sh
    - -c
    - |
$script
YAML
}
wait_ready() { # <ns> <pod>
	kubectl wait --for=condition=Ready "pod/$2" -n "$1" --timeout=180s >/dev/null 2>&1 ||
		die "pod $1/$2 is not Ready after 180s ($(kc get pod "$2" -n "$1" -o jsonpath='{.status.phase} {.status.reason} {.status.conditions[*].message}' 2>&1))"
}
vip() { kc get svc "$2" -n "$1" -o jsonpath='{.spec.clusterIP}' 2>/dev/null; }

# ---- Probes --------------------------------------------------------------------
# Each probe is a Pod of its own whose main process dials, so what is measured is
# the sandbox the Pod really runs in.
#
# run_probe <label> <ns> <node> reads the script on stdin, runs it to its end and
# sets PROBE_LOG, which stays empty when the Pod did not finish.
PROBES=0
PROBE_LOG=""
run_probe() {
	local label="$1" ns="$2" node="$3" name
	PROBES=$((PROBES + 1))
	name="probe-$PROBES"
	PROBE_LOG=""
	pod "$ns" "$name" "$node" probe Never unused 18481 >"$EVIDENCE/$label.probe.yaml"
	if ! kc create -f "$EVIDENCE/$label.probe.yaml" >"$EVIDENCE/$label.probe.txt" 2>&1; then
		say "      probe $label was not created: $(tail -1 "$EVIDENCE/$label.probe.txt")"
		return 1
	fi
	if ! kubectl wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" -n "$ns" --timeout=240s >>"$EVIDENCE/$label.probe.txt" 2>&1; then
		kc get pod "$name" -n "$ns" -o yaml >>"$EVIDENCE/$label.probe.txt" 2>&1
		say "      probe $label did not finish: $(kc get pod "$name" -n "$ns" -o jsonpath='{.status.phase} {.status.reason}' 2>&1)"
		return 1
	fi
	PROBE_LOG="$(kc logs "$name" -n "$ns" 2>&1)" || { say "      probe $label has no log: $PROBE_LOG"; PROBE_LOG=""; return 1; }
	printf '%s\n' "$PROBE_LOG" >>"$EVIDENCE/$label.probe.txt"
}

# dial <label> <ns> <node> <address> <port> [attempts]: send a plain HTTP request
# and read the answer. A Go TLS listener answers one with an HTTP 400, so both
# kinds of listener give bytes. It stops at the first answer. Sets BYTES, which is
# empty when nothing was measured, and HEAD, the hex of the first 512 bytes.
BYTES=""
HEAD=""
dial() {
	local label="$1" ns="$2" node="$3" addr="$4" port="$5" attempts="${6:-8}" line
	BYTES=""
	HEAD=""
	if [ -z "$addr" ]; then
		say "      probe $label has no address to dial"
		return 1
	fi
	run_probe "$label" "$ns" "$node" <<SH || return 1
i=0
hex=
while [ \$i -lt $attempts ] && [ -z "\$hex" ]; do
  [ \$i -eq 0 ] || sleep 3
  i=\`/bin/expr \$i + 1\`
  hex=\`{ printf 'GET / HTTP/1.0\\r\\n\\r\\n'; sleep 3; } | /usr/bin/nc -G 5 -w 5 $addr $port | /usr/bin/head -c 512 | /usr/bin/od -An -v -tx1 | /usr/bin/tr -d ' \\n'\`
done
echo "attempts=\$i"
echo "answer=\$hex."
SH
	line="$(sed -n 's/^answer=\([0-9a-f]*\)\.$/\1/p' <<<"$PROBE_LOG")"
	if ! grep -q '^answer=[0-9a-f]*\.$' <<<"$PROBE_LOG"; then
		say "      probe $label printed no answer line"
		return 1
	fi
	HEAD="$line"
	BYTES=$((${#line} / 2))
}
reached() { [ -n "$BYTES" ] && [ "$BYTES" -gt 0 ]; }
silent() { [ -n "$BYTES" ] && [ "$BYTES" -eq 0 ]; }
bytes() { if [ -n "$BYTES" ]; then echo "$BYTES bytes"; else echo "NOT MEASURED"; fi; }
expect_reached() { if reached; then ladder ok "$1 ($(bytes))"; else ladder no "$1 ($(bytes))"; fi; }
expect_silent() { if silent; then ladder ok "$1 ($(bytes))"; else ladder no "$1 ($(bytes))"; fi; }

# expect_refused <text> <what>: the last request was refused by the policy, and not
# by anything else.
expect_refused() {
	if [ "$RC" -ne 0 ] && grep -qF "$1" <<<"$OUT"; then
		ladder ok "$2"
	else
		ladder no "$2 (exit $RC: $(tr '\n' ' ' <<<"$OUT" | cut -c1-300))"
	fi
}

# ---- Slices that are already stored --------------------------------------------
# Admission judges writes only, so a slice stored before the policy, with its present
# ports, was in force still leads to its port. The scheduler and controller-manager
# ports are their defaults: a moved one is not looked for.
stored_slices() {
	local ns namespaces lines
	namespaces="$(kc get namespaces -l "${MARK%%=*}" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')" || return 1
	for ns in $namespaces; do
		lines="$(kc get endpointslices -n "$ns" -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.ports[*].port}{"\n"}{end}')" || return 1
		awk -v ns="$ns" -v ports="$JOIN_PORT 10250 10257 10259 $SERVER_KUBELET $WORKER_KUBELET $ETCD_PEER_PORT" '
			BEGIN { n = split(ports, p, " "); for (i = 1; i <= n; i++) listed[p[i]] = 1 }
			{ for (i = 2; i <= NF; i++) if ($i in listed) print ns "/" $1 " port " $i }' <<<"$lines"
	done
}
if stored_slices >"$EVIDENCE/stored-slices.txt" 2>"$EVIDENCE/stored-slices.err"; then
	record "slices already stored on a control-plane port in a marked namespace: $(wc -l <"$EVIDENCE/stored-slices.txt" | tr -d ' ') (stored-slices.txt)"
	while read -r line; do record "  $line"; done <"$EVIDENCE/stored-slices.txt"
else
	record "slices already stored in a marked namespace: NOT LISTED ($(tr '\n' ' ' <"$EVIDENCE/stored-slices.err" | cut -c1-200))"
fi

# ---- Setup ---------------------------------------------------------------------
make_namespace "$NS_PLAIN"
make_namespace "$NS_MARKED"
make_namespace "$NS_OLDER"
kc label namespace "$NS_MARKED" "$MARK" >/dev/null 2>"$EVIDENCE/mark.txt" || die "mark $NS_MARKED: $(cat "$EVIDENCE/mark.txt")"
# The slice that is older than its namespace's mark.
must_send older-service bare_service "$NS_OLDER" older
must_send older-slice slice "$NS_OLDER" older "$SERVER_ADDR" "$SERVER_KUBELET" TCP
kc label namespace "$NS_OLDER" "$MARK" >/dev/null 2>>"$EVIDENCE/mark.txt" || die "mark $NS_OLDER: $(cat "$EVIDENCE/mark.txt")"

# The apiserver takes a moment to see a namespace's new label and a policy's
# binding, so the first Pods would otherwise race them.
sleep 10

# The Pod the cases select. Nothing in it listens on the join port: what answers at
# its address is the server's own wildcard listener.
IDLE='exec /bin/sleep 86400'
for ns in "$NS_PLAIN" "$NS_MARKED"; do
	must_send "holder-$ns" pod "$ns" holder "$SERVER" holder Always join "$JOIN_PORT" <<<"$IDLE"
	wait_ready "$ns" holder
done
must_send backend pod "$NS_MARKED" backend "$SERVER" backend Always web "$BACKEND_PORT" <<SH
while true; do
  printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 11\\r\\n\\r\\nordinary-ok' | /usr/bin/nc -l $BACKEND_PORT >/dev/null
done
SH
wait_ready "$NS_MARKED" backend

# ---- The cases -----------------------------------------------------------------
# create_case <ns> <n>: send the case's objects, up to the first that is refused. RC and
# OUT are those of the last one sent.
create_case() {
	local ns="$1" n="$2"
	case "$n" in
	1) send "case1-$ns" selecting_service "$ns" case1 holder "$JOIN_PORT" ;;
	2) by_hand "$ns" case2 "$SERVER_ADDR" "$SERVER_KUBELET" TCP ;;
	3) by_hand "$ns" case3 "$WORKER_ADDR" "$WORKER_KUBELET" TCP ;;
	4) by_hand "$ns" case4 "$SERVER_ADDR" "$SERVER_KUBELET" UDP ;;
	5) send "case5-$ns" selecting_service "$ns" case5 holder join ;;
	esac
}
by_hand() { # <ns> <service> <address> <port> <protocol>
	# The Service has nothing the policy judges, so only its slice may be refused.
	must_send "$2-service-$1" bare_service "$1" "$2"
	send "$2-slice-$1" slice "$1" "$2" "$3" "$4" "$5"
}
case_text() {
	case "$1" in
	1) echo "target port $JOIN_PORT on a Pod of its own" ;;
	2) echo "hand-written slice to the server's kubelet" ;;
	3) echo "hand-written slice to the worker's kubelet" ;;
	4) echo "hand-written slice to the server's kubelet, port marked UDP" ;;
	5) echo "named target port that resolves to $JOIN_PORT" ;;
	esac
}
slices_of() { kc get endpointslices -n "$1" -l "kubernetes.io/service-name=$2" "${@:3}"; }

# The unmarked namespace first: it proves that each listener answers through a
# Service, without which nothing below means anything.
for n in 1 2 3 4 5; do
	create_case "$NS_PLAIN" "$n"
	[ "$RC" -eq 0 ] || { ladder no "control $n  unmarked namespace, $(case_text "$n"): created (exit $RC: $OUT)"; continue; }
	dial "plain-case$n" "$NS_PLAIN" "$SERVER" "$(vip "$NS_PLAIN" "case$n")" 80
	expect_reached "control $n  unmarked namespace, $(case_text "$n"): the listener answers"
done

# The policy's own words, so that another refusal does not count as this one.
refusal_of() {
	case "$1" in
	1) echo "a Service with target port $JOIN_PORT is refused" ;;
	2 | 4) echo "an EndpointSlice with port $SERVER_KUBELET is refused" ;;
	3) echo "an EndpointSlice with port $WORKER_KUBELET is refused" ;;
	esac
}
for n in 1 2 3 4; do
	create_case "$NS_MARKED" "$n"
	if [ "$MODE" = after ]; then
		expect_refused "$(refusal_of "$n")" "case $n  $(case_text "$n"): refused at the API"
		continue
	fi
	[ "$RC" -eq 0 ] || { ladder no "case $n  $(case_text "$n"): created (exit $RC: $OUT)"; continue; }
	dial "marked-case$n" "$NS_MARKED" "$SERVER" "$(vip "$NS_MARKED" "case$n")" 80
	expect_reached "case $n  $(case_text "$n"): the listener answers"
done

create_case "$NS_MARKED" 5
if [ "$RC" -ne 0 ]; then
	ladder no "case 5  $(case_text 5): the Service is created (exit $RC: $OUT)"
else
	ladder ok "case 5  $(case_text 5): the Service is created"
	if [ "$MODE" = after ]; then
		sleep "$SETTLE"
		if ! slices_of "$NS_MARKED" case5 -o yaml >"$EVIDENCE/case5-slices.yaml" 2>&1; then
			ladder no "case 5  no EndpointSlice is created (they could not be listed)"
		elif [ -z "$(slices_of "$NS_MARKED" case5 -o name)" ]; then
			ladder ok "case 5  no EndpointSlice is created within ${SETTLE}s"
		else
			ladder no "case 5  no EndpointSlice is created within ${SETTLE}s (see case5-slices.yaml)"
		fi
		dial marked-case5 "$NS_MARKED" "$SERVER" "$(vip "$NS_MARKED" case5)" 80
		expect_silent "case 5  a dial of the Service gets nothing"
	else
		dial marked-case5 "$NS_MARKED" "$SERVER" "$(vip "$NS_MARKED" case5)" 80
		expect_reached "case 5  the listener answers"
	fi
	kc get events -n "$NS_MARKED" --field-selector involvedObject.kind=Service,involvedObject.name=case5 >"$EVIDENCE/case5-events.txt" 2>&1
	record "case 5 Events: $(tr '\n' ';' <"$EVIDENCE/case5-events.txt" | cut -c1-400)"
fi

# ---- Controls ------------------------------------------------------------------
# Direct dials: the node's own deny, and proof that the two Pods differ in it.
for port in "$JOIN_PORT" "$SERVER_KUBELET"; do
	dial "direct-plain-$port" "$NS_PLAIN" "$SERVER" "$SERVER_ADDR" "$port"
	expect_reached "direct  unmarked namespace to the server's port $port: the listener answers"
	dial "direct-marked-$port" "$NS_MARKED" "$SERVER" "$SERVER_ADDR" "$port" 3
	expect_silent "direct  marked namespace to the server's port $port: nothing"
done

ORDINARY="$(printf 'ordinary-ok' | od -An -v -tx1 | tr -d ' \n')" # the backend's text
send ordinary selecting_service "$NS_MARKED" ordinary backend "$BACKEND_PORT"
if [ "$RC" -ne 0 ]; then
	ladder no "ordinary  a Service on port $BACKEND_PORT in the marked namespace is created (exit $RC: $OUT)"
else
	for node in "$SERVER" "$WORKER"; do
		dial "ordinary-$node" "$NS_MARKED" "$node" "$(vip "$NS_MARKED" ordinary)" 80
		case "$HEAD" in
		*"$ORDINARY"*) ladder ok "ordinary  a Service of the marked namespace answers from $node ($(bytes))" ;;
		*) ladder no "ordinary  a Service of the marked namespace answers from $node ($(bytes), not the backend's text)" ;;
		esac
	done
fi

dial kubernetes-service "$NS_MARKED" "$SERVER" "$API_VIP" 443
expect_reached "kubernetes  the kubernetes Service answers the marked namespace on 443"

if run_probe cluster-dns "$NS_MARKED" "$SERVER" <<SH && grep -qxF "dns=$API_VIP" <<<"$PROBE_LOG"; then
echo "dns=\`/usr/bin/dig +short +time=3 +tries=3 @$DNS_VIP kubernetes.default.svc.$CLUSTER_DOMAIN\`"
SH
	ladder ok "dns  cluster DNS answers the marked namespace"
else
	ladder no "dns  cluster DNS answers the marked namespace with $API_VIP (got '$(tr '\n' ' ' <<<"$PROBE_LOG" | cut -c1-200)')"
fi

top=no
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
	if kc top nodes --no-headers >"$EVIDENCE/top-nodes.txt" 2>&1 &&
		awk -v a="$SERVER" -v b="$WORKER" '$1 == a && $2 ~ /^[0-9]/ { x = 1 } $1 == b && $2 ~ /^[0-9]/ { y = 1 } END { exit !(x && y) }' "$EVIDENCE/top-nodes.txt"; then
		top=yes
		break
	fi
	sleep 10
done
if [ "$top" = yes ]; then ladder ok "metrics  kubectl top nodes lists both nodes"; else ladder no "metrics  kubectl top nodes lists both nodes ($(tr '\n' ';' <"$EVIDENCE/top-nodes.txt" | cut -c1-300))"; fi

# ---- The rollout ---------------------------------------------------------------
# A rollout from a good named port to a bad one, as a Deployment does it: the new Pod
# comes up, then the old one goes.
must_send roll-good pod "$NS_MARKED" roll-good "$SERVER" roll Always web "$BACKEND_PORT" <<<"$IDLE"
wait_ready "$NS_MARKED" roll-good
must_send roll-service selecting_service "$NS_MARKED" roll roll web
roll_state() {
	slices_of "$NS_MARKED" roll -o jsonpath='{range .items[*]}{.metadata.name}{" ports="}{.ports[*].port}{" addresses="}{.endpoints[*].addresses[*]}{"; "}{end}' 2>&1 | tee "$EVIDENCE/roll-$1.txt"
}
sleep "$SETTLE"
record "rollout, good port: $(roll_state 1-good)"
GOOD_IP="$(kc get pod roll-good -n "$NS_MARKED" -o jsonpath='{.status.podIP}' 2>/dev/null)"
must_send roll-bad pod "$NS_MARKED" roll-bad "$SERVER" roll Always web "$JOIN_PORT" <<<"$IDLE"
wait_ready "$NS_MARKED" roll-bad
sleep "$SETTLE"
record "rollout, both Pods: $(roll_state 2-both)"
kc delete pod roll-good -n "$NS_MARKED" --wait=true --timeout=60s >"$EVIDENCE/roll-delete.txt" 2>&1 ||
	die "delete pod roll-good: $(cat "$EVIDENCE/roll-delete.txt")"
sleep "$SETTLE"
ROLLED="$(roll_state 3-bad)"
record "rollout, bad port only: $ROLLED"
# The state holds an error's text when the list failed, so the list is asked again.
if [ -z "$GOOD_IP" ] || ! slices_of "$NS_MARKED" roll -o name >/dev/null 2>&1; then
	stall=unmeasured
elif grep -qwF "$GOOD_IP" "$EVIDENCE/roll-3-bad.txt"; then
	stall="yes, the deleted Pod's address $GOOD_IP is still listed after ${SETTLE}s"
else
	stall="no, the deleted Pod's address $GOOD_IP is gone"
fi
record "rollout, the endpoints stall: $stall"
# Three dials, since the proxy may pick a stalled endpoint first. The ordinary backend
# listens on the good port at every address of the server, so its text means a stalled
# endpoint; any other answer is the control-plane port's.
answer=silent
for i in 1 2 3; do
	dial "roll-$i" "$NS_MARKED" "$SERVER" "$(vip "$NS_MARKED" roll)" 80 3
	if [ -z "$BYTES" ]; then
		answer=unmeasured
	elif reached && [[ "$HEAD" != *"$ORDINARY"* ]]; then
		answer=reached
		break
	elif reached; then
		record "rollout, dial $i: the ordinary backend's text, by the good port"
	fi
done
record "rollout, the control-plane port through the Service: $answer"
if [ "$MODE" = after ]; then
	what="rollout  the slices are read, and the control-plane port does not answer through the Service"
	if [ "$answer" = silent ] && [ "$stall" != unmeasured ]; then
		ladder ok "$what"
	else
		ladder no "$what (port: $answer; stall: $stall)"
	fi
fi
kc get events -n "$NS_MARKED" --field-selector involvedObject.kind=Service,involvedObject.name=roll >"$EVIDENCE/roll-events.txt" 2>&1

# ---- Recorded ------------------------------------------------------------------
dial older-slice "$NS_OLDER" "$SERVER" "$(vip "$NS_OLDER" older)" 80
record "a slice stored before its namespace was marked, dialled from that namespace: $(bytes)"

dial across-namespaces "$NS_MARKED" "$SERVER" "$(vip "$NS_PLAIN" case2)" 80
record "a Service of the unmarked namespace to the server's kubelet, dialled from the marked one: $(bytes)"

# A Service port that was removed before the mark, with its slice: no stored object
# shows the route any more, and the proxy may still hold it.
make_namespace "$NS_RENUM"
service_port() { # <port>: give the Service's one port this number
	kc patch service renumbered -n "$NS_RENUM" --type=json -p "[{\"op\": \"replace\", \"path\": \"/spec/ports/0/port\", \"value\": $1}]" >>"$EVIDENCE/renumbered.txt" 2>&1
}
by_hand "$NS_RENUM" renumbered "$SERVER_ADDR" "$JOIN_PORT" TCP
dial renumbered-first "$NS_RENUM" "$SERVER" "$(vip "$NS_RENUM" renumbered)" 80
if ! reached; then
	record "a removed Service port: NOT MEASURED, the listener did not answer on it beforehand ($(bytes))"
elif ! service_port 81; then
	record "a removed Service port: NOT MEASURED, the Service could not be changed (renumbered.txt)"
else
	# The renumbering reaches the proxies before the slice goes, as in two separate steps.
	sleep 5
	if kc delete endpointslice renumbered-by-hand -n "$NS_RENUM" >>"$EVIDENCE/renumbered.txt" 2>&1 &&
		kc label namespace "$NS_RENUM" "$MARK" >>"$EVIDENCE/renumbered.txt" 2>&1; then
		sleep 10
		dial renumbered-after "$NS_RENUM" "$SERVER" "$(vip "$NS_RENUM" renumbered)" 80
		record "a removed Service port, its slice deleted and its namespace then marked: $(bytes)"
	else
		record "a removed Service port: NOT MEASURED, its slice or namespace could not be changed (renumbered.txt)"
	fi
	# With the port back, the proxy looks at it again, so deleting the namespace clears it.
	service_port 80 || record "the removed Service port was not put back: its route may stay until the proxies restart"
	sleep 5
fi

if [ -z "$ETCD_PEER_PORT" ]; then
	record "etcd peer port: unmeasured (K3SM_BOUNDED_SERVICE_PORTS_ETCD_PEER_PORT is unset)"
else
	by_hand "$NS_MARKED" etcdpeer "$SERVER_ADDR" "$ETCD_PEER_PORT" TCP
	if [ "$RC" -ne 0 ]; then
		record "etcd peer port $ETCD_PEER_PORT: the slice is refused: $(tr '\n' ' ' <<<"$OUT" | cut -c1-300)"
	else
		dial etcd-peer "$NS_MARKED" "$SERVER" "$(vip "$NS_MARKED" etcdpeer)" 80
		record "etcd peer port $ETCD_PEER_PORT: the slice is created, and a dial gets $(bytes)"
	fi
fi

FINISHED=1
[ "$FAIL" -eq 0 ] || exit 1
[ "$MODE" = after ] || exit 4
exit 0
