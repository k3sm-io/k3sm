/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package provider

import (
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"

	netv1 "k3sm.io/apis/net/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/darwin-net/pkg/dns"
	"k3sm.io/darwin-net/pkg/podnet"
	"k3sm.io/runtimed/pkg/image"
	runtimed "k3sm.io/runtimed/pkg/runtime"
	"k3sm.io/runtimed/pkg/sandbox"

	"k3sm.io/k3sm/pkg/gpucapacity"
)

// dyldInsertAnnotation is the PodBox annotation runtimed reads to inject the
// darwin-net getaddrinfo DNS shim into each container (DYLD_INSERT_LIBRARIES).
// It matches runtimed/pkg/runtime's constant; the provider sets it when a shim
// path is configured.
const dyldInsertAnnotation = "k3sm.io/dyld-insert-libraries"

// memoryLimitAnnotation carries the pod's memory limit in BYTES. The apis module
// defines the typed PodBox.memory_limit_bytes field (which toPodBox sets and
// runtimed reads first); this annotation is kept as a transitional fallback
// runtimed bridges when the typed field is unset. It matches runtimed/pkg/runtime's
// constant (exactly as the DNS shim rides dyldInsertAnnotation). The value is in
// ri_phys_footprint units, NOT RSS.
const memoryLimitAnnotation = "k3sm.io/memory-limit-bytes"

// rlimitAnnotationPrefix prefixes the pod annotations that source
// PodBox.rlimits[] (field 102): `k3sm.io/rlimit-<resource>` (e.g.
// k3sm.io/rlimit-nofile, k3sm.io/rlimit-nproc), value `<soft>` or
// `<soft>:<hard>`, each a decimal integer up to 2^63-1 or "unlimited" (a
// single value means soft=hard; see parseRlimitMagnitude for the ceiling).
// The suffix maps to ResourceLimit.type as "RLIMIT_"+strings.ToUpper(suffix)
// with no name allowlist — runtimed's rlimitResource map is the semantic
// authority; the provider validates syntax only and fails CreatePod naming
// the bad key, so a producer-side skip can't compose with a consumer-side one
// into an unconstrained pod.
//
// PodBox.rlimits is pod-level (like memoryLimitAnnotation), so these limits
// apply to init/sidecar/main containers alike; per-container rlimits would
// need an apis change, which is out of scope here. Darwin semantics live with the
// consumer: runtimed clamps an unlimited RLIMIT_NOFILE to the kernel ceiling
// and counts RLIMIT_NPROC per-uid (the shared _k3sm user) — see
// runtimed/docs/resources.md.
const rlimitAnnotationPrefix = "k3sm.io/rlimit-"

// rlimitUnlimited is the annotation value token for "no limit". It is encoded
// as all-ones (^uint64(0)), the sentinel runtimed's rlimitValue maps to
// unix.RLIM_INFINITY.
const rlimitUnlimited = "unlimited"

// defaultGraceSeconds is the Kubernetes default SIGTERM→SIGKILL window applied
// when a pod sets no terminationGracePeriodSeconds. proto3 int64 cannot represent
// "unset", so the provider applies the 30s default itself — runtimed treats a 0
// grace as immediate-kill, which is NOT the k8s default.
const defaultGraceSeconds int64 = 30

// minimumGracePeriodSeconds is the floor on every grace the provider hands
// runtimed's DeletePod outside a hard eviction: the kubelet's
// minimumGracePeriodInSeconds (pkg/kubelet/kuberuntime/kuberuntime_container.go,
// as of v1.36), which killContainer applies before its CRI StopContainer call, so a
// container always gets SIGTERM and two seconds before SIGKILL. The kubelet
// never sends the runtime 0; in the apis contract 0 is an immediate SIGKILL,
// which only evictPod asks for (see its doc).
const minimumGracePeriodSeconds int64 = 2

// toPodBox translates a corev1.Pod into the runtime PodBox runtimed consumes. It
// fills sandbox_profile and signature_policy so runtimed's fail-closed gate
// passes: a nil profile or an unset signature policy makes CreatePod refuse the
// pod (the sandbox backend itself may be unspecified — that is the host-process
// default; see podSandboxBackend).
//
// It fails closed when the pod names a RuntimeClass with no backend mapping
// (runtimev1.ErrUnknownHandler — refused rather than silently downgraded), and
// when its k3sm.io/image-platform annotation is malformed (podImagePlatform).
//
// rootfsRoot is the per-pod-dir parent; dyldShim, when non-empty, is wired into
// the annotation runtimed copies to DYLD_INSERT_LIBRARIES (the DNS shim).
//
// clusterRegistry is the cluster's one registry authority, the only host an
// image volume may name; "" refuses every image volume (checkImageVolumeRegistry).
//
// Container env is carried structurally (literal value, valueFrom, envFrom);
// resolvePodBoxEnv flattens it into literal values before the box reaches
// runtimed, which reads only EnvVar.value and never talks to the apiserver.
//
// dnsCfg is the pod's DNS configuration (runtimedRuntime.podDNSConfig). toPodBox
// injects the K3SM_DNS_* env the DYLD getaddrinfo shim reads (via
// dns.ConfigToEnvChecked) into every container, gated on the pod's DNSPolicy (see
// injectPodDNSEnv): a cluster-first pod gets the cluster DNS VIP, a dnsPolicy None
// pod gets its own nameservers in the shim's exclusive mode, and a Default pod
// gets nothing — without this env the shim only loads and falls back to the host
// resolver.
//
// A cluster-first pod's spec.dnsConfig is additively merged into the cluster
// base (extra search domains appended+deduped, ndots override) before this
// injection; a None pod's spec.dnsConfig IS its config (dnsPolicyNoneConfig); a
// Default pod keeps the unmerged base. Still not honored: an explicit ndots: 0
// (indistinguishable from unset in this int32 path), spec.dnsConfig.nameservers
// under ClusterFirst (the cluster resolver is never repointed), and non-ndots
// options on a native pod (the shim reads none; a vm guest's resolv.conf carries
// them). A None pod the shim cannot honor (no IPv4 nameserver) is refused with a
// *podDNSRefusal, never sent to the host resolver.
//
// nodeIP discriminates the bind-discipline env: a pod with a distinct /32
// (podIP != nodeIP) gets K3SM_POD_IP injected so the DYLD bind() interpose
// rewrites its wildcard binds onto that /32; hostNetwork/vm/no-network
// pods (podIP == nodeIP) get nothing. log, when non-nil, receives the
// host-binary-route warn — see injectBindDisciplineEnv.
//
// serviceVIP is the node's cluster DNS Service VIP (buildBox passes
// r.resolverVIP), and it scopes the bind discipline's connect() rung
// (clusterCIDRs). It is passed on its own, never read from dnsCfg, because it is
// a fact of the node's Service network rather than of the pod's resolver: a
// dnsPolicy None config carries no ClusterDNSIP by construction, and reading the
// VIP from it would silently narrow a None pod's connect-rung scope.
func toPodBox(pod *corev1.Pod, podIP, nodeIP, rootfsRoot, dyldShim, clusterRegistry string, dnsCfg netv1.DNSConfig, serviceVIP string, log *slog.Logger) (*runtimev1.PodBox, error) {
	box := &runtimev1.PodBox{
		PodId:       string(pod.UID),
		Namespace:   pod.Namespace,
		Name:        pod.Name,
		PodIp:       podIP,
		Labels:      pod.Labels,
		Annotations: map[string]string{},
		// SignaturePolicy: ad-hoc is the shipped posture — runtimed ad-hoc signs every
		// pulled binary on pull, so ADHOC_OK lets a freshly-signed native image run
		// while still rejecting the UNSPECIFIED fail-closed default.
		SignaturePolicy: runtimev1.SignaturePolicy_SIGNATURE_POLICY_ADHOC_OK,
	}
	if podIP != "" {
		box.PodIps = []string{podIP}
	}
	for k, v := range pod.Annotations {
		box.Annotations[k] = v
	}
	if dyldShim != "" {
		box.Annotations[dyldInsertAnnotation] = dyldShim
	}
	// Set the typed PodBox fields: memory_limit_bytes (the OOM ceiling
	// runtimed compares ri_phys_footprint against) and qos_class (runtimed's
	// best-effort CPU policy). The k3sm.io/memory-limit-bytes annotation is also
	// written after the user annotations as a transitional fallback runtimed
	// bridges when the typed field is unset; the typed field is authoritative.
	if lim := podMemoryLimitBytes(pod); lim > 0 {
		box.MemoryLimitBytes = lim
		box.Annotations[memoryLimitAnnotation] = strconv.FormatInt(lim, 10)
	}
	box.QosClass = podQOSClass(pod)

	// The rlimit source is explicit k3sm.io/rlimit-* annotations only —
	// mirroring runtimed's no-synthesis discipline (no RLIMIT_AS from
	// resources.limits.memory, no RLIMIT_CPU from cpu; see resolveRlimitPlan). A
	// malformed annotation fails the pod here.
	rlimits, err := podRlimits(pod)
	if err != nil {
		return nil, err
	}
	box.Rlimits = rlimits

	box.InitContainers = toRuntimeContainers(pod.Spec.InitContainers, true)
	box.Containers = toRuntimeContainers(pod.Spec.Containers, false)
	// Ephemeral (debug) containers ride the same translation; an entry the node
	// refuses (a targetContainerName, or any entry of a vm pod) is never sent
	// (see ephemeral.go).
	box.EphemeralContainers = toRuntimeEphemeralContainers(pod)

	// The k3sm.io/image-platform override is parsed once here — the
	// annotation is pod-level — and stamped onto every container as the typed
	// Platform message, so nothing downstream re-parses a user string. A
	// malformed value fails the pod here (same fail-closed posture as rlimits):
	// silently defaulting the platform would run the wrong binaries unnoticed.
	imagePlatform, err := podImagePlatform(pod)
	if err != nil {
		return nil, err
	}
	stampImagePlatform(box, imagePlatform)

	// Inject the pod's DNS env for the DYLD shim, gated on DNSPolicy — see
	// injectPodDNSEnv. A None pod the shim cannot honor fails closed here.
	if err := injectPodDNSEnv(box, pod.Spec.DNSPolicy, dnsCfg); err != nil {
		return nil, err
	}

	// Inject K3SM_POD_IP for the DYLD bind() interpose, gated on a distinct /32
	// — see injectBindDisciplineEnv.
	injectBindDisciplineEnv(box, podIP, nodeIP, clusterCIDRs(serviceVIP), log)

	box.Volumes, err = toVolumes(pod, clusterRegistry)
	if err != nil {
		return nil, err
	}
	box.PodSecurityContext = toPodSecurityContext(pod.Spec.SecurityContext)
	// After every container list and the pod context are translated: the
	// runAsNonRoot producer rule is a property of the whole pod.
	resolveRunAsNonRoot(pod, box)
	box.ImagePullSecrets = toLocalRefs(pod.Spec.ImagePullSecrets)

	// termination_grace_period_seconds mirrors the spec (k8s 30s default applied
	// for "unset" since proto3 cannot carry nil); the provider derives the
	// per-deletion DeletePodRequest.grace_period_seconds separately (graceSeconds).
	box.TerminationGracePeriodSeconds = defaultGraceSeconds
	if g := pod.Spec.TerminationGracePeriodSeconds; g != nil {
		box.TerminationGracePeriodSeconds = *g
	}

	// Resolve the pod's RuntimeClass to its isolation backend — see
	// podSandboxBackend for the fail-closed contract.
	backend, err := podSandboxBackend(pod)
	if err != nil {
		return nil, err
	}
	// data_volume_path is the only path the pod may write; default-deny otherwise.
	// allow_network is true so the pod can reach the Service proxy + cluster DNS VIP
	// (runtime scopes it to the pod IP).
	box.SandboxProfile = &runtimev1.SandboxProfile{
		Backend:        backend,
		DataVolumePath: rootfsRoot,
		AllowNetwork:   true,
	}
	// GPU + internet-egress intent — see applyGPUAndEgress for the
	// egress⇒network pairing.
	applyGPUAndEgress(box.SandboxProfile, pod)
	// For a vm pod, size the guest from the pod's cpu/memory (the VZ vCPU count +
	// RAM; 0 leaves the runtimed/VZ default). The Seatbelt rungs ignore these.
	if backend == runtimev1.SandboxBackend_SANDBOX_BACKEND_VM {
		box.SandboxProfile.VmVcpus = podVMVCPUs(pod)
		box.SandboxProfile.VmMemoryBytes = podVMMemoryBytes(pod)
	}
	// The kernel hostname, derived once in podHostname (the single derivation
	// site) and set for every backend; the backend decides whether it can honour
	// it. A derivation error is the backend's call too. A vm pod fails here (the
	// guest's kernel hostname is observable, and CreatePod records the Warning
	// Event); any other backend logs and sends "", because no native process can
	// observe the value and refusing the pod would refuse it for nothing.
	vm := backend == runtimev1.SandboxBackend_SANDBOX_BACKEND_VM
	names, err := podHostname(pod, dnsCfg.ClusterDomain)
	hostname, truncated := names.hostname, names.truncated
	if err != nil {
		if vm {
			return nil, fmt.Errorf("pod hostname: %w", err)
		}
		if log != nil {
			log.Warn("pod hostname cannot be derived; sending none (the native backend cannot honour it)",
				"namespace", pod.Namespace, "name", pod.Name, "err", err)
		}
		// "" means "no hostname" by the runtimed contract, the same value a hostNetwork pod sends.
		hostname = ""
	}
	// A truncation matters only where the name is observable: Warn for a vm pod,
	// Debug for a backend that ignores the field.
	if truncated && log != nil {
		logAt := log.Debug
		if vm {
			logAt = log.Warn
		}
		logAt("pod hostname too long, truncated it", "namespace", pod.Namespace, "name", pod.Name,
			"hostnameMaxLen", podHostnameMaxLen, "hostname", hostname)
	}
	box.Hostname = hostname
	// The FQDN for the guest /etc/hosts alias, vm only: no native process has an
	// /etc/hosts of its own, so a native box carries none. "" when the kubelet's
	// domain is empty (an override, no subdomain, hostNetwork). A name podHostname
	// could not use (no cluster domain, or not a DNS-1123 subdomain) is worth a
	// Warn because the guest then lists only the short name; the pod still runs.
	if vm {
		box.PodFqdn = names.fqdn
		if names.fqdnSkipped != "" && log != nil {
			log.Warn("pod gets no FQDN alias: "+names.fqdnSkipped,
				"namespace", pod.Namespace, "name", pod.Name, "fqdnLen", names.fqdnLen)
		}
	}
	return box, nil
}

// podRequestsGPU reports whether the pod asks for the GPU under either name, by
// limits alone; see gpucapacity.GrantResource for the read.
func podRequestsGPU(pod *corev1.Pod) bool {
	return gpucapacity.GrantResource(pod) != ""
}

// podRequestsInternetEgress reports whether the pod carries the
// runtimev1.AnnotationInternetEgress annotation (k3sm.io/internet-egress), by
// presence, not a parsed boolean. The annotation is operator-stamped plumbing
// under the single-trust-domain model; a hand-set use on a non-operator pod is
// not rejected here (that is the Warn admission policy's job), so any value on the
// key opts the pod in.
func podRequestsInternetEgress(pod *corev1.Pod) bool {
	_, ok := pod.Annotations[runtimev1.AnnotationInternetEgress]
	return ok
}

// applyGPUAndEgress sets SandboxProfile.AllowGpu/AllowInternetEgress from the
// pod's GPU-limit and egress-annotation intent, then enforces the
// AllowInternetEgress ⇒ AllowNetwork pairing: a pod that opts into internet
// egress must still carry AllowNetwork, or it loses the cluster DNS-VIP route
// Seatbelt only emits under AllowNetwork — it would be unable to resolve names
// before reaching the network it asked for. AllowNetwork is otherwise left as
// the caller set it (toPodBox hardcodes it true for every pod today), but the
// pairing holds regardless of that caller's choice.
func applyGPUAndEgress(profile *runtimev1.SandboxProfile, pod *corev1.Pod) {
	profile.AllowGpu = podRequestsGPU(pod)
	profile.AllowInternetEgress = podRequestsInternetEgress(pod)
	if profile.AllowInternetEgress {
		profile.AllowNetwork = true
	}
}

// podRequestsXcodeToolchain reports whether the pod carries the
// runtimev1.AnnotationXcodeToolchain annotation (k3sm.io/xcode-toolchain), by
// presence, not a parsed boolean — the same contract as
// podRequestsInternetEgress above, and for the same reason: the annotation is
// operator-stamped plumbing under the single-trust-domain model, so any value on
// the key opts the pod in and a hand-set use is surfaced by the Warn admission
// policy (pkg/policy.EnsureXcodeToolchainAnnotationWarn), never rejected here.
func podRequestsXcodeToolchain(pod *corev1.Pod) bool {
	_, ok := pod.Annotations[runtimev1.AnnotationXcodeToolchain]
	return ok
}

// applyXcodeToolchain sets SandboxProfile.XcodeToolchainDir to developerDir when
// the pod requests the node's developer toolchain AND that directory is one the
// profile generator will accept, and leaves it empty otherwise. The sibling of
// applyGPUAndEgress on the opt-in axis, kept separate because its grant needs a
// NODE fact the pure pod translation does not carry: developerDir is the node's
// `xcode-select -p`, resolved once at provider construction
// (resolveDeveloperDir) and threaded in by the caller.
//
// The acceptance question is asked of sandbox.ValidateXcodeToolchainDir — the
// generator's OWN predicate, exported for this caller — and never re-derived
// here. That matters beyond tidiness: the rule set has six rejection classes
// (relative, unclean, the filesystem root, under a protected prefix such as
// /Users, at or under the runtimed pods root, and a base name that is not
// "Developer"), and it is under active revision, so a second hand-maintained
// copy in this repo would be wrong within a release.
// The posture passed is the zero value, i.e. the default work-dir deny-set; the
// residual that leaves is recorded on the predicate itself.
//
// A rejected directory is filtered rather than stamped, because stamping one is
// strictly worse than granting nothing: the generator fails CLOSED on a bad
// xcode_toolchain_dir and emits NO profile at all, so the pod does not start.
// The common case is a node whose selection is a Command Line Tools root
// (/Library/Developer/CommandLineTools), which is not a DEVELOPER_DIR the Xcode
// stanza can be rendered from — and needs no grant, since a pod already reads
// that tree under the shipped profile.
//
// An empty developerDir on a requesting pod is not an error either: the node has
// no toolchain, the field stays empty, and the profile grants nothing — the same
// outcome as not asking. Both empty outcomes are made visible per POD by
// runtimedRuntime.warnXcodeToolchainUngranted; the construction-time warning
// alone would be a daemon-lifetime event for a pod-lifetime question.
func applyXcodeToolchain(profile *runtimev1.SandboxProfile, pod *corev1.Pod, developerDir string) {
	if !podRequestsXcodeToolchain(pod) {
		return
	}
	dir, err := sandbox.ValidateXcodeToolchainDir(developerDir, sandbox.Posture{})
	if err != nil {
		// Not returned to the caller: a node the grant cannot be rendered on is a
		// node where the annotation grants nothing, which is a degrade, not a pod
		// failure. warnXcodeToolchainUngranted reports it on the pod.
		return
	}
	profile.XcodeToolchainDir = dir
}

// clusterCIDRs returns the connect() rung's destination scope: the cluster pod
// CIDR (podnet.ClusterPodCIDR, the lo0-alias /10 every pod /32 is allocated from) and,
// when derivable, the cluster Service CIDR — the two ranges whose destinations may be
// source-pinned to a pod's own /32 on an unbound dial.
//
// dnsVIP is dnsCfg.ClusterDNSIP, the cluster DNS Service VIP already threaded into
// toPodBox. It is the only Service-network-shaped value reaching this assembly
// point — k3sm's server/agent commands carry no --service-cidr flag (only `k3sm
// netd`'s proxy path does) — so the Service CIDR is derived by masking the
// configured VIP to a /16, the range k3sm always allocates Service VIPs from
// (10.43.0.10 -> 10.43.0.0/16, matching defaults.ServiceCIDR). An empty or
// unparseable/non-IPv4 VIP (e.g. a standalone `k3sm node` with no cluster DNS)
// yields no Service CIDR entry; the pod CIDR is still returned as a fixed constant.
func clusterCIDRs(dnsVIP string) []netip.Prefix {
	cidrs := []netip.Prefix{podnet.ClusterPodCIDR}
	if dnsVIP == "" {
		return cidrs
	}
	addr, err := netip.ParseAddr(dnsVIP)
	if err != nil || !addr.Is4() {
		return cidrs
	}
	return append(cidrs, netip.PrefixFrom(addr, 16).Masked())
}

// injectBindDisciplineEnv appends the K3SM_POD_IP environment the DYLD bind() interpose
// (shim/getaddrinfo_shim.c) reads to rewrite a pod's wildcard binds onto its own /32,
// giving same-node pods separate per-IP port spaces (two pods can both hold :8080 —
// ≥1024 TCP+UDP, the measured carve). It is the keystone of the bind
// discipline: the DYLD shim
// annotation only loads the dylib; without this env the interpose passes every bind
// through unchanged and the same-node EADDRINUSE collision class stands.
//
// cidrs is the connect() rung's destination scope — the cluster pod CIDR and
// the cluster Service CIDR (see clusterCIDRs) — passed through verbatim to
// podnet.BindDisciplineEnvWithCIDRs, which additionally emits K3SM_CLUSTER_CIDRS so
// an unbound dial from this pod to another in-cluster address is source-pinned to the
// pod's own /32 too, not just an inbound bind. A nil/empty cidrs list degrades to the
// bind-only BindDisciplineEnv output — the connect rung stays off.
//
// Gated on the pod having a distinct /32 (podIP != nodeIP). A hostNetwork pod
// (MarkHostNetwork → podIP == nodeIP, zero allocation), a vm pod, and --network none
// all resolve podIP to the node IP and get nothing: hostNetwork's shipped semantic
// (a pod shares the node's addresses) must not be narrowed by rewriting its wildcard
// binds onto the node IP. Value serialization and IPv4/unspecified rejection are
// podnet.BindDisciplineEnvWithCIDRs's (the single pinned encoder of the shim ABI); a
// nil return injects nothing, and an unparseable podIP is likewise a no-op — the
// discipline stays off rather than mis-binds.
//
// Precedence (infra-wins) mirrors injectPodDNSEnv: appended after each
// container's user env to init, regular and ephemeral containers, so a workload cannot
// override the allocated /32.
//
// On a host-binary route (the native sentinel, or an absolute-path image with no
// command/args) the pod binary is never ad-hoc re-signed, so AMFI drops the DYLD
// insert and the interpose never loads — the pod binds wildcard regardless of this
// env. The warn log naming the pod is the only breadcrumb an operator debugging a
// host-binary EADDRINUSE gets, since the insert drop is otherwise invisible.
func injectBindDisciplineEnv(box *runtimev1.PodBox, podIP, nodeIP string, cidrs []netip.Prefix, log *slog.Logger) {
	if podIP == "" || podIP == nodeIP {
		return
	}
	addr, err := netip.ParseAddr(podIP)
	if err != nil {
		return
	}
	env := podnet.BindDisciplineEnvWithCIDRs(addr, cidrs)
	if env == nil {
		return
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	appendEnv := func(c *runtimev1.Container) {
		for _, k := range keys {
			c.Env = append(c.Env, &runtimev1.EnvVar{Name: k, Value: env[k]})
		}
	}
	for _, c := range box.GetInitContainers() {
		appendEnv(c)
	}
	for _, c := range box.GetContainers() {
		appendEnv(c)
	}
	for _, c := range box.GetEphemeralContainers() {
		appendEnv(c)
	}
	if log == nil {
		return
	}
	warn := func(c *runtimev1.Container) {
		if !isHostBinaryRoute(c) {
			return
		}
		log.Warn("bind-discipline env injected on a host-binary route: the host binary is never ad-hoc re-signed, so AMFI drops the DYLD insert and the interpose never loads — this container binds wildcard, and its per-IP port space is NOT enforced (a same-node EADDRINUSE will name the wrong pod)",
			"namespace", box.GetNamespace(), "pod", box.GetName(), "container", c.GetName(), "pod_ip", podIP)
	}
	for _, c := range box.GetInitContainers() {
		warn(c)
	}
	for _, c := range box.GetContainers() {
		warn(c)
	}
	for _, c := range box.GetEphemeralContainers() {
		warn(c)
	}
}

// isHostBinaryRoute reports whether c runs on the host-binary route runtimed's
// resolveBinary takes without a pull — the native sentinel (runtimed.NativeImage), or
// an absolute-path image reference with no command/args (image.IsHostPathReference).
// Such a binary is executed in place and NEVER ad-hoc re-signed, so a DYLD insert on it
// is silently dropped by AMFI. It mirrors runtimed/pkg/runtime.resolveBinary's
// discriminator so the provider warns on exactly the routes the shim cannot reach.
func isHostBinaryRoute(c *runtimev1.Container) bool {
	if c.GetImage() == runtimed.NativeImage {
		return true
	}
	return len(c.GetCommand()) == 0 && len(c.GetArgs()) == 0 && image.IsHostPathReference(c.GetImage())
}

// dnsConfigOverride reduces a pod's corev1 spec.dnsConfig to the DISCRETE
// search/ndots inputs darwin-net's netv1-only dns.MergeDNSConfig consumes. k3sm is
// the corev1-aware layer, so this corev1→params extraction lives HERE (never in
// darwin-net/pkg/dns). buildBox calls it for a ClusterFirst pod and feeds the result
// to dns.MergeDNSConfig, which can only ADD to the cluster search list / override
// ndots — never preempt the cluster server VIP.
//
// A nil c yields (nil, 0): no extra searches, "keep the cluster base ndots". searches
// is the pod's spec.dnsConfig.searches verbatim. ndots scans c.Options for the first
// "ndots" entry: a non-negative integer value (strconv.Atoi) becomes the override,
// clamped to [0, dns.MaxNDots] (the resolv.conf RES_MAXNDOTS ceiling) before the int32
// narrowing so an absurd value (>=2^31) cannot wrap negative and be silently dropped as
// keep-base; anything else — absent, nil/empty, unparseable, or negative — yields 0,
// which dns.MergeDNSConfig reads as "keep base".
//
// Dropped under ClusterFirst, on purpose: c.Nameservers (the cluster resolver is never
// repointed; netv1.DNSConfig.Validate forbids nameservers under ClusterFirst), an
// explicit `ndots: 0` (the int32 path cannot distinguish it from unset), and every
// non-"ndots" option (Validate forbids options under ClusterFirst). A ClusterFirst pod
// can only ADD to its cluster search/ndots. A dnsPolicy None pod's dnsConfig is mapped
// whole by dnsPolicyNoneConfig instead.
func dnsConfigOverride(c *corev1.PodDNSConfig) (searches []string, ndots int32) {
	if c == nil {
		return nil, 0
	}
	searches = c.Searches
	for i := range c.Options {
		if c.Options[i].Name != "ndots" {
			continue
		}
		// The first "ndots" option decides (see the func doc for the deferral and
		// the keep-base fallback).
		if v := c.Options[i].Value; v != nil {
			if n, err := strconv.Atoi(*v); err == nil && n >= 0 {
				// dns.MaxNDots is untyped, so it compares directly against n with no
				// cast; strconv.Atoi already returns ErrRange beyond int64.
				if n > dns.MaxNDots {
					n = dns.MaxNDots
				}
				ndots = int32(n)
			}
		}
		break
	}
	return searches, ndots
}

// dnsPolicyNoneConfig maps a dnsPolicy None pod's corev1 spec.dnsConfig to the
// netv1 DNSConfig the shim and the vm guest consume, and reports what it altered.
// It is the corev1→netv1 half of None, beside dnsConfigOverride (ClusterFirst's):
// k3sm is the corev1-aware layer.
//
//   - Policy is netv1.DNSPolicyNone.
//   - Nameservers are c.Nameservers in order with repeats removed (first seen
//     wins, compared as parsed addresses so "1.1.1.1" and "::ffff:1.1.1.1" are one
//     server; netv1 Validate rejects a repeat, and resolving through a server twice
//     is resolving through it once), then filtered to IPv4 (the in-pod resolver
//     serves IPv4 only; an IPv4-mapped address is kept in dotted form, as
//     darwin-net's own split does), then capped at netv1.MaxNameservers, as the
//     kubelet caps them. The IPv4 servers past the cap are recorded in dotted
//     form, and the IPv6 servers left out for DNSConfigPartial. A list with no
//     IPv4 server keeps its IPv6 servers (capped), so the encoder refuses it as
//     all-IPv6 (podDNSNoneEnv). An entry Validate refuses (not an address, or
//     zoned) reached before the cap fills ends the list, so Validate refuses it.
//   - SearchDomains are c.Searches capped at dns.MaxSearchDomains (the shim's
//     limit; upstream allows 32). dns.ConfigToEnvChecked and
//     dns.GuestResolvConfFields then sanitize them, as for every policy.
//   - ClusterDNSIP and ClusterDomain stay empty: None takes nothing from the cluster.
//   - The FIRST "ndots" option becomes NDots, clamped to [1, dns.MaxNDots]: NDots 0
//     means "default" (netv1.DefaultNDots), so an explicit ndots:0 cannot be
//     expressed and is raised to 1, the nearest value that is (a recorded ceiling).
//     A missing, unparseable or negative value leaves NDots 0, the default. Every
//     later "ndots" option is dropped (Validate forbids ndots in Options).
//   - Every other option becomes a netv1.DNSOption; a nil Value is a bare flag.
//     netv1.DNSOption cannot tell a nil Value from an empty one, so both are flags.
//
// A nil c yields a None config with no nameservers, which Validate refuses; the
// API server requires at least one nameserver under None, so that only fails
// closed (podDNSNoneEnv) and is never sent to the host resolver.
func dnsPolicyNoneConfig(c *corev1.PodDNSConfig) (netv1.DNSConfig, dnsNoneForming) {
	cfg := netv1.DNSConfig{Policy: netv1.DNSPolicyNone}
	var forming dnsNoneForming
	if c == nil {
		return cfg, forming
	}
	seen := make(map[string]struct{}, len(c.Nameservers))
	var ipv6 []string
	for _, ns := range c.Nameservers {
		key, server := ns, ns
		addr, err := netip.ParseAddr(ns)
		if err == nil {
			key = addr.Unmap().String()
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		// darwin-net's IPv4 predicate (Unmap().Is4()), applied before the cap so
		// IPv6 servers listed first cannot crowd out the IPv4 ones.
		if err == nil && addr.Zone() == "" && !addr.Unmap().Is4() {
			ipv6 = append(ipv6, ns)
			continue
		}
		if err == nil && addr.Zone() == "" {
			server = key
		}
		if len(cfg.Nameservers) == netv1.MaxNameservers {
			forming.droppedNameservers = append(forming.droppedNameservers, server)
			continue
		}
		cfg.Nameservers = append(cfg.Nameservers, server)
		if err != nil || addr.Zone() != "" {
			// An entry Validate refuses (not an address, or zoned) ends the list
			// where it stands, so Validate refuses the config on it with the text
			// it gives today, and it never counts toward the cap ahead of a usable
			// IPv4 server. It is kept only where the cap was not yet full, which is
			// where it was refused before; past the cap it is dropped as before.
			break
		}
	}
	if len(cfg.Nameservers) == 0 && len(ipv6) > 0 {
		// All IPv6: keep them (capped), so dns.ConfigToEnvChecked refuses the config
		// with dns.ErrNoUsableNameserver (msgDNSNoneIPv6Only) rather than with
		// Validate's "requires at least one nameserver".
		n := min(len(ipv6), netv1.MaxNameservers)
		cfg.Nameservers = ipv6[:n:n]
	} else {
		forming.droppedIPv6 = ipv6
	}
	cfg.SearchDomains = c.Searches
	if len(c.Searches) > dns.MaxSearchDomains {
		cfg.SearchDomains = c.Searches[:dns.MaxSearchDomains:dns.MaxSearchDomains]
		forming.droppedSearches = c.Searches[dns.MaxSearchDomains:]
	}
	sawNdots := false
	for i := range c.Options {
		o := c.Options[i]
		if o.Name == "ndots" {
			if sawNdots {
				continue
			}
			sawNdots = true
			if o.Value != nil {
				if n, err := strconv.Atoi(*o.Value); err == nil && n >= 0 {
					forming.ndotsZero = n == 0
					n = min(max(n, 1), dns.MaxNDots)
					cfg.NDots = int32(n)
				}
			}
			continue
		}
		opt := netv1.DNSOption{Name: o.Name}
		if o.Value != nil {
			opt.Value = *o.Value
		}
		cfg.Options = append(cfg.Options, opt)
	}
	return cfg, forming
}

// podSandboxBackend resolves the pod's RuntimeClass (spec.runtimeClassName) to the
// SandboxBackend runtimed must confine it with, via the apis built-in
// handler→backend table (runtimev1.DefaultHandlerConfig). The empty/absent
// RuntimeClass resolves to SANDBOX_BACKEND_UNSPECIFIED — the host-process default
// that defers the rung choice to runtimed's host-OS-version-gated SelectBackend —
// and "vm" resolves to SANDBOX_BACKEND_VM. A non-empty handler with no mapping
// returns an error wrapping runtimev1.ErrUnknownHandler: k3sm fails closed (the
// pod's CreatePod is refused) rather than running a pod that requested stronger
// isolation on a weaker backend.
func podSandboxBackend(pod *corev1.Pod) (runtimev1.SandboxBackend, error) {
	var handler runtimev1.HandlerName
	if pod.Spec.RuntimeClassName != nil {
		handler = runtimev1.HandlerName(*pod.Spec.RuntimeClassName)
	}
	backend, err := runtimev1.DefaultHandlerConfig().Backend(handler)
	if err != nil {
		return runtimev1.SandboxBackend_SANDBOX_BACKEND_UNSPECIFIED,
			fmt.Errorf("resolve runtimeClassName %q: %w", handler, err)
	}
	return backend, nil
}

// podVMMemoryBytes returns the RAM (bytes) to provision a vm-RuntimeClass pod's
// guest with, summed across the regular containers: each container's effective
// memory is its limit when set, else its request (the "requests-or-limits" sizing).
// Init containers run sequentially BEFORE the regular set, so they add nothing to
// the concurrent guest budget. 0 ("nothing set") leaves runtimed/VZ to pick a
// default. This is the VM's RAM allocation, NOT an OOM ceiling (that is
// memory_limit_bytes, which the host-process path enforces).
func podVMMemoryBytes(pod *corev1.Pod) int64 {
	var sum int64
	for i := range pod.Spec.Containers {
		sum += effectiveResource(&pod.Spec.Containers[i], corev1.ResourceMemory)
	}
	return sum
}

// podVMVCPUs returns the vCPU count to provision a vm-RuntimeClass pod's guest with:
// the regular containers' effective CPU (limit when set, else request) summed in
// milli-CPU and rounded UP to whole vCPUs (a fractional CPU still gets one vCPU). 0
// ("no cpu set") leaves runtimed/VZ to pick a default.
func podVMVCPUs(pod *corev1.Pod) uint32 {
	var milli int64
	for i := range pod.Spec.Containers {
		milli += effectiveResource(&pod.Spec.Containers[i], corev1.ResourceCPU)
	}
	if milli <= 0 {
		return 0
	}
	return uint32((milli + 999) / 1000) // ceil to whole cores
}

// effectiveResource returns container c's effective quantity for resource name in
// its canonical scalar unit (bytes for memory, milli-CPU for cpu): the limit when
// set, otherwise the request, otherwise 0. It is the per-container input to the vm
// guest sizing (podVMVCPUs / podVMMemoryBytes).
func effectiveResource(c *corev1.Container, name corev1.ResourceName) int64 {
	if q, ok := c.Resources.Limits[name]; ok {
		return scalarQuantity(name, q)
	}
	if q, ok := c.Resources.Requests[name]; ok {
		return scalarQuantity(name, q)
	}
	return 0
}

// scalarQuantity reduces a resource.Quantity to the int64 scalar the vm sizing
// uses: MilliValue for cpu (so 500m → 500, 2 → 2000) and Value (bytes) for memory.
func scalarQuantity(name corev1.ResourceName, q resource.Quantity) int64 {
	if name == corev1.ResourceCPU {
		return q.MilliValue()
	}
	return q.Value()
}

// podMemoryLimitBytes returns the pod's effective memory limit in bytes, or 0 for
// "unlimited" (no OOM enforcement). It sums the regular containers' memory limits
// and returns 0 unless EVERY regular container sets one: a pod has no enforceable
// ceiling if any container is unbounded, and an under-counted sum would falsely
// OOM the unbounded container. Init containers run sequentially BEFORE the regular
// ones, so they add nothing to the concurrent footprint budget.
func podMemoryLimitBytes(pod *corev1.Pod) int64 {
	if len(pod.Spec.Containers) == 0 {
		return 0
	}
	var sum int64
	for i := range pod.Spec.Containers {
		q, ok := pod.Spec.Containers[i].Resources.Limits[corev1.ResourceMemory]
		if !ok {
			return 0 // an unbounded container ⇒ no enforceable pod ceiling
		}
		sum += q.Value()
	}
	return sum
}

// podRlimits builds PodBox.rlimits[] from the pod's k3sm.io/rlimit-<resource>
// annotations (see rlimitAnnotationPrefix for the grammar and the pod-scoped
// contract). The annotation suffix becomes ResourceLimit.type mechanically
// ("RLIMIT_"+ToUpper), with no name allowlist — semantic validity is runtimed's
// (rlimitResource). Validation here is syntax only, and it fails fast naming
// the offending annotation key: unparseable values, soft>hard (unlimited counts
// as max), and two keys colliding onto one type (their apply order would be
// map-iteration random) all reject the pod. The result is sorted by type name
// so the proto slice — and the daemon's apply order — is deterministic.
func podRlimits(pod *corev1.Pod) ([]*runtimev1.ResourceLimit, error) {
	var keys []string
	for k := range pod.Annotations {
		if strings.HasPrefix(k, rlimitAnnotationPrefix) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	sort.Strings(keys) // deterministic parse order ⇒ deterministic first error
	out := make([]*runtimev1.ResourceLimit, 0, len(keys))
	byType := make(map[string]string, len(keys)) // type → source annotation key
	for _, k := range keys {
		typ := "RLIMIT_" + strings.ToUpper(strings.TrimPrefix(k, rlimitAnnotationPrefix))
		// The duplicate-type reject (here) and the soft≤hard reject
		// (parseRlimitValue) are value/shape checks, not name semantics — they
		// need no rlimit-name knowledge. Keep them; they are not scope creep.
		if prev, dup := byType[typ]; dup {
			return nil, fmt.Errorf("rlimit annotations %s and %s both map to type %s", prev, k, typ)
		}
		byType[typ] = k
		soft, hard, err := parseRlimitValue(pod.Annotations[k])
		if err != nil {
			return nil, fmt.Errorf("rlimit annotation %s: %w", k, err)
		}
		out = append(out, &runtimev1.ResourceLimit{Type: typ, Soft: soft, Hard: hard})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out, nil
}

// parseRlimitValue parses one rlimit annotation value: `<soft>` or
// `<soft>:<hard>`, each a decimal integer up to 2^63-1 or the "unlimited"
// token; a single value means soft=hard. soft must not exceed hard, with
// unlimited counting as the maximum (its ^uint64(0) encoding makes that a
// plain compare). The soft≤hard reject is a value-shape check, not name
// semantics — see podRlimits.
func parseRlimitValue(v string) (soft, hard uint64, err error) {
	softStr, hardStr, hasHard := strings.Cut(v, ":")
	soft, err = parseRlimitMagnitude(softStr)
	if err != nil {
		return 0, 0, err
	}
	hard = soft
	if hasHard {
		hard, err = parseRlimitMagnitude(hardStr)
		if err != nil {
			return 0, 0, err
		}
	}
	if soft > hard {
		return 0, 0, fmt.Errorf("soft limit %s exceeds hard limit %s", softStr, hardStr)
	}
	return soft, hard, nil
}

// parseRlimitMagnitude parses one limit magnitude: a decimal integer up to
// 2^63-1 (math.MaxInt64), or the "unlimited" token encoded as ^uint64(0) (the
// all-ones sentinel runtimed's rlimitValue maps to unix.RLIM_INFINITY).
//
// Magnitudes above 2^63-1 are rejected, not carried: darwin's RLIM_INFINITY is
// 2^63-1, and runtimed collapses only the true sentinels (^uint64(0) /
// RLIM_INFINITY's own bit pattern) — a value in (2^63-1, 2^64-1) would ride
// through verbatim and make setrlimit see Cur > Max (e.g. huge soft with an
// unlimited hard), an EINVAL launch abort that names no annotation. Fail-fast
// here instead, where the error can name the key.
func parseRlimitMagnitude(s string) (uint64, error) {
	if s == rlimitUnlimited {
		return ^uint64(0), nil
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("limit %q is not a decimal integer or %q", s, rlimitUnlimited)
	}
	if n > math.MaxInt64 {
		return 0, fmt.Errorf("limit %q exceeds the 2^63-1 maximum (darwin RLIM_INFINITY); use %q for no limit", s, rlimitUnlimited)
	}
	return n, nil
}

// podQOSClass computes the pod's Quality-of-Service class and maps it to the apis
// runtime QOSClass enum runtimed uses for best-effort CPU scheduling policy (k3sm
// has no CFS millicore enforcement). The VK provider replaces the kubelet, which
// is where Status.QOSClass is normally derived, so the provider computes it from
// the spec here rather than trusting a possibly-unset status field.
func podQOSClass(pod *corev1.Pod) runtimev1.QOSClass {
	switch computePodQOS(pod) {
	case corev1.PodQOSGuaranteed:
		return runtimev1.QOSClass_QOS_CLASS_GUARANTEED
	case corev1.PodQOSBurstable:
		return runtimev1.QOSClass_QOS_CLASS_BURSTABLE
	case corev1.PodQOSBestEffort:
		return runtimev1.QOSClass_QOS_CLASS_BEST_EFFORT
	default:
		return runtimev1.QOSClass_QOS_CLASS_UNSPECIFIED
	}
}

// computePodQOS reproduces the kubelet's v1qos.GetPodQOS classification over the
// pod's init + regular containers, considering only the CPU and memory resources.
// Pod-level resources (spec.resources) take over from the containers only when they
// carry at least one request or limit (the v1.37 rule: empty {}, {requests:{}} and
// {limits:{}} do not affect QoS); the pod-level branch is ported from
// k8s.io/kubernetes pkg/apis/core/v1/helper/qos/qos.go (Apache-2.0). Otherwise:
//   - Guaranteed: every container sets non-zero CPU AND memory limits, and every
//     resource's summed request equals its summed limit;
//   - BestEffort: no container sets any CPU/memory request or limit;
//   - Burstable: anything in between.
//
// This is a hand reproduction of a server-side computation and must track upstream
// k8s.io/component-helpers/scheduling/corev1/v1qos.GetPodQOS — k3sm replaces the
// kubelet, so when the apiserver has not yet stamped Status.QOSClass this is the
// only source of the class. It is the fallback only: toPodStatus carries forward
// the apiserver's value when present (immune to any drift here);
// TestPodStatusQOSClass pins this reproduction.
func computePodQOS(pod *corev1.Pod) corev1.PodQOSClass {
	requests := corev1.ResourceList{}
	limits := corev1.ResourceList{}
	isGuaranteed := true

	accumulate := func(c *corev1.Container) {
		for name, q := range c.Resources.Requests {
			if !isQOSComputeResource(name) || q.CmpInt64(0) <= 0 {
				continue
			}
			delta := q.DeepCopy()
			if existing, ok := requests[name]; ok {
				delta.Add(existing)
			}
			requests[name] = delta
		}
		limitedResources := 0
		for name, q := range c.Resources.Limits {
			if !isQOSComputeResource(name) || q.CmpInt64(0) <= 0 {
				continue
			}
			limitedResources++
			delta := q.DeepCopy()
			if existing, ok := limits[name]; ok {
				delta.Add(existing)
			}
			limits[name] = delta
		}
		// Guaranteed requires BOTH cpu and memory to carry a non-zero limit on
		// every container; fewer than the two compute resources breaks it.
		if limitedResources < 2 {
			isGuaranteed = false
		}
	}
	if pr := pod.Spec.Resources; pr != nil && (len(pr.Requests) > 0 || len(pr.Limits) > 0) {
		for name, q := range pr.Requests {
			if isQOSComputeResource(name) && q.Sign() == 1 {
				requests[name] = q.DeepCopy()
			}
		}
		for name, q := range pr.Limits {
			if isQOSComputeResource(name) && q.Sign() == 1 {
				limits[name] = q.DeepCopy()
			}
		}
		if len(pr.Limits) > 0 {
			_, hasCPU := limits[corev1.ResourceCPU]
			_, hasMem := limits[corev1.ResourceMemory]
			if !hasCPU || !hasMem {
				isGuaranteed = false
			}
		}
	} else {
		for i := range pod.Spec.InitContainers {
			accumulate(&pod.Spec.InitContainers[i])
		}
		for i := range pod.Spec.Containers {
			accumulate(&pod.Spec.Containers[i])
		}
	}

	if len(requests) == 0 && len(limits) == 0 {
		return corev1.PodQOSBestEffort
	}
	if isGuaranteed {
		for name, req := range requests {
			lim, ok := limits[name]
			if !ok || lim.Cmp(req) != 0 {
				isGuaranteed = false
				break
			}
		}
	}
	if isGuaranteed && len(requests) == len(limits) {
		return corev1.PodQOSGuaranteed
	}
	return corev1.PodQOSBurstable
}

// isQOSComputeResource reports whether name participates in QoS classification —
// only CPU and memory, matching the kubelet's supported QoS-compute resources.
func isQOSComputeResource(name corev1.ResourceName) bool {
	return name == corev1.ResourceCPU || name == corev1.ResourceMemory
}

// graceSeconds is the pod's raw termination budget: the apiserver stamps
// DeletionGracePeriodSeconds on the object at delete time (honoring a kubectl
// --grace-period override), so it takes precedence; otherwise the pod's
// terminationGracePeriodSeconds; otherwise the k8s 30s default. The default is
// applied HERE, not left to the proto3 zero value, because in the apis contract
// DeletePodRequest.grace_period_seconds 0 is an immediate kill.
//
// The raw budget decides whether preStop runs (it does not when the budget is 0
// or less). It is never sent as is: floorGrace floors it at
// minimumGracePeriodSeconds, the way the kubelet resolves a delete.
func graceSeconds(pod *corev1.Pod) int64 {
	if g := pod.DeletionGracePeriodSeconds; g != nil {
		return *g
	}
	if g := pod.Spec.TerminationGracePeriodSeconds; g != nil {
		return *g
	}
	return defaultGraceSeconds
}

// floorGrace floors a resolved grace at minimumGracePeriodSeconds. Every
// DeletePod grace the provider sends is at least that floor, except evictPod's
// hard kill, so grace 0 on the wire means only the hard eviction's immediate kill.
func floorGrace(g int64) int64 {
	if g < minimumGracePeriodSeconds {
		return minimumGracePeriodSeconds
	}
	return g
}

// toRuntimeContainers maps corev1 containers to runtime containers (argv =
// command+args; the volume_mounts/ports/security_context/env_from surface;
// env carried structurally for resolvePodBoxEnv; image is the pull reference or,
// when command/args are empty, the host binary path per the host-binary convention).
//
// imagePullPolicy is carried verbatim — see toImagePullPolicy.
//
// init selects the restart_policy mapping: on an init container,
// restartPolicy: Always (KEP-753) maps to CONTAINER_RESTART_POLICY_ALWAYS — the
// proto marker runtimed reads to run it as a native sidecar (spawned-not-waited,
// tracked long-lived, torn down in reverse after the mains). Regular containers
// always carry UNSPECIFIED: per-container policy on regular containers is out of
// scope, and the proto field is meaningful only on init containers today (see
// apis runtime.proto Container.restart_policy).
func toRuntimeContainers(cs []corev1.Container, init bool) []*runtimev1.Container {
	if len(cs) == 0 {
		return nil
	}
	out := make([]*runtimev1.Container, 0, len(cs))
	for i := range cs {
		c := &cs[i]
		rc := &runtimev1.Container{
			Name:            c.Name,
			Image:           c.Image,
			Command:         c.Command,
			Args:            c.Args,
			WorkingDir:      c.WorkingDir,
			Tty:             c.TTY,
			Stdin:           c.Stdin,
			VolumeMounts:    toVolumeMounts(c.VolumeMounts),
			Ports:           toContainerPorts(c.Ports),
			SecurityContext: toSecurityContext(c.SecurityContext),
			EnvFrom:         toEnvFrom(c.EnvFrom),
			Env:             toEnvVars(c.Env),
			ImagePullPolicy: toImagePullPolicy(c.ImagePullPolicy),
		}
		if init && c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			rc.RestartPolicy = runtimev1.ContainerRestartPolicy_CONTAINER_RESTART_POLICY_ALWAYS
		}
		out = append(out, rc)
	}
	return out
}

// toImagePullPolicy maps the container's stamped corev1 imagePullPolicy onto the
// proto enum, verbatim.
//
// Defaulting is the embedded apiserver's: it stamps the corev1 default onto the
// pod spec before scheduling (a `:latest`/untagged reference defaults to Always,
// anything else to IfNotPresent). This function reads only the stamped value and
// never looks at the image reference; runtimed does not re-derive it either — a
// second derivation point could disagree with the stamped spec, and `kubectl get
// pod -o yaml` would stop describing what the node actually did.
//
// An empty value maps to UNSPECIFIED, which runtimed reads as the legacy
// pull-through — the skew contract's zero value, never an implicit Never. An
// unrecognised value maps there too: corev1's set is closed and apiserver
// validation rejects anything else, so this arm is unreachable in practice, and
// failing to a pull attempt is the safe direction.
func toImagePullPolicy(p corev1.PullPolicy) runtimev1.ImagePullPolicy {
	switch p {
	case corev1.PullAlways:
		return runtimev1.ImagePullPolicy_IMAGE_PULL_POLICY_ALWAYS
	case corev1.PullIfNotPresent:
		return runtimev1.ImagePullPolicy_IMAGE_PULL_POLICY_IF_NOT_PRESENT
	case corev1.PullNever:
		return runtimev1.ImagePullPolicy_IMAGE_PULL_POLICY_NEVER
	default:
		return runtimev1.ImagePullPolicy_IMAGE_PULL_POLICY_UNSPECIFIED
	}
}

// toEnvVars carries corev1 env structurally: a literal value passes through; a
// valueFrom (downward-API fieldRef / configMapKeyRef / secretKeyRef) is preserved
// for resolvePodBoxEnv to flatten into a literal value before the box reaches
// runtimed.
func toEnvVars(env []corev1.EnvVar) []*runtimev1.EnvVar {
	if len(env) == 0 {
		return nil
	}
	out := make([]*runtimev1.EnvVar, 0, len(env))
	for i := range env {
		e := &env[i]
		rv := &runtimev1.EnvVar{Name: e.Name, Value: e.Value}
		if e.ValueFrom != nil {
			rv.ValueFrom = toEnvVarSource(e.ValueFrom)
		}
		out = append(out, rv)
	}
	return out
}

// toEnvVarSource maps the corev1 env value source union (subset: fieldRef /
// configMapKeyRef / secretKeyRef; resourceFieldRef is not modeled).
func toEnvVarSource(src *corev1.EnvVarSource) *runtimev1.EnvVarSource {
	out := &runtimev1.EnvVarSource{}
	if fr := src.FieldRef; fr != nil {
		out.FieldRef = &runtimev1.ObjectFieldSelector{ApiVersion: fr.APIVersion, FieldPath: fr.FieldPath}
	}
	if ck := src.ConfigMapKeyRef; ck != nil {
		out.ConfigMapKeyRef = &runtimev1.ConfigMapKeySelector{Name: ck.Name, Key: ck.Key, Optional: derefBool(ck.Optional)}
	}
	if sk := src.SecretKeyRef; sk != nil {
		out.SecretKeyRef = &runtimev1.SecretKeySelector{Name: sk.Name, Key: sk.Key, Optional: derefBool(sk.Optional)}
	}
	return out
}

// toEnvFrom maps corev1 envFrom sources (whole ConfigMap/Secret → env, optional
// per-source prefix). resolvePodBoxEnv expands these into literal env vars.
func toEnvFrom(sources []corev1.EnvFromSource) []*runtimev1.EnvFromSource {
	if len(sources) == 0 {
		return nil
	}
	out := make([]*runtimev1.EnvFromSource, 0, len(sources))
	for i := range sources {
		s := &sources[i]
		ef := &runtimev1.EnvFromSource{Prefix: s.Prefix}
		if cm := s.ConfigMapRef; cm != nil {
			ef.ConfigMapRef = &runtimev1.ConfigMapEnvSource{Name: cm.Name, Optional: derefBool(cm.Optional)}
		}
		if sec := s.SecretRef; sec != nil {
			ef.SecretRef = &runtimev1.SecretEnvSource{Name: sec.Name, Optional: derefBool(sec.Optional)}
		}
		out = append(out, ef)
	}
	return out
}

// toVolumeMounts maps corev1 volume mounts (subset: name, mountPath,
// readOnly, subPath).
func toVolumeMounts(mounts []corev1.VolumeMount) []*runtimev1.VolumeMount {
	if len(mounts) == 0 {
		return nil
	}
	out := make([]*runtimev1.VolumeMount, 0, len(mounts))
	for i := range mounts {
		m := &mounts[i]
		out = append(out, &runtimev1.VolumeMount{
			Name:      m.Name,
			MountPath: m.MountPath,
			ReadOnly:  m.ReadOnly,
			SubPath:   m.SubPath,
		})
	}
	return out
}

// toContainerPorts maps corev1 container ports (subset: name, containerPort,
// protocol — the named-port table named probe ports and Service targetPorts
// resolve against; host_port/host_ip are not modeled, k3sm pods bind the pod IP).
func toContainerPorts(ports []corev1.ContainerPort) []*runtimev1.ContainerPort {
	if len(ports) == 0 {
		return nil
	}
	out := make([]*runtimev1.ContainerPort, 0, len(ports))
	for i := range ports {
		p := &ports[i]
		out = append(out, &runtimev1.ContainerPort{
			Name:          p.Name,
			ContainerPort: p.ContainerPort,
			Protocol:      string(p.Protocol),
		})
	}
	return out
}

// toSecurityContext maps the container-scoped securityContext (subset:
// runAsUser/runAsGroup/runAsNonRoot). fsGroup is pod-scoped, not here. Returns nil
// when the corev1 context carries none of the modeled fields, so an empty box
// field signals "inherit pod defaults".
func toSecurityContext(sc *corev1.SecurityContext) *runtimev1.SecurityContext {
	if sc == nil || (sc.RunAsUser == nil && sc.RunAsGroup == nil && sc.RunAsNonRoot == nil) {
		return nil
	}
	return &runtimev1.SecurityContext{
		RunAsUser:    derefInt64(sc.RunAsUser),
		RunAsGroup:   derefInt64(sc.RunAsGroup),
		RunAsNonRoot: derefBool(sc.RunAsNonRoot),
	}
}

// toPodSecurityContext maps the pod-scoped securityContext (subset:
// fsGroup/runAsUser/runAsGroup/runAsNonRoot). fsGroup lives HERE (pod-level
// only). Returns nil when none of the modeled fields is set. runAsNonRoot is
// carried verbatim here; the producer rule that may lower it to false when a
// container opts out is applied over the whole box by resolveRunAsNonRoot.
func toPodSecurityContext(sc *corev1.PodSecurityContext) *runtimev1.PodSecurityContext {
	if sc == nil || (sc.FSGroup == nil && sc.RunAsUser == nil && sc.RunAsGroup == nil && sc.RunAsNonRoot == nil) {
		return nil
	}
	return &runtimev1.PodSecurityContext{
		FsGroup:      derefInt64(sc.FSGroup),
		RunAsUser:    derefInt64(sc.RunAsUser),
		RunAsGroup:   derefInt64(sc.RunAsGroup),
		RunAsNonRoot: derefBool(sc.RunAsNonRoot),
	}
}

// toLocalRefs maps corev1 imagePullSecret references. runtimed confines the
// resolved credential to the pull client (it never reaches the pod dir); the
// proto carries only the name.
func toLocalRefs(refs []corev1.LocalObjectReference) []*runtimev1.LocalObjectReference {
	if len(refs) == 0 {
		return nil
	}
	out := make([]*runtimev1.LocalObjectReference, 0, len(refs))
	for i := range refs {
		out = append(out, &runtimev1.LocalObjectReference{Name: refs[i].Name})
	}
	return out
}

// toVolumes maps the modeled corev1 volume subset (configMap, secret, emptyDir,
// downwardAPI, projected, persistentVolumeClaim; image and the expose.k3sm.io csi
// driver when mounted; hostPath when mounted on a native pod). A volume with an
// unmodeled source is refused when a container mounts it and skipped when none
// does (unmodeledVolume). A mounted image volume off the cluster registry is
// refused (checkImageVolumeRegistry); an unmounted one is skipped, unmodeled.
func toVolumes(pod *corev1.Pod, clusterRegistry string) ([]*runtimev1.Volume, error) {
	vols := pod.Spec.Volumes
	if len(vols) == 0 {
		return nil, nil
	}
	mounted := mountedVolumes(pod)
	native := pod.Spec.RuntimeClassName == nil || *pod.Spec.RuntimeClassName == ""
	out := make([]*runtimev1.Volume, 0, len(vols))
	for i := range vols {
		v, err := toVolume(&vols[i], mounted[vols[i].Name], native, clusterRegistry)
		if err != nil {
			return nil, err
		}
		if v != nil {
			out = append(out, v)
		}
	}
	return out, nil
}

// toVolume maps one corev1.Volume's modeled source. An unmodeled source is a
// *volumeRefusal when mounted, and nil when not.
//
// An image volume is mapped only when mounted. Unmounted, it is skipped rather
// than fetched or refused: a pod that runs today with one it never uses must
// not be refused, nor torn down by a startup re-attach, and nothing reads it.
//
// A mounted hostPath on a native pod is carried as shape; authorizeHostShares decides it.
func toVolume(v *corev1.Volume, mounted, native bool, clusterRegistry string) (*runtimev1.Volume, error) {
	rv := &runtimev1.Volume{Name: v.Name}
	switch {
	case v.ConfigMap != nil:
		rv.ConfigMap = toConfigMapVolumeSource(v.ConfigMap)
	case v.Secret != nil:
		rv.Secret = toSecretVolumeSource(v.Secret)
	case v.EmptyDir != nil:
		rv.EmptyDir = toEmptyDirVolumeSource(v.EmptyDir)
	case v.DownwardAPI != nil:
		rv.DownwardApi = toDownwardAPIVolumeSource(v.DownwardAPI)
	case v.Projected != nil:
		rv.Projected = toProjectedVolumeSource(v.Projected)
	case v.PersistentVolumeClaim != nil:
		rv.PersistentVolumeClaim = toPersistentVolumeClaimVolumeSource(v.PersistentVolumeClaim)
	case v.Image != nil && mounted:
		if err := checkImageVolumeRegistry(v, clusterRegistry); err != nil {
			return nil, err
		}
		rv.Image = toImageVolumeSource(v.Image)
	case v.HostPath != nil && mounted && native:
		rv.HostPath = toHostPathSource(v.HostPath)
	case v.CSI != nil && v.CSI.Driver == ExposeDriver && mounted:
		return toExposeVolume(v, native)
	case mounted:
		return nil, unmodeledVolume(v)
	default:
		return nil, nil
	}
	return rv, nil
}

// toImageVolumeSource maps a pod image volume (an OCI artifact mounted
// read-only). paths stays empty: the provider never asks the runtime for a
// subset of the artifact.
func toImageVolumeSource(src *corev1.ImageVolumeSource) *runtimev1.ImageVolumeSource {
	return &runtimev1.ImageVolumeSource{
		Reference:  src.Reference,
		PullPolicy: toImagePullPolicy(src.PullPolicy),
	}
}

// toPersistentVolumeClaimVolumeSource maps the durable PVC source. Only the
// claim reference crosses the wire: runtimed derives the bound directory from
// (namespace, claim_name) through the shared storage contract, so the provider must
// NOT resolve a path here.
//
// Dropping this case is not a benign omission. A mounted unmodeled source is
// refused (unmodeledVolume); before that it was silently skipped, and a container
// that mounted it failed downstream with "volume_mount %q references undefined
// volume", naming the MOUNT, never the missing source. That is what made every
// StatefulSet with a volumeClaimTemplate unschedulable while the PVC itself bound
// correctly.
func toPersistentVolumeClaimVolumeSource(src *corev1.PersistentVolumeClaimVolumeSource) *runtimev1.PersistentVolumeClaimVolumeSource {
	return &runtimev1.PersistentVolumeClaimVolumeSource{
		ClaimName: src.ClaimName,
		ReadOnly:  src.ReadOnly,
	}
}

func toConfigMapVolumeSource(src *corev1.ConfigMapVolumeSource) *runtimev1.ConfigMapVolumeSource {
	return &runtimev1.ConfigMapVolumeSource{
		Name:        src.Name,
		Items:       toKeyToPaths(src.Items),
		DefaultMode: derefInt32(src.DefaultMode),
		Optional:    derefBool(src.Optional),
	}
}

func toSecretVolumeSource(src *corev1.SecretVolumeSource) *runtimev1.SecretVolumeSource {
	return &runtimev1.SecretVolumeSource{
		SecretName:  src.SecretName,
		Items:       toKeyToPaths(src.Items),
		DefaultMode: derefInt32(src.DefaultMode),
		Optional:    derefBool(src.Optional),
	}
}

func toEmptyDirVolumeSource(src *corev1.EmptyDirVolumeSource) *runtimev1.EmptyDirVolumeSource {
	out := &runtimev1.EmptyDirVolumeSource{Medium: string(src.Medium)}
	if src.SizeLimit != nil {
		out.SizeLimit = src.SizeLimit.String()
	}
	return out
}

func toDownwardAPIVolumeSource(src *corev1.DownwardAPIVolumeSource) *runtimev1.DownwardAPIVolumeSource {
	return &runtimev1.DownwardAPIVolumeSource{
		Items:       toDownwardAPIFiles(src.Items),
		DefaultMode: derefInt32(src.DefaultMode),
	}
}

// toDownwardAPIFiles maps downward-API file projections (subset: fieldRef
// only — resourceFieldRef is not modeled, those files are skipped).
func toDownwardAPIFiles(items []corev1.DownwardAPIVolumeFile) []*runtimev1.DownwardAPIVolumeFile {
	if len(items) == 0 {
		return nil
	}
	out := make([]*runtimev1.DownwardAPIVolumeFile, 0, len(items))
	for i := range items {
		it := &items[i]
		if it.FieldRef == nil {
			continue
		}
		out = append(out, &runtimev1.DownwardAPIVolumeFile{
			Path:     it.Path,
			FieldRef: &runtimev1.ObjectFieldSelector{ApiVersion: it.FieldRef.APIVersion, FieldPath: it.FieldRef.FieldPath},
			Mode:     derefInt32(it.Mode),
		})
	}
	return out
}

func toProjectedVolumeSource(src *corev1.ProjectedVolumeSource) *runtimev1.ProjectedVolumeSource {
	out := &runtimev1.ProjectedVolumeSource{DefaultMode: derefInt32(src.DefaultMode)}
	for i := range src.Sources {
		if p := toVolumeProjection(&src.Sources[i]); p != nil {
			out.Sources = append(out.Sources, p)
		}
	}
	return out
}

// toVolumeProjection maps one projection (subset: configMap / secret /
// downwardAPI / serviceAccountToken), or nil if none is modeled.
func toVolumeProjection(p *corev1.VolumeProjection) *runtimev1.VolumeProjection {
	out := &runtimev1.VolumeProjection{}
	switch {
	case p.ConfigMap != nil:
		out.ConfigMap = &runtimev1.ConfigMapProjection{Name: p.ConfigMap.Name, Items: toKeyToPaths(p.ConfigMap.Items), Optional: derefBool(p.ConfigMap.Optional)}
	case p.Secret != nil:
		out.Secret = &runtimev1.SecretProjection{Name: p.Secret.Name, Items: toKeyToPaths(p.Secret.Items), Optional: derefBool(p.Secret.Optional)}
	case p.DownwardAPI != nil:
		out.DownwardApi = &runtimev1.DownwardAPIProjection{Items: toDownwardAPIFiles(p.DownwardAPI.Items)}
	case p.ServiceAccountToken != nil:
		out.ServiceAccountToken = &runtimev1.ServiceAccountTokenProjection{
			Audience:          p.ServiceAccountToken.Audience,
			ExpirationSeconds: derefInt64(p.ServiceAccountToken.ExpirationSeconds),
			Path:              p.ServiceAccountToken.Path,
		}
	default:
		// Unreachable for an admitted pod: preflightProjectedSources refuses every unmodeled source.
		return nil
	}
	return out
}

func toKeyToPaths(items []corev1.KeyToPath) []*runtimev1.KeyToPath {
	if len(items) == 0 {
		return nil
	}
	out := make([]*runtimev1.KeyToPath, 0, len(items))
	for i := range items {
		out = append(out, &runtimev1.KeyToPath{Key: items[i].Key, Path: items[i].Path, Mode: derefInt32(items[i].Mode)})
	}
	return out
}

func derefBool(p *bool) bool {
	return p != nil && *p
}

func derefInt32(p *int32) int32 {
	if p == nil {
		return 0
	}
	return *p
}

func derefInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
