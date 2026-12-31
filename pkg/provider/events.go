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
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/tools/reference"

	mlxv1alpha1 "k3sm.io/apis/mlx/v1alpha1"
	netv1 "k3sm.io/apis/net/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/darwin-net/pkg/dns"
	"k3sm.io/k3sm/pkg/runtimeclass"
)

// Pod lifecycle Event reasons. They match the kubelet's UpperCamelCase reason
// vocabulary so `kubectl describe pod` reads identically to upstream and event
// consumers keying off the reason behave the same. Shared (unexported) here so the
// HostProcess and runtimed paths record the identical reasons and messages.
//
// SCOPE: BackOff is emitted on the RUNTIMED path ONLY (the exit-driven
// re-exec + CrashLoopBackOff loop lives there). The HostProcess provider has
// no live restart/backoff loop (reap never re-execs, UpdatePod is a no-op), so
// emitting it there would fabricate a control-loop state that does not exist.
const (
	reasonPulling = "Pulling" // the image is being resolved for a start attempt
	reasonPulled  = "Pulled"  // image (or host binary) resolved for the container
	reasonCreated = "Created" // container object created, before process start
	reasonStarted = "Started" // container process started successfully
	// reasonKilling is recorded when a container process is being stopped: by
	// DeletePod (on the runtimed path one per container last observed running, on
	// the HostProcess path one per container it started), on the runtimed
	// path before a live container is killed and re-exec'd (a committed liveness
	// failure, a failed postStart hook under a restarting policy), and after a
	// container whose postStart hook failed under a non-restarting policy was
	// stopped (msgKillingPostStart).
	reasonKilling = "Killing"
	reasonFailed  = "Failed"  // container process failed to start
	reasonBackOff = "BackOff" // a container re-exec (CrashLoopBackOff) or an image pull is throttled by its back-off
	// reasonInspectFailed is recorded when a container's image reference cannot
	// be parsed at all — upstream's InspectFailed, the event that pairs with the
	// InvalidImageName waiting reason.
	reasonInspectFailed = "InspectFailed"
	// reasonFailedPostStartHook is recorded when a container's postStart hook
	// returns an error — upstream's `FailedPostStartHook`, the event that makes a
	// hook failure visible in `kubectl describe pod` before the container is
	// killed per its restart policy.
	reasonFailedPostStartHook = "FailedPostStartHook"
	// reasonFailedImagePlatform is recorded when a pod's k3sm.io/image-platform
	// annotation names a platform this node's capabilities cannot serve, so the
	// pod is refused BEFORE the CreatePod RPC (preflightImagePlatform).
	//
	// It is the ONE reason in this block with NO upstream analogue, deliberately:
	// upstream has no node-capability-scoped platform annotation, so there is no
	// kubelet reason to mirror and inventing a near-miss (`Failed`, `ErrImagePull`)
	// would tell a consumer the pod failed at a stage it never reached. The name
	// keeps the UpperCamelCase shape the rest of the vocabulary uses.
	reasonFailedImagePlatform = "FailedImagePlatform"
	// reasonFailedEmptyDirMedium is recorded when a pod on the NATIVE runtime
	// declares an emptyDir with a non-empty medium, so the pod is refused BEFORE
	// the CreatePod RPC (preflightEmptyDirMedium).
	//
	// Like FailedImagePlatform it has no upstream analogue: a kubelet with a
	// medium it cannot serve is not a state upstream models, so there is no reason
	// to mirror, and borrowing `Failed` would place the failure at container start,
	// a stage this pod never reaches.
	reasonFailedEmptyDirMedium = "FailedEmptyDirMedium"
	// reasonFailedProjectedSource is recorded when a pod's projected volume names
	// a source this node cannot materialize (clusterTrustBundle, podCertificate,
	// or any source the translation does not model), so the pod is refused BEFORE
	// the CreatePod RPC (preflightProjectedSources).
	//
	// No upstream analogue, as for FailedEmptyDirMedium: a kubelet that cannot
	// serve a projected source is not a state upstream models.
	reasonFailedProjectedSource = "FailedProjectedSource"
	// reasonFailedVolumeSource is recorded when a container mounts a volume
	// whose source the translation does not model (nfs, a generic ephemeral
	// volume, a hostPath on a vm pod, ...), so the pod is refused BEFORE the
	// CreatePod RPC (toVolume). No upstream analogue, as for FailedEmptyDirMedium.
	reasonFailedVolumeSource = "FailedVolumeSource"
	// reasonArtifactPullRefused is recorded when a mounted image volume's reference
	// does not name the cluster registry, or this node maps none, so the pod is
	// refused BEFORE the CreatePod RPC and nothing is fetched (toVolume). It is
	// one of the stable artifact reasons, shared with the runtime's own refusal:
	// runtimed's CreatePod error for an image volume begins with this text, and
	// a pod parked on its foreign-registry refusal reports it as its waiting
	// reason too (artifactWaitingReason).
	reasonArtifactPullRefused = "ArtifactPullRefused"
	// reasonFailedCreatePodSandBox is recorded when a vm pod is refused BEFORE
	// the CreatePod RPC because its kernel hostname cannot be derived from the
	// spec (podHostname): an invalid hostnameOverride, hostname or subdomain, or
	// a setHostnameAsFQDN name over 64 characters. It is the kubelet's own reason
	// for a sandbox it could not configure, so `kubectl describe pod` reads as
	// upstream does.
	reasonFailedCreatePodSandBox = "FailedCreatePodSandBox"
	// reasonFailedGPUFit is recorded when a pod requesting the GPU extended
	// resource does not fit in this node's GPU memory, or in its GPU slots counted
	// over both resource names, beside the GPU pods already admitted, so the pod is
	// refused BEFORE the CreatePod RPC.
	//
	// Like FailedImagePlatform it has no upstream analogue: the GPU slot count is a
	// memory-derived co-tenancy budget, not a device count, so there is no kubelet
	// reason to mirror, and `OutOfmlx.k3sm.io/gpu` (the scheduler's own out-of-resource
	// reason) would be a lie — the slot was available, the memory beside it was not.
	reasonFailedGPUFit = "FailedGPUFit"
	// reasonDNSConfigPartial is recorded when a dnsPolicy None pod lists IPv6
	// nameservers beside IPv4 ones and the in-pod resolver, which serves IPv4
	// nameservers only, runs it on the IPv4 subset (warnDNSConfigPartial). The pod
	// is NOT refused; an all-IPv6 None pod is, as a CreateContainerConfigError.
	//
	// No upstream analogue: a kubelet writes every nameserver into resolv.conf.
	reasonDNSConfigPartial = "DNSConfigPartial"
	// reasonDNSConfigForming is recorded when a dnsPolicy None pod's dnsConfig is
	// altered to fit (warnDNSConfigForming): nameservers or search domains beyond
	// the cap dropped, or ndots 0 applied as 1. It is the kubelet's own reason for
	// a DNS config it altered.
	reasonDNSConfigForming = "DNSConfigForming"
	// reasonXcodeToolchainUngranted is recorded when a pod carries the
	// k3sm.io/xcode-toolchain annotation but this node's developer-directory
	// selection yields no grant — the node has none, or the one it has is not a
	// directory the profile generator accepts.
	//
	// Like FailedImagePlatform it has no upstream analogue, and unlike it the pod
	// is NOT refused: the annotation is a request, and a node that cannot honour
	// it still runs the pod. The Event exists because that outcome is otherwise
	// invisible — the pod reports healthy and builds against whatever toolchain it
	// finds, while the only other trace is a node-daemon line written at startup,
	// possibly days before this pod was scheduled.
	reasonXcodeToolchainUngranted = "XcodeToolchainUngranted"
	// reasonXcodebuildCopyUnavailable is recorded when a pod's toolchain grant
	// took effect but one of the node's re-signed Xcode tool copies (xcodebuild,
	// xcrun, actool, ibtool, ibtoold) is missing, stale after an update, or was
	// never made (warnXcodebuildCopyUnavailable).
	// No upstream analogue; the pod is NOT refused, because clang, swiftc and
	// swift build do not need the copy, but an xcodebuild run in it would not
	// finish, and nothing else on the pod says why.
	reasonXcodebuildCopyUnavailable = "XcodebuildCopyUnavailable"
	// reasonShimInactive is recorded when runtimed reports, through the
	// k3sm.io/shim-inactive pod condition, that a container's main process was
	// exec'd as a restricted binary (a platform binary, CS_RESTRICT, or the
	// hardened runtime). dyld drops DYLD_INSERT_LIBRARIES for such a process, so
	// neither the DNS shim nor the path-rebase shim loads in it: single-label
	// names and per-namespace DNS precedence stop working, and so does the
	// bind/connect source discipline. FQDNs and name.ns.svc still resolve
	// through the node resolver entry.
	//
	// The verdict is the kernel's (csops on the fresh pid, read by runtimed),
	// not a guess from the pod's argv: a /bin/sh entrypoint that runs through the
	// node's re-signed shell keeps the shim and gets no Event, and a restricted
	// binary under any path gets one. Recorded once per pod per reason
	// (observeShimInactive). Like XcodeToolchainUngranted it has no upstream
	// analogue and the pod is NOT refused.
	reasonShimInactive = "ShimInactive"
	// reasonProjectedVolumeRefreshFailed is recorded when the periodic
	// projected-volume refresh (projectedrefresh.go) could not re-render a
	// configMap / secret / downwardAPI / projected volume of a running pod, for
	// example because its ConfigMap was deleted. The volume keeps its previous
	// contents and the pod keeps running. Recorded once per volume per failure
	// class; the kubelet reports the same condition as a FailedMount Event.
	reasonProjectedVolumeRefreshFailed = "ProjectedVolumeRefreshFailed"
	// reasonProjectedVolumeRefreshWarning is recorded when a projected-volume
	// refresh made the new contents live but the cleanup after the swap failed
	// (linking a new key, removing the previous generation, pruning a dropped
	// key). The pod reads the new data; a stale generation or key may be left
	// on disk. Recorded once per volume per failure class.
	reasonProjectedVolumeRefreshWarning = "ProjectedVolumeRefreshWarning"

	// reasonPodReattached (Warning) marks a pod whose running processes the node
	// re-attached after its daemon restarted, instead of creating the pod again
	// (runtimed_attach.go). It is recorded once, at the attach. Each container
	// runs under a resident shim that holds its pipes and reaps it, the
	// containerd-shim shape, so output, exit status and exec survive the
	// restart; what the restart still costs is the CPU carried from earlier
	// instances, and a container whose shim died loses its exit status and
	// exec.
	reasonPodReattached = "PodReattached"
	// reasonPodStopIncomplete (Warning) marks a pod whose stop, a delete's, an
	// eviction's or a deadline's, ended with a process or the guest of the pod
	// possibly still running (stopRuntimePod). It is recorded once per pod, with
	// msgStopSurvivorsOnNode. It has no upstream analogue: a kubelet retries the stop
	// until nothing is left.
	reasonPodStopIncomplete = "PodStopIncomplete"
	// reasonImageEditNotApplied is recorded when spec.containers[].image changes
	// on a vm pod the runtime holds. The kubelet would restart the container on the
	// new image. Here the container stays on the old one: the runtime's UpdatePod
	// applies labels and annotations only, its RestartContainer re-spawns from the
	// same spec, and a guest's rootfs is shared to it once, at boot. The reason has
	// no upstream analogue, because upstream the edit always applies.
	reasonImageEditNotApplied = "ImageEditNotApplied"
	// reasonProbeTargetRefused is recorded when a probe or an httpGet hook is
	// refused before it dials, because its target is a node-local address
	// (probeTargetGuard). Without it the pod's owner sees only a container that is
	// never ready or keeps restarting. The message is fixed and names no address or
	// port. Recorded once per container (recordTargetRefused). No upstream analogue:
	// the kubelet dials any host a probe names.
	reasonProbeTargetRefused = "ProbeTargetRefused"
)

// msgImageEditNotApplied is the reasonImageEditNotApplied message. running is
// what the runtime reports the container on, and edited is what the spec names.
func msgImageEditNotApplied(container, running, edited string) string {
	return fmt.Sprintf("Container %q stays on image %q: the spec now names %q, which a running vm pod "+
		"cannot apply in place. Recreate the pod to run the new image.", container, running, edited)
}

// msgPodReattached is the PodReattached Event message: what survived the node
// daemon's restart and what did not, in the terms an operator acts on.
const msgPodReattached = "the node daemon restarted and re-attached this pod's running processes through " +
	"each container's resident shim: output kept being logged while it was down, exit codes stay real and " +
	"exec works, and CPU accounting restarted from zero; a container whose shim died reports " +
	"ExitStatusUnknown (exit code -1) when it exits and refuses exec, and the pod carries the " +
	"k3sm.io/log-stream-lost condition"

// msgBackOffRestarting is the BackOff-event message for a container whose re-exec
// is being throttled by the CrashLoopBackOff schedule. It reproduces the
// kubelet's phrasing (and its "name_namespace(uid)" pod rendering) verbatim, so
// `kubectl describe pod` on a crash-looping k3sm pod reads identically to
// upstream and event consumers keying off the text behave the same.
func msgBackOffRestarting(container string, pod *corev1.Pod) string {
	return fmt.Sprintf("Back-off restarting failed container %s in pod %s_%s(%s)",
		container, pod.Name, pod.Namespace, pod.UID)
}

// msgFailedRestart is the Failed-event message for a container re-exec that
// runtimed did not perform. It is the kubelet's shape for a container that
// failed to start ("Error: " and the cause), naming the verb and the container,
// with the failure's text (runtimed's message, plus the remedy for a permanent
// refusal) as the cause.
func msgFailedRestart(container, cause string) string {
	return fmt.Sprintf("Error: restart container %s: %s", container, cause)
}

// msgFailedPullImage is the Failed-event message for an image that could not be
// pulled. Unlike msgFailedStart it DOES carry the error text, and the reason is
// the same one that lets msgFailedImagePlatform carry its own: this string is the
// kubelet's own pull message, and runtimed has already BOUNDED it (quoteBounded)
// before it reaches the waiting entry — the same text `kubectl describe pod`
// shows in status. Withholding it here would leave an operator with a Failed
// event that names no registry, no status code and no digest, while the same
// text sits one column away in the pod status.
func msgFailedPullImage(image, message string) string {
	return fmt.Sprintf("Failed to pull image %q: %s", image, message)
}

// msgBackOffPullingImage is the BackOff-event message (and the waiting message)
// for an image whose retry schedule is sleeping. Kubelet-verbatim, so
// `kubectl describe pod` reads identically to upstream.
func msgBackOffPullingImage(image string) string {
	return fmt.Sprintf("Back-off pulling image %q", image)
}

// msgImageNeverPull is the ErrImageNeverPull-event message for a container whose
// imagePullPolicy is Never and whose image is not in this node's store.
// Kubelet-verbatim.
func msgImageNeverPull(image string) string {
	return fmt.Sprintf("Container image %q is not present with pull policy of Never", image)
}

// msgInspectFailed is the InspectFailed-event message for a reference that does
// not parse. It carries runtimed's bounded parse error for the same reason
// msgFailedPullImage does: the text is the node's own, and the malformed
// reference is the entire actionable content.
//
// The phrasing is the kubelet's for THIS cause specifically: upstream reaches
// InspectFailed/InvalidImageName from applyDefaultImageTag, whose message is
// "Failed to apply default image tag %q: %v" (pkg/kubelet/images/image_manager.go).
// Its own "Failed to inspect image" text belongs to a different failure — an
// image the runtime holds but cannot describe — which is not a state k3sm can
// reach, so borrowing it would name the wrong stage for every pod that lands
// here.
func msgInspectFailed(image, message string) string {
	return fmt.Sprintf("Failed to apply default image tag %q: %s", image, message)
}

// msgContainerConfigError is the Failed-event message for a container whose run
// spec could not be built. Upstream's phrasing for this class is a bare
// "Error: <what went wrong>", which is what the CreateContainerConfigError
// waiting message carries too.
func msgContainerConfigError(message string) string {
	return "Error: " + message
}

// msgFailedPostStartHook is the FailedPostStartHook-event message. It carries NO
// handler output or error text: upstream withholds it deliberately ("do not record
// the message in the event so that secrets won't leak from the server") and Events
// flow to a namespace-readable sink here too — the concrete error stays in the node
// log. Upstream identifies the container through the Event's fieldPath; this
// provider's involved object is the Pod (see the reason block above), so the
// container name moves into the message.
func msgFailedPostStartHook(container string) string {
	return "PostStartHook failed for container " + container
}

// msgPullingImage is the Pulling-event message, recorded when the provider
// dispatches a start attempt for a container whose image must be resolved.
// Kubelet-verbatim.
//
// It is emitted per ATTEMPT, not per container-start: upstream records one
// Pulling per trip through its image manager, and a retry is another trip. A
// host-binary route (the native sentinel, an absolute path) gets none at all,
// because runtimed resolves it in place and never contacts a registry.
func msgPullingImage(image string) string {
	return fmt.Sprintf("Pulling image %q", image)
}

// msgPulledImage is the Pulled-event message for an image the runtime FETCHED,
// carrying the kubelet's two durations: the resolution step itself, and the
// wall time since the attempt was announced (upstream's "including waiting",
// which covers the queueing its serialized puller adds).
//
// Both are truncated to milliseconds, as upstream truncates, so the text is
// stable enough to read and to match. The image-size clause upstream appends is
// omitted rather than guessed: runtimed reports no size for a resolution, and a
// fabricated byte count on a diagnostic event is worse than a shorter sentence.
func msgPulledImage(image string, pull, total time.Duration) string {
	return fmt.Sprintf("Successfully pulled image %q in %v (%v including waiting)",
		image, pull.Truncate(time.Millisecond), total.Truncate(time.Millisecond))
}

// msgImageAlreadyPresent is the Pulled-event message for an image the runtime did
// NOT fetch. HostProcess treats the image reference as an already-present native
// binary path (there is no registry pull), and the runtimed path uses the same
// text when runtimed reports the image was already in the node's store — the
// kubelet's "already present on machine" phrasing rather than a fabricated
// "Successfully pulled … in Xs".
func msgImageAlreadyPresent(image string) string {
	return fmt.Sprintf("Container image %q already present on machine", image)
}

// msgCreatedContainer is the Created-event message. The container is named both
// here and in the Event's fieldPath (recordContainerEvent), as upstream does.
func msgCreatedContainer(name string) string { return "Created container " + name }

// msgStartedContainer is the Started-event message.
func msgStartedContainer(name string) string { return "Started container " + name }

// msgKillingLiveness is the Killing-event message for a container killed because
// its liveness probe failed. Kubelet-verbatim: computePodActions builds
// "Container %s failed liveness probe" and appends ", will be restarted" before
// handing it to killContainer, which records it as-is.
func msgKillingLiveness(name string) string {
	return fmt.Sprintf("Container %s failed liveness probe, will be restarted", name)
}

// msgKillingPostStart is the Killing-event message for a container stopped
// because its postStart hook failed. Kubelet-verbatim: upstream's killContainer
// is handed the message "FailedPostStartHook" for this cause and records it as-is.
const msgKillingPostStart = "FailedPostStartHook"

// msgStoppingContainer is the Killing-event message.
func msgStoppingContainer(name string) string { return "Stopping container " + name }

// msgFailedStart is the Failed-event message for a container whose process could
// not be started. It deliberately does NOT interpolate the raw start error: Events
// flow to a namespace-readable sink (often gated looser than pod spec/status), and
// a future wider error source could fold env/args into the string. The concrete
// error can name a path of the node, so only the node log has it.
func msgFailedStart(name string) string {
	return "Error: failed to start container " + name
}

// msgFailedImagePlatform is the FailedImagePlatform-event message. Unlike
// msgFailedStart it DOES carry its error: the error is
// imagePlatformUnservableError, authored entirely from the pod's own annotation
// and this node's advertised capability labels — no env, no args, no registry
// response — and naming the missing k3sm.io/* label is the entire point of
// emitting the Event. The platform tokens inside it are rendered through
// image.Platform.String(), the sanitising choke point.
func msgFailedImagePlatform(err error) string {
	return "Error: " + err.Error()
}

// msgFailedEmptyDirMedium is the FailedEmptyDirMedium-event message for a native
// pod whose emptyDir asks for a storage medium this runtime cannot provide.
//
// It DOES carry the volume name and the medium, for the same reason
// msgFailedImagePlatform carries its error: both values are the pod's own spec,
// not env, args, or a registry response, and an operator cannot find the offending
// volume among several without being told which one it is. The medium is bounded
// by the caller and rendered with %q, so a value that ever stops being one of the
// closed set upstream validates still prints as printable ASCII.
//
// Both ways out are stated, because the refusal is only actionable with them: drop
// the field and take a disk-backed directory, or move the pod to the runtime that
// has a real tmpfs.
func msgFailedEmptyDirMedium(volume, medium string) string {
	return fmt.Sprintf("Error: volume %q sets spec.volumes[].emptyDir.medium to %q, which the "+
		"default runtime cannot provide: its pods are native processes with no tmpfs, so the "+
		"directory would be disk-backed with no notice. Remove the medium field to take an "+
		"ordinary disk-backed directory, or schedule the pod with runtimeClassName: %s, whose "+
		"Linux guest honours medium: Memory as a tmpfs.",
		volume, medium, runtimeclass.Name)
}

// msgFailedPodHostname is the message for reasonFailedCreatePodSandBox when a
// vm pod's hostname cannot be derived. It keeps the kubelet's prefix and error
// text and names the spec field and the length of the offending value.
func msgFailedPodHostname(e *podHostnameError) string {
	return fmt.Sprintf("Failed to create pod sandbox: %s (%d characters): %v", e.field, e.length, e.err)
}

// msgDNSConfigPartial is the DNSConfigPartial-event message. cause is
// dns.ConfigToEnvChecked's dns.ErrNameserversDropped error, which names the
// dropped nameservers; they are the pod's own spec, so nothing beyond what the
// pod's reader can already see is disclosed.
func msgDNSConfigPartial(cause error) string {
	return "k3sm: dnsPolicy None uses only the IPv4 nameservers (the in-pod resolver serves IPv4 nameservers only): " + cause.Error()
}

// msgDNSNdotsZero is the DNSConfigForming message for an ndots:0 applied as 1.
const msgDNSNdotsZero = "k3sm: dnsPolicy None ndots 0 is applied as ndots 1 (the in-pod resolver cannot express ndots 0)"

// msgDNSNameserversCapped is the DNSConfigForming message for the nameservers
// beyond the cap, which are the pod's own spec.
func msgDNSNameserversCapped(dropped []string) string {
	return fmt.Sprintf("k3sm: dnsPolicy None nameserver limits were exceeded, so only the first %d are used; dropped: %s",
		netv1.MaxNameservers, strings.Join(dropped, " "))
}

// msgDNSSearchesCapped is the DNSConfigForming message for the search domains
// beyond the cap, which are the pod's own spec.
func msgDNSSearchesCapped(dropped []string) string {
	return fmt.Sprintf("k3sm: dnsPolicy None search line limits were exceeded, so only the first %d domains are used; dropped: %s",
		dns.MaxSearchDomains, strings.Join(dropped, " "))
}

// msgFailedProjectedSource is the FailedProjectedSource-event message for a pod
// whose projected volume names a source this node cannot materialize.
//
// It carries the volume name, which is the pod's own spec, and a FIXED kind token
// (clusterTrustBundle, podCertificate or unmodeled). It never carries a bundle
// name, a signer name or a selector: those are user strings, and naming the kind
// is enough to find the source inside the named volume.
func msgFailedProjectedSource(volume, kind string) string {
	return fmt.Sprintf("Error: projected volume %q has a source of kind %s, which this node "+
		"cannot provide: the file would be missing from the volume with no notice. Remove the source "+
		"from spec.volumes[].projected.sources, or deliver its content through a configMap or "+
		"secret source.", volume, kind)
}

// msgFailedVolumeSource is the FailedVolumeSource-event message for a pod
// that mounts a volume whose source this node does not model. It carries the
// volume name, the pod's own spec, and a fixed kind token; never a host path, a
// server or a driver name.
func msgFailedVolumeSource(volume, kind string) string {
	return fmt.Sprintf("Error: volume %q has a source of kind %s, which this node cannot provide, and a "+
		"container mounts it. Use a persistentVolumeClaim, or remove the volume and its mounts.", volume, kind)
}

// msgArtifactPullRefused is the ArtifactPullRefused-event message for a pod
// whose image volume does not name the cluster registry. It names the volume
// and the registry the node accepts, never the pod's reference.
func msgArtifactPullRefused(volume, clusterRegistry string) string {
	if clusterRegistry == "" {
		return fmt.Sprintf("Error: image volume %q cannot be served: this node maps no cluster registry.", volume)
	}
	return fmt.Sprintf("Error: image volume %q does not name the cluster registry. Push the artifact to "+
		"the cluster registry and reference it as %s/<repository>.", volume, clusterRegistry)
}

// msgFailedGPUFit is the FailedGPUFit-event message for a GPU pod refused for
// want of GPU memory beside the pods already admitted.
//
// It carries all THREE byte counts, in GiB, because no two of them are enough to
// act on: the ceiling alone does not say how much is spoken for, the admitted
// total alone does not say by how much this pod misses, and neither says which
// number the operator controls. And it states both ways out, for the same reason
// msgFailedEmptyDirMedium does: a refusal an operator cannot act on is barely
// better than the overcommit it replaces.
//
// The numbers are this node's own arithmetic over pod specs and runtimed's facts
// — no env, no args, no registry response — so there is nothing here to sanitise.
func msgFailedGPUFit(want, admitted, ceiling int64) string {
	return fmt.Sprintf("Error: this pod needs %s of GPU memory, but %s of the node's %s usable GPU memory "+
		"is already committed to admitted GPU pods, so it cannot be started without overcommitting the GPU. "+
		"Delete or shrink another pod requesting %s or %s, or lower this pod's memory limit to fit in what is left.",
		gpuFitGiB(want), gpuFitGiB(admitted), gpuFitGiB(ceiling), runtimev1.ResourceGPU, mlxv1alpha1.ResourceGPU)
}

// msgFailedGPUUnbounded is the FailedGPUFit-event message for a GPU pod that
// declares no enforceable memory limit on a node that knows its GPU ceiling.
//
// It shares the reason with msgFailedGPUFit because it is the same refusal from
// the operator's side (this pod will not start on this node for want of a GPU
// memory budget), but the text is a different one: naming the three byte counts
// would be misleading here, since the missing number is the pod's own. The way
// out is stated as the field to set, because that is the whole fix, and every
// MLXModel-rendered pod already carries it. gpu is the name the pod asked under.
func msgFailedGPUUnbounded(gpu corev1.ResourceName, ceiling int64) string {
	return fmt.Sprintf("Error: this pod requests %s but declares no memory limit on every container, so the node "+
		"cannot fit it against its %s of usable GPU memory and would be overcommitting the GPU by an amount "+
		"nothing can measure. Set spec.containers[].resources.limits.memory on every container.",
		gpu, gpuFitGiB(ceiling))
}

// msgFailedGPUSlots is the FailedGPUFit-event message for a pod refused by the cap
// over both resource names. It says why the scheduler bound a pod the node will not
// run, since the Pod reads as scheduled, and both ways out name both resources
// because the holder may be under either.
func msgFailedGPUSlots(want, held, slots int64) string {
	return fmt.Sprintf("Error: this pod needs %d GPU slot(s), but %d of the node's %d are already held by admitted pods. "+
		"The scheduler counts %s and %s separately and does not count a pod that sets spec.nodeName, so it can place "+
		"more pods on a node than it has slots. Delete another pod requesting %s or %s, or wait for one to finish.",
		want, held, slots, runtimev1.ResourceGPU, mlxv1alpha1.ResourceGPU, runtimev1.ResourceGPU, mlxv1alpha1.ResourceGPU)
}

// gpuFitGiB renders a byte count as the binary quantity a pod's memory limit is
// written in, so the message compares its three numbers in the notation the
// offending spec used rather than in raw bytes.
func gpuFitGiB(bytes int64) string {
	return resource.NewQuantity(bytes, resource.BinarySI).String()
}

// msgXcodeToolchainUngranted is the XcodeToolchainUngranted-event message for a
// pod that asked for the node's developer toolchain and got nothing.
// developerDir is what the node's `xcode-select -p` printed at daemon start, or
// empty when it printed nothing.
//
// It never carries that path: it is a path of the node, and the pod's owner reads
// the Event. warnXcodeToolchainUngranted logs it for the operator.
//
// The remediation line is stated once and identically in both branches, and it
// names the restart: the directory is read once, at daemon construction, so an
// `xcode-select --switch` alone changes nothing for a running node.
func msgXcodeToolchainUngranted(developerDir string) string {
	const remedy = "To grant the Xcode toolchain, run `sudo xcode-select -s " +
		"/Applications/Xcode.app/Contents/Developer` on this node and restart the k3sm node daemon — " +
		"the directory is read once, at daemon start."
	if developerDir == "" {
		return fmt.Sprintf("Pod requests %s, but this node has no developer directory selected, "+
			"so the annotation grants nothing here. %s",
			runtimev1.AnnotationXcodeToolchain, remedy)
	}
	return fmt.Sprintf("Pod requests %s, but this node's developer directory is not one the "+
		"toolchain grant accepts — it grants a full Xcode developer directory, and a Command Line "+
		"Tools root needs no grant because a pod already reads that tree. %s",
		runtimev1.AnnotationXcodeToolchain, remedy)
}

// msgXcodebuildCopyUnavailable is the XcodebuildCopyUnavailable-event message.
// problem is the public half of diagnoseXcodebuildCopy's verdict, which names no
// path of the node and quotes nothing from its manifest.
func msgXcodebuildCopyUnavailable(problem string) string {
	return "Pod has the Xcode toolchain, but an xcodebuild build cannot run in it: " + problem +
		". Run `sudo k3sm install` on this node (again after every Xcode update); " +
		"clang, swiftc and swift build are unaffected."
}

// containerEvent is a lifecycle Event about ONE container of a pod. The kubelet
// records these against the Pod with the container's fieldPath
// (spec.containers{name}), which is what `kubectl describe pod` prints in its
// From column and what tells two containers on one image apart: a Pulled
// message names the image, not the container, so without the fieldPath the
// recorder's correlator folds both containers' Pulled into one Event.
type containerEvent struct {
	container string
	podEvent
}

// containerLifecycleEvents are the kubelet's Events for one start of a
// container, in its order: Created, then Started when the process started or
// the Warning Failed when it did not. Both providers build them here, so the
// HostProcess and runtimed paths cannot drift in reason, type or message.
func containerLifecycleEvents(name string, started bool) []containerEvent {
	out := []containerEvent{{name, podEvent{corev1.EventTypeNormal, reasonCreated, msgCreatedContainer(name)}}}
	if started {
		return append(out, containerEvent{name, podEvent{corev1.EventTypeNormal, reasonStarted, msgStartedContainer(name)}})
	}
	return append(out, containerEvent{name, podEvent{corev1.EventTypeWarning, reasonFailed, msgFailedStart(name)}})
}

// pulledAlreadyPresentEvent is the kubelet's Pulled Event for a container whose
// image the node did not fetch for this start (a host binary): one per start
// attempt, as upstream's image manager records one per trip.
func pulledAlreadyPresentEvent(name, image string) containerEvent {
	return containerEvent{name, podEvent{corev1.EventTypeNormal, reasonPulled, msgImageAlreadyPresent(image)}}
}

// killingEvent is the kubelet's Normal Killing Event for a container the node is
// about to stop. An empty message is upstream's default, "Stopping container
// <name>"; a cause-specific stop (a failed liveness probe, a failed postStart
// hook) passes the message killContainer is handed for it.
func killingEvent(name, message string) containerEvent {
	if message == "" {
		message = msgStoppingContainer(name)
	}
	return containerEvent{name, podEvent{corev1.EventTypeNormal, reasonKilling, message}}
}

// containerFieldPath is the kubelet's fieldPath for a container of pod
// (kubecontainer.GenerateContainerRef): spec.containers{name},
// spec.initContainers{name} or spec.ephemeralContainers{name}. A name the spec
// does not declare gets "", and the Event is recorded against the Pod alone.
func containerFieldPath(pod *corev1.Pod, name string) string {
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			return "spec.containers{" + name + "}"
		}
	}
	for i := range pod.Spec.InitContainers {
		if pod.Spec.InitContainers[i].Name == name {
			return "spec.initContainers{" + name + "}"
		}
	}
	for i := range pod.Spec.EphemeralContainers {
		if pod.Spec.EphemeralContainers[i].Name == name {
			return "spec.ephemeralContainers{" + name + "}"
		}
	}
	return ""
}

// recordContainerEvent records e against pod with the container's fieldPath, the
// kubelet's recordContainerEvent. The involved object is the Pod's own reference
// (reference.GetPartialReference, as upstream builds it), so the Event is listed
// under the pod by involvedObject.uid exactly as a pod-level one is. It runs
// outside every provider lock, like every other Event here.
func recordContainerEvent(rec record.EventRecorder, pod *corev1.Pod, e containerEvent) {
	if fp := containerFieldPath(pod, e.container); fp != "" {
		if ref, err := reference.GetPartialReference(scheme.Scheme, pod, fp); err == nil {
			rec.Event(ref, e.eventtype, e.reason, e.message)
			return
		}
	}
	rec.Event(pod, e.eventtype, e.reason, e.message)
}

// EventSpacer is the node's record.EventRecorder: it hands every Event to
// the node's recorder at a clock reading later than the previous Event's.
//
// client-go names an Event "<object name>.<hex UnixNano of its timestamp>"
// (record.makeEvent), and the macOS wall clock advances in whole microseconds.
// Two Events for one pod recorded inside one microsecond, which is how a
// container's Created and Started arrive, therefore get the SAME name. The
// apiserver refuses the second Create as AlreadyExists, but the recorder's
// correlator has already filed that Event's key under the shared name, so the
// next occurrence of the dropped Event (the Started of a re-exec) is PATCHED
// onto the first: the apiserver ends up holding a Created Event carrying
// "Started container <name>", and no Started at all. The kubelet never meets
// this on Linux, where the clock has nanosecond steps.
//
// Serializing the provider's Events and waiting out the clock step between two
// of them makes every name distinct. The wait is at most one clock step (a
// microsecond on macOS, nothing on a nanosecond clock), and the inner recorder
// only queues the Event, so the lock is never held across an apiserver call.
type EventSpacer struct {
	inner record.EventRecorder
	*spacerClock
}

// spacerClock is the clock state every recorder of one node shares: the
// provider's and Virtual Kubelet's own pod-controller recorder are serialised
// against a single last-Event reading, so their Events can never share a name.
type spacerClock struct {
	// now is the clock the inner recorder stamps Events with (time.Now); a test
	// substitutes a coarse one.
	now func() time.Time

	mu   sync.Mutex
	last int64 // UnixNano read just after the previous Event was handed over
}

var _ record.EventRecorder = (*EventSpacer)(nil)

// NewEventSpacer returns the node's Event spacer over inner. Build it once per
// node: hand it to the providers (which adopt an EventSpacer as given rather
// than wrapping it again) and call Wrap for every other recorder of the node's
// Events, so all of them share one clock.
func NewEventSpacer(inner record.EventRecorder) *EventSpacer {
	return NewEventSpacerClock(inner, time.Now)
}

// NewEventSpacerClock is NewEventSpacer with the clock the inner recorder
// stamps Events with named, for a test that substitutes a coarse one.
func NewEventSpacerClock(inner record.EventRecorder, now func() time.Time) *EventSpacer {
	return &EventSpacer{inner: inner, spacerClock: &spacerClock{now: now}}
}

// Wrap returns a recorder over inner that shares this spacer's clock, so its
// Events are spaced against this spacer's own.
func (s *EventSpacer) Wrap(inner record.EventRecorder) record.EventRecorder {
	return &EventSpacer{inner: inner, spacerClock: s.spacerClock}
}

// newEventSpacer wraps inner for a provider. An inner that already is an
// EventSpacer is the node's shared one and is used as is.
func newEventSpacer(inner record.EventRecorder) record.EventRecorder {
	if s, ok := inner.(*EventSpacer); ok {
		return s
	}
	return NewEventSpacer(inner)
}

// spaced runs record once the clock reads past the previous Event's
// timestamp. last is read AFTER the inner recorder returns, so it is at or past
// the timestamp that recorder took; the next Event's timestamp is then strictly
// later.
func (s *EventSpacer) spaced(record func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.now().UnixNano() <= s.last {
		goruntime.Gosched()
	}
	record()
	s.last = s.now().UnixNano()
}

// Event implements record.EventRecorder.
func (s *EventSpacer) Event(obj runtime.Object, eventtype, reason, message string) {
	s.spaced(func() { s.inner.Event(obj, eventtype, reason, message) })
}

// Eventf implements record.EventRecorder.
func (s *EventSpacer) Eventf(obj runtime.Object, eventtype, reason, format string, args ...any) {
	s.spaced(func() { s.inner.Eventf(obj, eventtype, reason, format, args...) })
}

// AnnotatedEventf implements record.EventRecorder.
func (s *EventSpacer) AnnotatedEventf(obj runtime.Object, annotations map[string]string, eventtype, reason, format string, args ...any) {
	s.spaced(func() { s.inner.AnnotatedEventf(obj, annotations, eventtype, reason, format, args...) })
}

// nopRecorder is a no-op record.EventRecorder. NewHostProcess substitutes it when
// a caller passes a nil recorder so the hot pod path never nil-panics on an
// un-wired provider (e.g. an in-process test or a degraded bring-up).
type nopRecorder struct{}

func (nopRecorder) Event(runtime.Object, string, string, string)          {}
func (nopRecorder) Eventf(runtime.Object, string, string, string, ...any) {}
func (nopRecorder) AnnotatedEventf(runtime.Object, map[string]string, string, string, string, ...any) {
}

var _ record.EventRecorder = nopRecorder{}
