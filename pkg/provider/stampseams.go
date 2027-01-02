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
	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/hostshare"
)

// A build with a development flag enforces two stamps that admission puts on a Pod: one
// for a namespace with pod bounds, one for a pod that needs signed start programs. Each
// has a set of hooks, which a file under the flag's build tag fills from an init function.
// In every other build the sets are empty. A nil hook does nothing, so a stamped pod is
// then treated as any other.

// boundsStampHookSet holds what enforces the bounds stamp.
type boundsStampHookSet struct {
	nodeLabels func(*runtimedRuntime) map[string]string
	denyPorts  func(*runtimedRuntime, *corev1.Pod, *runtimev1.SandboxProfile) error
	portsOf    func(*runtimedRuntime, *corev1.Pod) []uint32
	refuse     func(*corev1.Pod) error
	shares     func(*corev1.Pod, hostshare.Effective) ([]hostshare.Entry, bool)
}

// signatureStampHookSet holds what enforces the signature stamp.
type signatureStampHookSet struct {
	nodeLabels       func() map[string]string
	apply            func(*corev1.Pod, *runtimev1.PodBox) error
	ephemeralRefusal func(*corev1.Pod, *corev1.EphemeralContainer) string
	backend          func(*runtimev1.PodBox, runtimev1.SandboxBackend) runtimev1.SandboxBackend
	refuse           func(*corev1.Pod) error
}

var (
	boundsStampHooks    boundsStampHookSet
	signatureStampHooks signatureStampHookSet
)

// boundsStampNodeLabels returns the Node labels that say this node enforces the bounds
// stamp, and none without the hook.
func (r *runtimedRuntime) boundsStampNodeLabels() map[string]string {
	if boundsStampHooks.nodeLabels == nil {
		return nil
	}
	return boundsStampHooks.nodeLabels(r)
}

// stampBoundedPortDenies adds the bounded ports to the ports sp denies when pod carries the
// bounds stamp. Without the hook every pod is denied the node-wide ports alone.
func (r *runtimedRuntime) stampBoundedPortDenies(pod *corev1.Pod, sp *runtimev1.SandboxProfile) error {
	if boundsStampHooks.denyPorts == nil {
		return nil
	}
	return boundsStampHooks.denyPorts(r, pod, sp)
}

// boundedPortsOf returns the further ports the node may not dial for pod, in a probe, a
// lifecycle hook or a port-forward, and none without the hook.
func (r *runtimedRuntime) boundedPortsOf(pod *corev1.Pod) []uint32 {
	if boundsStampHooks.portsOf == nil {
		return nil
	}
	return boundsStampHooks.portsOf(r, pod)
}

// refuseBoundsStamp refuses a pod that carries the bounds stamp, for a runtime that applies
// no sandbox. Without the hook it refuses nothing.
func refuseBoundsStamp(pod *corev1.Pod) error {
	if boundsStampHooks.refuse == nil {
		return nil
	}
	return boundsStampHooks.refuse(pod)
}

// boundedShares returns the shares of eff that a pod with the bounds stamp may use, and
// whether pod carries the stamp. Without the hook no pod does.
func boundedShares(pod *corev1.Pod, eff hostshare.Effective) ([]hostshare.Entry, bool) {
	if boundsStampHooks.shares == nil {
		return nil, false
	}
	return boundsStampHooks.shares(pod, eff)
}

// signatureStampNodeLabels returns the Node labels that say this node enforces the
// signature stamp, and none without the hook.
func signatureStampNodeLabels() map[string]string {
	if signatureStampHooks.nodeLabels == nil {
		return nil
	}
	return signatureStampHooks.nodeLabels()
}

// applySignatureStamp has box require signed start programs when pod carries the signature
// stamp, or refuses the pod. Without the hook it leaves box alone.
func applySignatureStamp(pod *corev1.Pod, box *runtimev1.PodBox) error {
	if signatureStampHooks.apply == nil {
		return nil
	}
	return signatureStampHooks.apply(pod, box)
}

// stampedEphemeralRefusal returns why the node will not start ec on a pod with the
// signature stamp, or "" when it will. Without the hook it is always "".
func stampedEphemeralRefusal(pod *corev1.Pod, ec *corev1.EphemeralContainer) string {
	if signatureStampHooks.ephemeralRefusal == nil {
		return ""
	}
	return signatureStampHooks.ephemeralRefusal(pod, ec)
}

// stampedBackend returns the sandbox backend to ask the runtime for, given the one the pod
// would get without a signature stamp. Without the hook that is backend itself.
func stampedBackend(box *runtimev1.PodBox, backend runtimev1.SandboxBackend) runtimev1.SandboxBackend {
	if signatureStampHooks.backend == nil {
		return backend
	}
	return signatureStampHooks.backend(box, backend)
}

// refuseSignatureStamp refuses a pod that carries the signature stamp, for a runtime that
// checks no signature. Without the hook it refuses nothing.
func refuseSignatureStamp(pod *corev1.Pod) error {
	if signatureStampHooks.refuse == nil {
		return nil
	}
	return signatureStampHooks.refuse(pod)
}
