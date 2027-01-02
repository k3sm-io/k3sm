//go:build k3sm_flag_namespace_bounds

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
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// boundsStampAnnotation is the Pod annotation that says the pod's namespace has pod
// bounds. Admission sets it; the node reads only the Pod, never the Namespace.
// boundsStampValue is the one value it may have. pkg/policy declares the same pair.
const (
	boundsStampAnnotation = "k3sm.io/pod-bounds"
	boundsStampValue      = "v1"
)

// boundsCapableLabel and boundsCapableValue are the Node label that says this node
// enforces the bounds stamp. Admission has every stamped pod select it, so the scheduler
// gives none to a node built without this feature, nor to one built before it checked a
// stamped pod's host shares, whose value is "true". pkg/policy declares the same pair.
const (
	boundsCapableLabel = "k3sm.io/pod-bounds-capable"
	boundsCapableValue = "shares"
)

func init() {
	boundsStampHooks = boundsStampHookSet{
		nodeLabels: (*runtimedRuntime).boundsCapableLabels,
		denyPorts:  (*runtimedRuntime).denyStampedPorts,
		portsOf:    (*runtimedRuntime).stampedPodPorts,
		refuse:     refuseBoundsStamped,
		shares:     stampedPodShares,
	}
}

// boundsCapableLabels returns the Node labels of a node that enforces the bounds stamp.
// A node with no bounded port has nothing to enforce it with, so it gets none, and
// denyStampedPorts refuses a stamped pod there.
func (r *runtimedRuntime) boundsCapableLabels() map[string]string {
	if len(r.boundedLocalPorts) == 0 {
		return nil
	}
	return map[string]string{boundsCapableLabel: boundsCapableValue}
}

// denyStampedPorts adds the node's own control-plane ports to the ports sp denies
// when pod carries the bounds stamp, and leaves sp alone when it does not. A stamp with
// any other value is refused, and so is every stamped pod on a node with no bounded port,
// so a pod never runs without the bounds its stamp asks for. A nil profile has nothing to
// add to.
//
// The deny is by port number and is meant for every address this Mac holds; it was
// measured on loopback and on the LAN address only. A stamped pod therefore cannot
// connect to a Service or to another pod on this node that uses one of those numbers
// either; the connect fails with EPERM and no Event says so. The cluster API stays
// reachable at its Service address. What the node dials for the pod is held to the same
// ports by stampedPodPorts, so a stamped pod that itself listens on one of those numbers
// cannot be probed, hooked or port-forwarded there, even at its own address. Not covered:
//   - the same ports on another node;
//   - a connection the Service proxy makes, which runs outside the pod's sandbox.
//     Admission refuses a Service or an EndpointSlice that leads to one of the ports in a
//     namespace with bounds, but not in any other namespace, whose Services the pod can
//     dial too. An EndpointSlice stored before that policy, with its present ports, was in
//     force keeps its backends: one older than the namespace's bounds, than an upgrade,
//     than a start that could not provision the policy, or than a change of the ports;
//   - a connection the API server's own proxy makes to a pod or a node, for a client with
//     the right to use that proxy;
//   - a pod of the vm class, whose guest does not run under this profile;
//   - a pod created before its namespace had bounds, which carries no stamp;
//   - a pod bound to a node built without this feature, which ignores the stamp. The
//     scheduler gives such a node none. In a namespace with bounds only a holder of the
//     bind-bounded-pods verb can still do so; for a pod stamped by hand in a namespace
//     with no bounds, any client that may create pod bindings can.
//
// The errors are published to the pod's owner, so they name no port and nothing else of
// this node.
func (r *runtimedRuntime) denyStampedPorts(pod *corev1.Pod, sp *runtimev1.SandboxProfile) error {
	stamp, ok := pod.Annotations[boundsStampAnnotation]
	if !ok {
		return nil
	}
	if stamp != boundsStampValue {
		return fmt.Errorf("annotation %s has an unknown value", boundsStampAnnotation)
	}
	if len(r.boundedLocalPorts) == 0 {
		return errNoBoundedPorts
	}
	if sp == nil {
		return nil
	}
	sp.DeniedLocalPorts = unionLocalPortDenies(sp.GetDeniedLocalPorts(), r.boundedLocalPorts)
	return nil
}

// errNoBoundedPorts refuses a stamped pod on a node that was given no bounded port.
var errNoBoundedPorts = errors.New("this node cannot run a pod of a namespace with pod bounds")

// stampedPodPorts returns the ports the node may not dial for pod, in a probe, a lifecycle
// hook or a port-forward: the bounded ports when pod carries the bounds stamp, whatever its
// value, and none when it does not. The node dials outside the pod's sandbox, so the
// profile's own denies do not stop it.
func (r *runtimedRuntime) stampedPodPorts(pod *corev1.Pod) []uint32 {
	if _, ok := pod.Annotations[boundsStampAnnotation]; !ok {
		return nil
	}
	return r.boundedLocalPorts
}

// errHostProcessBoundsStamp refuses a stamped pod on the hostprocess runtime.
var errHostProcessBoundsStamp = errors.New("the hostprocess runtime applies no sandbox and cannot run a pod of a namespace with pod bounds")

// refuseBoundsStamped refuses a pod that carries the bounds stamp, whatever its value, for a
// runtime that applies no sandbox.
func refuseBoundsStamped(pod *corev1.Pod) error {
	if _, ok := pod.Annotations[boundsStampAnnotation]; ok {
		return errHostProcessBoundsStamp
	}
	return nil
}
