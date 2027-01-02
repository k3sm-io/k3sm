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

package policy

import (
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// podJudge is a pod rule in Go, for a Pod as the apiserver stores it. signed is whether
// its namespace asks for signed start programs. reason is the text of the refusal when it
// depends on the Pod, and empty when it is the rule's static message.
//
// The CEL in namespacePodBounds is what the apiserver enforces. A judge repeats it for a
// reader that has no CEL evaluator, and TestNamespaceBoundsRefuseEachBound runs its Pods
// through both.
type podJudge func(pod *corev1.Pod, signed bool) (refused bool, reason string)

// PodBoundRefusal is one pod rule's refusal of a Pod.
type PodBoundRefusal struct {
	// Bound is the rule's stable id, such as "P1".
	Bound string
	// Reason is the message that admission gives for it.
	Reason string
}

// HasPodBounds reports whether a namespace with these labels is bounded. As in the
// policies' bindings, the label's value does not matter.
func HasPodBounds(namespaceLabels map[string]string) bool {
	_, ok := namespaceLabels[podBoundsLabel]
	return ok
}

// PodBoundRefusals returns every pod rule that would refuse pod if it were created now in
// a namespace with these labels, in the order of the rules. It returns none for a
// namespace that is not bounded. It covers the rules of the pod bounds policy, and no
// other policy.
func PodBoundRefusals(pod *corev1.Pod, namespaceLabels map[string]string) []PodBoundRefusal {
	if !HasPodBounds(namespaceLabels) {
		return nil
	}
	_, signed := namespaceLabels[requireSignatureLabel]
	var refusals []PodBoundRefusal
	for _, b := range namespacePodBounds() {
		refused, reason := b.judge(pod, signed)
		if !refused {
			continue
		}
		if reason == "" {
			reason = b.validation.Message
		}
		refusals = append(refusals, PodBoundRefusal{Bound: b.id, Reason: reason})
	}
	return refusals
}

func judgeHostPath(pod *corev1.Pod, _ bool) (bool, string) {
	if pod.Annotations[boundsStampAnnotation] == boundsStampVersion && pod.Spec.NodeSelector[boundsCapableLabel] == boundsCapableValue {
		return false, ""
	}
	return slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.HostPath != nil }), ""
}

func judgeHostPathType(pod *corev1.Pod, _ bool) (bool, string) {
	return slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool {
		return v.HostPath != nil && v.HostPath.Type != nil &&
			*v.HostPath.Type != corev1.HostPathUnset && *v.HostPath.Type != corev1.HostPathDirectory
	}), ""
}

func judgeVolumeSources(pod *corev1.Pod, _ bool) (bool, string) {
	for _, v := range pod.Spec.Volumes {
		if v.ConfigMap == nil && v.Secret == nil && v.EmptyDir == nil && v.DownwardAPI == nil && v.Projected == nil && v.PersistentVolumeClaim == nil && v.HostPath == nil {
			return true, fmt.Sprintf("this namespace has pod bounds: volume %s uses a source that is refused here", v.Name)
		}
	}
	return false, ""
}

func judgeHostNamespaces(pod *corev1.Pod, _ bool) (bool, string) {
	return pod.Spec.HostNetwork || pod.Spec.HostPID || pod.Spec.HostIPC, ""
}

func judgeHostPorts(pod *corev1.Pod, _ bool) (bool, string) {
	return slices.ContainsFunc(judgedContainers(pod), func(c judgedContainer) bool {
		return slices.ContainsFunc(c.ports, func(p corev1.ContainerPort) bool { return p.HostPort != 0 })
	}), ""
}

func judgeRuntimeClass(pod *corev1.Pod, signed bool) (bool, string) {
	class := ""
	if pod.Spec.RuntimeClassName != nil {
		class = *pod.Spec.RuntimeClassName
	}
	switch {
	case class == "", !signed && class == string(runtimev1.HandlerVM):
		return false, ""
	case signed:
		return true, "this namespace requires signed start programs: a RuntimeClass is refused"
	default:
		return true, fmt.Sprintf("this namespace has pod bounds: runtimeClassName %s is refused", class)
	}
}

func judgeTokenVolumes(pod *corev1.Pod, _ bool) (bool, string) {
	return slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool {
		return v.Projected != nil && slices.ContainsFunc(v.Projected.Sources, func(s corev1.VolumeProjection) bool {
			return s.ServiceAccountToken != nil
		})
	}), ""
}

func judgeAnnotations(pod *corev1.Pod, _ bool) (bool, string) {
	for _, key := range refusedAnnotationKeys() {
		if _, ok := pod.Annotations[key]; ok {
			return true, fmt.Sprintf("this namespace has pod bounds: annotation %s is refused", key)
		}
	}
	return false, ""
}

func judgePriorityClass(pod *corev1.Pod, _ bool) (bool, string) {
	return strings.HasPrefix(pod.Spec.PriorityClassName, "system-"), ""
}

func judgeImages(pod *corev1.Pod, signed bool) (bool, string) {
	return signed && slices.ContainsFunc(judgedContainers(pod), func(c judgedContainer) bool {
		return c.image == "" || c.image == vmPodFitNativeImage || strings.HasPrefix(c.image, "/")
	}), ""
}

// judgedContainer is what the judges read of a container of any kind.
type judgedContainer struct {
	image string
	ports []corev1.ContainerPort
}

// judgedContainers returns the containers, init containers and ephemeral containers of pod.
func judgedContainers(pod *corev1.Pod) []judgedContainer {
	var all []judgedContainer
	for _, c := range pod.Spec.Containers {
		all = append(all, judgedContainer{c.Image, c.Ports})
	}
	for _, c := range pod.Spec.InitContainers {
		all = append(all, judgedContainer{c.Image, c.Ports})
	}
	for _, c := range pod.Spec.EphemeralContainers {
		all = append(all, judgedContainer{c.Image, c.Ports})
	}
	return all
}
