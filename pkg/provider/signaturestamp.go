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
	"k3sm.io/runtimed/pkg/image"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// signaturePolicyAnnotation is the Pod annotation that asks for a start program whose
// signature is not ad hoc. Admission sets it in a namespace that requires signatures; the
// node reads only the Pod, never the Namespace. pkg/policy declares the same key.
const signaturePolicyAnnotation = "k3sm.io/signature-policy"

// signaturePolicySigned is the one value signaturePolicyAnnotation may have.
const signaturePolicySigned = "signed"

// signatureCapableLabel and signatureCapableValue are the Node label that says this node
// enforces the stamp. Admission has every stamped pod select it, so the scheduler gives
// none to a node built without this feature. pkg/policy declares the same pair.
const (
	signatureCapableLabel = "k3sm.io/signature-policy-capable"
	signatureCapableValue = "true"
)

func init() {
	signatureStampHooks = signatureStampHookSet{
		nodeLabels:       signatureCapableLabels,
		apply:            requireSignedPrograms,
		ephemeralRefusal: refuseStampedEphemeral,
		backend:          pinStampedBackend,
		refuse:           refuseSignatureStamped,
	}
}

// signatureCapableLabels returns the Node labels of a node that enforces the stamp.
func signatureCapableLabels() map[string]string {
	return map[string]string{signatureCapableLabel: signatureCapableValue}
}

// msgEphemeralHostBinary is the waiting message of an ephemeral container with a host
// binary image on a stamped pod.
const msgEphemeralHostBinary = "the pod requires signed start programs: a host binary image is refused; re-run kubectl debug with a registry image"

// requireSignedPrograms raises box to SIGNATURE_POLICY_REQUIRE_SIGNED when pod carries the
// signature stamp, and leaves box alone when it does not. It refuses a stamped pod the
// policy would not cover: one with a RuntimeClass (a vm guest's programs are not checked),
// and one with a host binary image, which is not the image's own program. A stamp with any
// value but "signed" is refused too, so a typo never runs the pod unchecked. A host binary
// ephemeral container is refused on that container alone (refuseStampedEphemeral), and
// pinStampedBackend keeps the pod out of a vm guest.
//
// The policy covers the start program of each container. It is not a limit on what else
// runs in the pod. Not checked:
//   - an exec session or exec probe whose command is a bare name, a relative path, a path
//     on a volume, or a path the image lacks, which runs the host's file;
//   - a script that a signed interpreter runs;
//   - a child process, and a library a program loads.
//
// The stamp holds only on a node built with this feature: a node built without it ignores
// the stamp and runs the pod as any other. It does not carry signatureCapableLabel, so the
// scheduler gives it no stamped pod, but a client that may create pod bindings can still
// bind one to it.
// The node keeps no copy of the policy either.
// After a restart of the node it is read again from the pod's annotation, so only admission
// keeps the stamp from being removed, and a program already running is adopted unchecked.
//
// The errors are published to the pod's owner, so they name only the pod's own spec.
func requireSignedPrograms(pod *corev1.Pod, box *runtimev1.PodBox) error {
	stamp, ok := pod.Annotations[signaturePolicyAnnotation]
	if !ok {
		return nil
	}
	if stamp != signaturePolicySigned {
		return fmt.Errorf("annotation %s has an unknown value", signaturePolicyAnnotation)
	}
	box.SignaturePolicy = runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED
	if rc := pod.Spec.RuntimeClassName; rc != nil && *rc != "" {
		return fmt.Errorf("pod requires signed start programs: runtimeClassName %q is refused", *rc)
	}
	for _, cs := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
		for i := range cs {
			if hostBinaryReference(cs[i].Image) {
				return fmt.Errorf("pod requires signed start programs: container %s uses a host binary image", cs[i].Name)
			}
		}
	}
	return nil
}

// hostBinaryReference reports whether ref names no image to pull: it is empty, the native
// sentinel or a host path.
func hostBinaryReference(ref string) bool {
	return ref == "" || ref == runtimed.NativeImage || image.IsHostPathReference(ref)
}

// refuseStampedEphemeral returns why the node will not start ec on a stamped pod, or ""
// when the stamp does not refuse it.
func refuseStampedEphemeral(pod *corev1.Pod, ec *corev1.EphemeralContainer) string {
	if _, ok := pod.Annotations[signaturePolicyAnnotation]; ok && hostBinaryReference(ec.Image) {
		return msgEphemeralHostBinary
	}
	return ""
}

// pinStampedBackend returns the sandbox backend to ask the runtime for. A box that requires
// signatures is pinned to Seatbelt, which the runtime honours or refuses. The unspecified
// backend would let it fall back to a vm guest when Seatbelt is unavailable, and a guest's
// programs are not checked. Any other box keeps backend.
func pinStampedBackend(box *runtimev1.PodBox, backend runtimev1.SandboxBackend) runtimev1.SandboxBackend {
	if box.GetSignaturePolicy() == runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED {
		return runtimev1.SandboxBackend_SANDBOX_BACKEND_SEATBELT_INPROC
	}
	return backend
}

// errHostProcessSignatureStamp refuses a stamped pod on the hostprocess runtime.
var errHostProcessSignatureStamp = errors.New("the hostprocess runtime checks no signature and cannot run a pod that requires one")

// refuseSignatureStamped refuses a pod that carries the signature stamp, whatever its value,
// for a runtime that checks no signature.
func refuseSignatureStamped(pod *corev1.Pod) error {
	if _, ok := pod.Annotations[signaturePolicyAnnotation]; ok {
		return errHostProcessSignatureStamp
	}
	return nil
}
