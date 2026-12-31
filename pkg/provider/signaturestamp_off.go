//go:build !k3sm_flag_namespace_bounds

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
)

// signatureStampNodeLabels returns no label in this build.
func signatureStampNodeLabels() map[string]string { return nil }

// applySignatureStamp does nothing in this build: a pod that asks for signed start programs
// runs as any other.
func applySignatureStamp(*corev1.Pod, *runtimev1.PodBox) error { return nil }

// stampedEphemeralRefusal refuses nothing in this build.
func stampedEphemeralRefusal(*corev1.Pod, *corev1.EphemeralContainer) string { return "" }

// stampedBackend returns backend in this build.
func stampedBackend(_ *runtimev1.PodBox, backend runtimev1.SandboxBackend) runtimev1.SandboxBackend {
	return backend
}

// refuseSignatureStamp refuses nothing in this build.
func refuseSignatureStamp(*corev1.Pod) error { return nil }
