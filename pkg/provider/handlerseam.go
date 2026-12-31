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

// handlerSeam adjusts the translated request of a pod whose RuntimeClass names
// the handler it is registered under. toPodBox calls it once, after the rest of
// the translation; an error refuses the pod.
//
// A registered handler runs on the host-process backend: it resolves as a pod
// with no RuntimeClass does, for the request and for its volumes. A seam must
// not change box.SandboxProfile.Backend, because podSandboxBackend answers for
// the pod elsewhere in the provider without calling the seam.
type handlerSeam func(pod *corev1.Pod, box *runtimev1.PodBox) error

// handlerSeams holds the RuntimeClass handlers added beside the built-in table
// (runtimev1.DefaultHandlerConfig). None is registered. It is written only from
// an init function and is read without a lock. An entry under a built-in name is
// never consulted.
var handlerSeams = map[runtimev1.HandlerName]handlerSeam{}

// podHandler returns the pod's RuntimeClass handler name, "" when it names none.
func podHandler(pod *corev1.Pod) runtimev1.HandlerName {
	if pod.Spec.RuntimeClassName == nil {
		return ""
	}
	return runtimev1.HandlerName(*pod.Spec.RuntimeClassName)
}

// registeredSeam returns the seam registered for handler. The empty name and
// every built-in handler have none, whatever the registry holds.
func registeredSeam(handler runtimev1.HandlerName) (handlerSeam, bool) {
	if _, err := runtimev1.DefaultHandlerConfig().Backend(handler); err == nil {
		return nil, false
	}
	seam, ok := handlerSeams[handler]
	return seam, ok
}
