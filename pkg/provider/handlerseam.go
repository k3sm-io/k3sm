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

// handlerSeam adjusts the translated request of a pod whose RuntimeClass names
// the handler it is registered under. toPodBox calls it once per translation,
// after the rest of the translation; an error refuses the pod.
//
// A seam must be deterministic for a given pod: a pod is translated again after
// it is created, on update and attach among others, and must get the same answer.
//
// A registered handler runs on the host-process backend: it resolves as a pod
// with no RuntimeClass does, for the request and for its volumes.
//
// A seam may set the fields of box.SandboxProfile that narrow what the pod may
// do, such as clearing AllowNetwork, AllowGpu or AllowInternetEgress. It must
// not set Backend, DataVolumePath or anything else that widens the profile, must
// not remove the profile, and leaves the rest of the box and the pod as they
// are. toPodBox refuses a pod whose seam removed the profile or changed its
// Backend, because podSandboxBackend answers for the pod elsewhere in the
// provider without calling the seam. The other rules are not checked.
//
// The text of a seam's error is shown to the pod owner, so it must carry no host
// path, no uid and no content of a file on the node.
type handlerSeam func(pod *corev1.Pod, box *runtimev1.PodBox) error

// errSeamChangedBackend refuses a pod whose seam broke the backend rule.
var errSeamChangedBackend = errors.New("the handler changed the sandbox backend")

// handlerSeams holds the RuntimeClass handlers added beside the built-in table
// (runtimev1.DefaultHandlerConfig). None is registered. It is written only
// through registerHandlerSeam and is read without a lock.
var handlerSeams = map[runtimev1.HandlerName]handlerSeam{}

// reservedHandler reports whether handler already has a meaning in k3sm, so no
// seam may take it: the empty name, every name the built-in table knows, and
// container-vm, a guest class the table does not map.
func reservedHandler(handler runtimev1.HandlerName) bool {
	if handler == runtimeClassContainerVM {
		return true
	}
	_, err := runtimev1.DefaultHandlerConfig().Backend(handler)
	return err == nil
}

// registerHandlerSeam registers seam under handler. It is called only from an
// init function. It refuses a reserved name, a nil seam and a second
// registration, and a refused handler stays unknown.
//
//lint:ignore U1000 the registration entry point has no caller until the first handler lands
func registerHandlerSeam(handler runtimev1.HandlerName, seam handlerSeam) error {
	if reservedHandler(handler) {
		return fmt.Errorf("register handler %q: the name is reserved", handler)
	}
	if seam == nil {
		return fmt.Errorf("register handler %q: nil seam", handler)
	}
	if _, ok := handlerSeams[handler]; ok {
		return fmt.Errorf("register handler %q: already registered", handler)
	}
	handlerSeams[handler] = seam
	return nil
}

// podHandler returns the pod's RuntimeClass handler name, "" when it names none.
func podHandler(pod *corev1.Pod) runtimev1.HandlerName {
	if pod.Spec.RuntimeClassName == nil {
		return ""
	}
	return runtimev1.HandlerName(*pod.Spec.RuntimeClassName)
}

// registeredSeam returns the seam registered for handler. A reserved name has
// none, whatever the registry holds.
func registeredSeam(handler runtimev1.HandlerName) (handlerSeam, bool) {
	if reservedHandler(handler) {
		return nil, false
	}
	seam, ok := handlerSeams[handler]
	return seam, ok
}

// podSandboxBackend resolves the pod's RuntimeClass (spec.runtimeClassName) to the
// SandboxBackend runtimed must confine it with, via the apis built-in
// handler→backend table (runtimev1.DefaultHandlerConfig). The empty/absent
// RuntimeClass resolves to SANDBOX_BACKEND_UNSPECIFIED (the host-process default
// that defers the rung choice to runtimed's host-OS-version-gated SelectBackend)
// and "vm" resolves to SANDBOX_BACKEND_VM. A handler registered in handlerSeams
// resolves as the empty one does. A non-empty handler with no mapping
// returns an error wrapping runtimev1.ErrUnknownHandler: k3sm fails closed (the
// pod's CreatePod is refused) rather than running a pod that requested stronger
// isolation on a weaker backend.
func podSandboxBackend(pod *corev1.Pod) (runtimev1.SandboxBackend, error) {
	handler := podHandler(pod)
	if _, ok := registeredSeam(handler); ok {
		return runtimev1.SandboxBackend_SANDBOX_BACKEND_UNSPECIFIED, nil
	}
	backend, err := runtimev1.DefaultHandlerConfig().Backend(handler)
	if err != nil {
		return runtimev1.SandboxBackend_SANDBOX_BACKEND_UNSPECIFIED,
			fmt.Errorf("resolve runtimeClassName %q: %w", handler, err)
	}
	return backend, nil
}

// applyHandlerSeam runs the seam registered for the pod's handler on the
// finished box and returns the box, unchanged when none is registered. A seam
// that fails, removes the sandbox profile or moves it off backend refuses the
// pod, and then no box is returned.
func applyHandlerSeam(pod *corev1.Pod, box *runtimev1.PodBox, backend runtimev1.SandboxBackend) (*runtimev1.PodBox, error) {
	handler := podHandler(pod)
	seam, ok := registeredSeam(handler)
	if !ok {
		return box, nil
	}
	if err := seam(pod, box); err != nil {
		return nil, fmt.Errorf("runtimeClassName %q: %w", handler, err)
	}
	if box.SandboxProfile == nil || box.SandboxProfile.Backend != backend {
		return nil, fmt.Errorf("runtimeClassName %q: %w", handler, errSeamChangedBackend)
	}
	return box, nil
}
