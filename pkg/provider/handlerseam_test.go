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
	"testing"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	netv1 "k3sm.io/apis/net/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestHandlerSeamEmpty pins the handler registry: empty in an ordinary build,
// every handler resolving as the built-in table says, and a registered one
// reaching translation once without being able to replace a built-in.
//
// Not parallel: it writes the package registry.
func TestHandlerSeamEmpty(t *testing.T) {
	if len(handlerSeams) != 0 {
		t.Fatalf("handlerSeams has %d entries, want none in an ordinary build", len(handlerSeams))
	}

	const added = "test-handler"
	newPod := func(handler string) *corev1.Pod {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web", UID: types.UID("uid-web")},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "c0", Image: "registry/web:latest"}},
			},
		}
		if handler != "" {
			pod.Spec.RuntimeClassName = &handler
		}
		return pod
	}
	translate := func(pod *corev1.Pod) (*runtimev1.PodBox, error) {
		return toPodBox(pod, "10.42.0.5", "10.42.0.5", "/var/lib/k3sm/pods/uid-web", "", "", netv1.DNSConfig{}, "", nil)
	}
	// hostPath is carried only for a native pod, so it shows the volume rule.
	hostPathVolumes := func(handler string) ([]*runtimev1.Volume, error) {
		pod := newPod(handler)
		pod.Spec.Volumes = []corev1.Volume{{
			Name:         "h",
			VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/opt/data"}},
		}}
		pod.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "h", MountPath: "/data"}}
		return toVolumes(pod, "")
	}

	for _, tc := range []struct {
		name        string
		handler     string
		wantBackend runtimev1.SandboxBackend
		wantErr     error
		wantNative  bool
	}{
		{name: "no class", wantBackend: runtimev1.SandboxBackend_SANDBOX_BACKEND_UNSPECIFIED, wantNative: true},
		{name: "vm", handler: string(runtimev1.HandlerVM), wantBackend: runtimev1.SandboxBackend_SANDBOX_BACKEND_VM},
		{name: "wasm", handler: string(runtimev1.HandlerWasm), wantBackend: runtimev1.SandboxBackend_SANDBOX_BACKEND_WASM},
		{name: "unknown", handler: added, wantErr: runtimev1.ErrUnknownHandler},
	} {
		t.Run(tc.name, func(t *testing.T) {
			box, err := translate(newPod(tc.handler))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("toPodBox error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil && box != nil {
				t.Error("a refused pod must have no box")
			}
			if got := box.GetSandboxProfile().GetBackend(); got != tc.wantBackend {
				t.Errorf("backend = %v, want %v", got, tc.wantBackend)
			}
			vols, err := hostPathVolumes(tc.handler)
			if native := err == nil && len(vols) == 1 && vols[0].GetHostPath() != nil; native != tc.wantNative {
				t.Errorf("hostPath carried = %v (err %v), want %v", native, err, tc.wantNative)
			}
		})
	}

	t.Cleanup(func() { clear(handlerSeams) })

	t.Run("registered", func(t *testing.T) {
		pod := newPod(added)
		calls := 0
		handlerSeams[added] = func(got *corev1.Pod, box *runtimev1.PodBox) error {
			calls++
			if got != pod {
				t.Error("seam got another pod")
			}
			if box.GetSandboxProfile() == nil {
				t.Error("seam got an unfinished box")
			}
			return nil
		}
		box, err := translate(pod)
		if err != nil {
			t.Fatalf("toPodBox: %v", err)
		}
		if calls != 1 {
			t.Errorf("seam calls = %d, want 1", calls)
		}
		plain, err := translate(newPod(""))
		if err != nil {
			t.Fatalf("toPodBox without a class: %v", err)
		}
		if !proto.Equal(box, plain) {
			t.Errorf("box = %v, want the classless box %v", box, plain)
		}
		vols, err := hostPathVolumes(added)
		if err != nil || len(vols) != 1 || vols[0].GetHostPath() == nil {
			t.Errorf("volumes = %v (err %v), want the native hostPath", vols, err)
		}
	})

	t.Run("refusal", func(t *testing.T) {
		refusal := errors.New("refused by the seam")
		handlerSeams[added] = func(*corev1.Pod, *runtimev1.PodBox) error { return refusal }
		box, err := translate(newPod(added))
		if !errors.Is(err, refusal) {
			t.Fatalf("toPodBox error = %v, want the seam's", err)
		}
		if box != nil {
			t.Error("a refused pod must have no box")
		}
	})

	t.Run("built-in names are not replaceable", func(t *testing.T) {
		for _, handler := range []runtimev1.HandlerName{"", runtimev1.HandlerVM, runtimev1.HandlerWasm} {
			handlerSeams[handler] = func(*corev1.Pod, *runtimev1.PodBox) error {
				t.Errorf("seam registered under %q was called", handler)
				return nil
			}
			want, err := runtimev1.DefaultHandlerConfig().Backend(handler)
			if err != nil {
				t.Fatalf("built-in %q: %v", handler, err)
			}
			box, err := translate(newPod(string(handler)))
			if err != nil {
				t.Fatalf("toPodBox %q: %v", handler, err)
			}
			if got := box.GetSandboxProfile().GetBackend(); got != want {
				t.Errorf("%q backend = %v, want %v", handler, got, want)
			}
		}
	})
}
