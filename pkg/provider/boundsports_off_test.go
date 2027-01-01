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
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestNoBoundsStampInThisBuild pins that a node built without the feature ignores the
// bounds stamp, even with bounded ports configured: the pod is translated as one without
// it, the node dials for it as for any other, and no label is advertised.
func TestNoBoundsStampInThisBuild(t *testing.T) {
	r := newRuntimedWith(newFakeRuntimeServer(), RuntimedConfig{
		NodeName: "n", NodeIP: "192.168.1.10",
		Root: t.TempDir(), PodLogsDir: t.TempDir(),
		DeniedLocalPorts:  []int{2379},
		BoundedLocalPorts: []int{10250},
	}, nil, nil)
	const key = "k3sm.io/pod-bounds"
	build := func(annotations map[string]string) *runtimev1.PodBox {
		t.Helper()
		pod := runtimedPod("default", "web")
		pod.Annotations = annotations
		box, err := r.buildBox(context.Background(), pod, "192.168.1.10")
		if err != nil {
			t.Fatalf("buildBox with annotations %v: %v", annotations, err)
		}
		return box
	}

	plain := build(nil)
	for _, value := range []string{"v1", "", "other"} {
		stamped := build(map[string]string{key: value})
		// The box carries every annotation of its pod; nothing else may differ.
		delete(stamped.Annotations, key)
		if !proto.Equal(stamped, plain) {
			t.Errorf("box of a pod stamped %q = %v, want the unstamped pod's %v", value, stamped, plain)
		}
	}
	if got := addedNodeLabels(t, NewVKProvider(r, "mac-0")); len(got) != 0 {
		t.Errorf("the provider added the node labels %v, want none", got)
	}
	stamped := runtimedPod("default", "web")
	stamped.Annotations = map[string]string{key: "v1"}
	if got := r.boundedPortsOf(stamped); len(got) != 0 {
		t.Errorf("boundedPortsOf a stamped pod = %v, want none", got)
	}
}
