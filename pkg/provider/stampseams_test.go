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
	"reflect"
	"testing"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/hostshare"
)

// wantBoundsStampHooks and wantSignatureStampHooks say whether this build fills the two
// hook sets. The test files under the flag's build tag set them from init functions.
var wantBoundsStampHooks, wantSignatureStampHooks bool

// TestStampHooks holds that a build without the flag has no stamp hook, and that a build
// with it has every one.
func TestStampHooks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hooks any
		want  bool
	}{
		{"bounds", boundsStampHooks, wantBoundsStampHooks},
		{"signature", signatureStampHooks, wantSignatureStampHooks},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hooks := reflect.ValueOf(tc.hooks)
			for i := range hooks.NumField() {
				if set := !hooks.Field(i).IsNil(); set != tc.want {
					t.Errorf("hook %s set = %t, want %t", hooks.Type().Field(i).Name, set, tc.want)
				}
			}
		})
	}
}

// clearStampHooks empties both hook sets until the test ends. The caller must not be
// parallel.
func clearStampHooks(t *testing.T) {
	t.Helper()
	bounds, signature := boundsStampHooks, signatureStampHooks
	t.Cleanup(func() { boundsStampHooks, signatureStampHooks = bounds, signature })
	boundsStampHooks, signatureStampHooks = boundsStampHookSet{}, signatureStampHookSet{}
}

// TestNoStampWithoutHooks pins that without the hooks a node with bounded ports advertises
// no label, so it is given no pod that needs one, and that nothing is stamped or refused.
func TestNoStampWithoutHooks(t *testing.T) {
	clearStampHooks(t)
	r := newRuntimedWith(newFakeRuntimeServer(), RuntimedConfig{
		NodeName: "n", NodeIP: "192.168.1.10",
		Root: t.TempDir(), PodLogsDir: t.TempDir(),
		DeniedLocalPorts:  []int{2379},
		BoundedLocalPorts: []int{10250},
	}, nil, nil)
	pod := runtimedPod("default", "web")

	if got := addedNodeLabels(t, NewVKProvider(r, "mac-0")); len(got) != 0 {
		t.Errorf("the provider added the node labels %v, want none", got)
	}
	sp := &runtimev1.SandboxProfile{DeniedLocalPorts: []uint32{2379}}
	before := proto.Clone(sp)
	if err := r.stampBoundedPortDenies(pod, sp); err != nil || !proto.Equal(sp, before) {
		t.Errorf("stampBoundedPortDenies = %v with the profile %v, want nil and %v", err, sp, before)
	}
	if got := r.boundedPortsOf(pod); got != nil {
		t.Errorf("boundedPortsOf = %v, want nil", got)
	}
	if err := refuseBoundsStamp(pod); err != nil {
		t.Errorf("refuseBoundsStamp = %v, want nil", err)
	}
	eff := hostshare.Effective{Entries: []hostshare.Entry{{Mode: hostshare.ModeReadWrite, Path: "/srv/code", Namespaces: []string{"default"}}}}
	if got, bounded := boundedShares(pod, eff); got != nil || bounded {
		t.Errorf("boundedShares = %v, %t, want nil and false", got, bounded)
	}
	box := &runtimev1.PodBox{}
	if err := applySignatureStamp(pod, box); err != nil || !proto.Equal(box, &runtimev1.PodBox{}) {
		t.Errorf("applySignatureStamp = %v with the box %v, want nil and an empty box", err, box)
	}
	if got := stampedEphemeralRefusal(pod, &corev1.EphemeralContainer{}); got != "" {
		t.Errorf("stampedEphemeralRefusal = %q, want none", got)
	}
	signed := &runtimev1.PodBox{SignaturePolicy: runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED}
	const backend = runtimev1.SandboxBackend_SANDBOX_BACKEND_UNSPECIFIED
	if got := stampedBackend(signed, backend); got != backend {
		t.Errorf("stampedBackend = %v, want %v", got, backend)
	}
	if err := refuseSignatureStamp(pod); err != nil {
		t.Errorf("refuseSignatureStamp = %v, want nil", err)
	}
}
