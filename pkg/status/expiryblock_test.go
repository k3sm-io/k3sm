//go:build k3sm_flag_namespace_expiry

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

package status

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/nsexpiry"
)

// TestStatusReportsExpiryPolicyNotEnforced holds what a server's report says of the
// admission policy of namespace expiry, and when it says nothing.
func TestStatusReportsExpiryPolicyNotEnforced(t *testing.T) {
	t.Parallel()
	notFound := apierrors.NewNotFound(schema.GroupResource{Group: "admissionregistration.k8s.io"}, "")
	refused := apierrors.NewForbidden(schema.GroupResource{Group: "admissionregistration.k8s.io"}, "", errors.New("denied"))
	present := PolicyObjects{Policy: ObjectPresent, Binding: ObjectPresent}

	for _, tc := range []struct {
		name string
		edit func(*admissionregistrationv1.ValidatingAdmissionPolicy, *admissionregistrationv1.ValidatingAdmissionPolicyBinding)
		// fail is the error of a read, by path.
		fail map[string]error
		down bool // the apiserver does not answer
		// worker reports from a worker in place of a server.
		worker bool

		condition Enforcement // the block is absent when empty
		objects   PolicyObjects
		detail    string // is in the line
	}{
		{name: "present and equal", condition: Enforced, objects: present, detail: "as this k3sm provisions them"},
		{
			name: "the policy missing", fail: map[string]error{expiryPolicyPath: notFound},
			condition: NotEnforced, objects: PolicyObjects{Policy: ObjectMissing, Binding: ObjectPresent},
			detail: "policy missing · no namespace expires meanwhile; the server provisions",
		},
		{
			name: "the binding missing", fail: map[string]error{expiryBindingPath: notFound},
			condition: NotEnforced, objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectMissing},
			detail: "binding missing",
		},
		{
			name: "the failure policy is not Fail",
			edit: func(p *admissionregistrationv1.ValidatingAdmissionPolicy, _ *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
				ignore := admissionregistrationv1.Ignore
				p.Spec.FailurePolicy = &ignore
			},
			condition: NotEnforced, objects: PolicyObjects{Policy: ObjectAltered, Binding: ObjectPresent},
			detail: "policy altered · altered can also mean that another k3sm version stored the object, not only that someone edited it; no namespace expires meanwhile, unless the server has not restarted since k3sm was upgraded; the server provisions",
		},
		{
			name: "a binding that was edited and put back",
			edit: func(_ *admissionregistrationv1.ValidatingAdmissionPolicy, b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
				b.Generation = 3
			},
			condition: NotEnforced, objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectAltered},
			detail: "binding altered · altered can also mean",
		},
		{
			name: "a read refused", fail: map[string]error{expiryPolicyPath: refused},
			condition: EnforcementUnknown, objects: PolicyObjects{Policy: ObjectUnknown, Binding: ObjectPresent, Reason: UnreadForbidden},
			detail: "could not be checked (forbidden)",
		},
		{
			name: "one missing and the other refused", fail: map[string]error{expiryPolicyPath: notFound, expiryBindingPath: refused},
			condition: NotEnforced, objects: PolicyObjects{Policy: ObjectMissing, Binding: ObjectUnknown, Reason: UnreadForbidden},
			detail: "policy missing · the other object could not be checked (forbidden)",
		},
		{
			name: "the apiserver does not answer", down: true,
			condition: EnforcementUnknown, objects: PolicyObjects{Policy: ObjectUnknown, Binding: ObjectUnknown, Reason: UnreadUnavailable},
			detail: "could not be checked (unavailable)",
		},
		{name: "a worker", worker: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cs := context.Background(), fake.NewClientset()
			if err := nsexpiry.Provision(ctx, cs); err != nil {
				t.Fatal(err)
			}
			p, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, nsexpiry.PolicyName, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			b, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, nsexpiry.BindingName, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			// The apiserver sets the generation, and the fake does not.
			p.Generation, b.Generation = 1, 1
			if tc.edit != nil {
				tc.edit(p, b)
			}
			kube := healthyKube()
			if tc.down {
				kube = downKube()
			} else {
				kube.raw[expiryPolicyPath], kube.raw[expiryBindingPath] = []byte(marshal(t, p)), []byte(marshal(t, b))
				kube.rawErr = tc.fail
			}
			c := contractServer(t, "launchctl_netd_running.txt", "launchctl_netd_running.txt", kube, nil)
			if tc.worker {
				c = contractAgent(t, func(_ *testing.T, _ Paths, fsys fakeFS) fakeFS { return fsys })
				c.Kube, c.KubeErr = kube, nil
			}
			rep := c.Collect(ctx)
			screen := Render(rep, Style{})
			var got struct {
				Block *NamespaceExpiryPolicy `json:"namespaceExpiryPolicy"`
			}
			if err := json.Unmarshal([]byte(marshal(t, rep)), &got); err != nil {
				t.Fatal(err)
			}
			if tc.condition == "" {
				if got.Block != nil || strings.Contains(screen, rowExpiryPolicy) {
					t.Errorf("the report has the block: %+v\n%s", got.Block, screen)
				}
				return
			}
			if got.Block == nil {
				t.Fatal("the report has no block")
			}
			if want := (NamespaceExpiryPolicy{Condition: tc.condition, PolicyObjects: tc.objects}); *got.Block != want {
				t.Errorf("block = %+v, want %+v", *got.Block, want)
			}
			if !strings.Contains(screen, tc.detail) {
				t.Errorf("the screen does not say %q:\n%s", tc.detail, screen)
			}
		})
	}
}
