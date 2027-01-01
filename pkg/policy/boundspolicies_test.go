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
	"context"
	"maps"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// TestNamespaceBoundsPoliciesAreTheProvisionedOnes holds the list to the objects that the
// provisioning steps create, so that a policy added to a step cannot be left out of it.
func TestNamespaceBoundsPoliciesAreTheProvisionedOnes(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewClientset()
	for name, err := range map[string]error{
		"ProvisionNamespaceBounds":       ProvisionNamespaceBounds(ctx, cs),
		"ProvisionNamespaceServicePorts": ProvisionNamespaceServicePorts(ctx, cs, []int{10250}),
		"ProvisionNamespaceMark":         ProvisionNamespaceMark(ctx, cs),
		"ProvisionNamespaceBoundsStamp":  ProvisionNamespaceBoundsStamp(ctx, cs),
	} {
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// Each policy a binding names, with the binding's name.
	type pair struct {
		policy, binding string
		mutating        bool
	}
	provisioned := map[pair]bool{}
	api := cs.AdmissionregistrationV1()
	validating, err := api.ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mutating, err := api.MutatingAdmissionPolicies().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	policies := len(validating.Items) + len(mutating.Items)
	validatingBindings, err := api.ValidatingAdmissionPolicyBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range validatingBindings.Items {
		provisioned[pair{b.Spec.PolicyName, b.Name, false}] = true
	}
	mutatingBindings, err := api.MutatingAdmissionPolicyBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range mutatingBindings.Items {
		provisioned[pair{b.Spec.PolicyName, b.Name, true}] = true
	}

	listed := map[pair]bool{}
	var labels []string
	for _, p := range NamespaceBoundsPolicies() {
		listed[pair{p.Policy, p.Binding, p.Mutating}] = true
		labels = append(labels, p.Label)
	}
	if !maps.Equal(listed, provisioned) {
		t.Errorf("listed %v\nprovisioned %v", listed, provisioned)
	}
	if len(labels) != policies {
		t.Errorf("%d policies are listed, and %d provisioned", len(labels), policies)
	}
	slices.Sort(labels)
	if labels[0] == "" || len(slices.Compact(slices.Clone(labels))) != len(labels) {
		t.Errorf("labels %q are not all set and unique", labels)
	}
}
