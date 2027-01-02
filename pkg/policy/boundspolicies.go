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
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/kubernetes"
)

// boundsObjects is one policy of the namespace bounds control and its binding, as the
// server provisions them: either the validating pair or the mutating pair is set.
type boundsObjects struct {
	validating        *admissionregistrationv1.ValidatingAdmissionPolicy
	validatingBinding *admissionregistrationv1.ValidatingAdmissionPolicyBinding
	mutating          *admissionregistrationv1.MutatingAdmissionPolicy
	mutatingBinding   *admissionregistrationv1.MutatingAdmissionPolicyBinding
}

// policyName returns the name of the policy.
func (o boundsObjects) policyName() string {
	if o.mutating != nil {
		return o.mutating.Name
	}
	return o.validating.Name
}

// ensure creates or updates the policy, and then its binding.
func (o boundsObjects) ensure(ctx context.Context, cs kubernetes.Interface) error {
	policy := func() error { return ensureValidatingAdmissionPolicy(ctx, cs, o.validating) }
	binding := func() error { return ensureValidatingAdmissionPolicyBinding(ctx, cs, o.validatingBinding) }
	if o.mutating != nil {
		policy = func() error { return ensureMutatingAdmissionPolicy(ctx, cs, o.mutating) }
		binding = func() error { return ensureMutatingAdmissionPolicyBinding(ctx, cs, o.mutatingBinding) }
	}
	if err := policy(); err != nil {
		return fmt.Errorf("%s policy: %w", o.policyName(), err)
	}
	if err := binding(); err != nil {
		return fmt.Errorf("%s binding: %w", o.policyName(), err)
	}
	return nil
}

// ensureBoundsObjects ensures every one of objects, and joins the errors of those that
// failed.
func ensureBoundsObjects(ctx context.Context, cs kubernetes.Interface, objects []boundsObjects) error {
	var errs []error
	for _, o := range objects {
		errs = append(errs, o.ensure(ctx, cs))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("namespace bounds are not enforced: %w", err)
	}
	return nil
}

// BoundsPolicy names one admission policy of the namespace bounds control and its
// binding. Without either of the two objects the policy does nothing.
type BoundsPolicy struct {
	// Label says in a few words what the policy judges. It is unique and stable.
	Label string
	// Policy and Binding are the names of the two objects.
	Policy, Binding string
	// Mutating is whether the two are a MutatingAdmissionPolicy and its binding, and
	// not a ValidatingAdmissionPolicy and its binding.
	Mutating bool

	// desired is what the server provisions. Its policy is nil when that is not known.
	desired boundsObjects
}

// errDesiredUnknown is the answer about an object whose desired content is not known: the
// policy that depends on the server's ports, when they were not given.
var errDesiredUnknown = errors.New("what the server provisions is not known")

// PolicyCurrent reports whether stored, the JSON of the policy as the API has it, has the
// spec that a server of this build provisions. The apiserver's defaults are applied to
// both, as when the server decides whether to rewrite the object.
func (p BoundsPolicy) PolicyCurrent(stored []byte) (bool, error) {
	switch {
	case p.desired.mutating != nil:
		return storedCurrent(stored, func(s *admissionregistrationv1.MutatingAdmissionPolicy) bool {
			return mutatingPolicySpecEqual(s.Spec, p.desired.mutating.Spec)
		})
	case p.desired.validating != nil:
		return storedCurrent(stored, func(s *admissionregistrationv1.ValidatingAdmissionPolicy) bool {
			return policySpecEqual(s.Spec, p.desired.validating.Spec)
		})
	default:
		return false, errDesiredUnknown
	}
}

// BindingCurrent is PolicyCurrent for the policy's binding.
func (p BoundsPolicy) BindingCurrent(stored []byte) (bool, error) {
	switch {
	case p.desired.mutatingBinding != nil:
		return storedCurrent(stored, func(s *admissionregistrationv1.MutatingAdmissionPolicyBinding) bool {
			return mutatingBindingSpecEqual(s.Spec, p.desired.mutatingBinding.Spec)
		})
	case p.desired.validatingBinding != nil:
		return storedCurrent(stored, func(s *admissionregistrationv1.ValidatingAdmissionPolicyBinding) bool {
			return bindingSpecEqual(s.Spec, p.desired.validatingBinding.Spec)
		})
	default:
		return false, errDesiredUnknown
	}
}

// storedCurrent decodes stored into a T and returns what current says of it.
func storedCurrent[T any](stored []byte, current func(*T) bool) (bool, error) {
	var object T
	if err := json.Unmarshal(stored, &object); err != nil {
		return false, fmt.Errorf("decode the stored object: %w", err)
	}
	return current(&object), nil
}

// NamespaceBoundsPolicies returns every policy that a server provisions for the
// namespace bounds control: the ones of ProvisionNamespaceBounds,
// ProvisionNamespaceServicePorts, ProvisionNamespaceMark and
// ProvisionNamespaceBoundsStamp, in that order.
//
// servicePorts is what the server hands ProvisionNamespaceServicePorts. Without it that
// policy is listed too, but its PolicyCurrent is an error.
func NamespaceBoundsPolicies(servicePorts []int) []BoundsPolicy {
	policies := []BoundsPolicy{
		{Label: "pod rules", Policy: namespacePodBoundsPolicyName, Binding: namespacePodBoundsBindingName},
		{Label: "Service rules", Policy: namespaceServiceBoundsPolicyName, Binding: namespaceServiceBoundsBindingName},
		{Label: "Ingress rules", Policy: namespaceIngressBoundsPolicyName, Binding: namespaceIngressBoundsBindingName},
		{Label: "Helm chart rules", Policy: namespaceChartBoundsPolicyName, Binding: namespaceChartBoundsBindingName},
		{Label: "Secret rules", Policy: namespaceSecretBoundsPolicyName, Binding: namespaceSecretBoundsBindingName},
		{Label: "token request rules", Policy: namespaceTokenBoundsPolicyName, Binding: namespaceTokenBoundsBindingName},
		{Label: "Service port rules", Policy: namespaceServicePortsPolicyName, Binding: namespaceServicePortsBindingName},
		{Label: "who may mark a namespace", Policy: namespaceMarkPolicyName, Binding: namespaceMarkBindingName},
		{Label: "signature stamp", Policy: signatureStampPolicyName, Binding: signatureStampBindingName, Mutating: true},
		{Label: "signature stamp required", Policy: signatureStampRequiredPolicyName, Binding: signatureStampRequiredBindingName},
		{Label: "signature stamp check", Policy: signatureStampCheckPolicyName, Binding: signatureStampCheckBindingName},
		{Label: "annotations sent when a pod is assigned", Policy: bindingCheckPolicyName, Binding: bindingCheckBindingName},
		{Label: "who may assign a signed pod", Policy: bindingSenderPolicyName, Binding: bindingSenderBindingName},
		{Label: "bounds stamp", Policy: boundsStampPolicyName, Binding: boundsStampBindingName, Mutating: true},
		{Label: "bounds stamp required", Policy: boundsStampRequiredPolicyName, Binding: boundsStampRequiredBindingName},
		{Label: "bounds stamp check", Policy: boundsStampCheckPolicyName, Binding: boundsStampCheckBindingName},
		{Label: "who may assign a bounded pod", Policy: boundsBindingSenderPolicyName, Binding: boundsBindingSenderBindingName},
	}
	desired := map[string]boundsObjects{}
	for _, o := range slices.Concat(namespaceBoundsObjects(), namespaceMarkObjects(), namespaceBoundsStampObjects()) {
		desired[o.policyName()] = o
	}
	ports := namespaceServicePortsObjects(servicePorts)
	if len(servicePorts) == 0 {
		ports.validating = nil
	}
	desired[namespaceServicePortsPolicyName] = ports
	for i := range policies {
		policies[i].desired = desired[policies[i].Policy]
	}
	return policies
}
