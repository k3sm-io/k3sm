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
}

// NamespaceBoundsPolicies returns every policy that a server provisions for the
// namespace bounds control: the ones of ProvisionNamespaceBounds,
// ProvisionNamespaceServicePorts, ProvisionNamespaceMark and
// ProvisionNamespaceBoundsStamp, in that order.
func NamespaceBoundsPolicies() []BoundsPolicy {
	return []BoundsPolicy{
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
}
