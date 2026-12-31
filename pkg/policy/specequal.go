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

package policy

import (
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
)

// ManagedLabel is the label, with the value "true", on every object that k3sm
// provisions.
const ManagedLabel = managedLabel

// ValidatingPolicySpecEqual reports whether two ValidatingAdmissionPolicy specs are
// the same once the apiserver's defaults are applied to both.
func ValidatingPolicySpecEqual(a, b admissionregistrationv1.ValidatingAdmissionPolicySpec) bool {
	return policySpecEqual(a, b)
}

// ValidatingBindingSpecEqual is ValidatingPolicySpecEqual for a
// ValidatingAdmissionPolicyBinding.
func ValidatingBindingSpecEqual(a, b admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec) bool {
	return bindingSpecEqual(a, b)
}
