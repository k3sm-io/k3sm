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

package main

import "slices"

func init() {
	names := []string{
		"k3sm-namespace-binding-check",
		"k3sm-namespace-binding-sender",
		"k3sm-namespace-bounds-binding-sender",
		"k3sm-namespace-bounds-mark",
		"k3sm-namespace-bounds-stamp-check",
		"k3sm-namespace-bounds-stamp-required",
		"k3sm-namespace-chart-bounds",
		"k3sm-namespace-ingress-bounds",
		"k3sm-namespace-pod-bounds",
		"k3sm-namespace-secret-bounds",
		"k3sm-namespace-service-bounds",
		"k3sm-namespace-signature-stamp-check",
		"k3sm-namespace-signature-stamp-required",
		"k3sm-namespace-token-bounds",
	}
	wantExtraClusterPolicyCount += 3
	wantExtraMutatingPolicyNames = append(wantExtraMutatingPolicyNames,
		"k3sm-namespace-bounds-stamp", "k3sm-namespace-signature-stamp")
	wantExtraClusterPolicyNames = append(wantExtraClusterPolicyNames, names...)
	// Bring-up provisions them too, and its test compares the whole sorted set.
	wantClusterPolicies = append(wantClusterPolicies, names...)
	slices.Sort(wantClusterPolicies)
}
