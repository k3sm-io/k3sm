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

import "k3sm.io/k3sm/pkg/policy"

func init() {
	// In this order: the rules admit a host share on a pod that carries the stamp, so what
	// puts the stamp on and protects it is there first.
	extraClusterPolicies = append(extraClusterPolicies,
		clusterPolicy{"the namespace bounds control (the stamp on a marked namespace's pods)", policy.ProvisionNamespaceBoundsStamp},
		clusterPolicy{"the namespace bounds control (the rules for a marked namespace)", policy.ProvisionNamespaceBounds},
		clusterPolicy{"the namespace bounds control (who may mark a namespace, and the signature stamp)", policy.ProvisionNamespaceMark})
}
