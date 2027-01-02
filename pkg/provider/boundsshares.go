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

package provider

import (
	"slices"

	corev1 "k8s.io/api/core/v1"

	"k3sm.io/runtimed/pkg/hostshare"
)

// stampedPodShares returns the shares of eff that pod may use when it carries the bounds
// stamp, whatever its value, and false when it does not. Such a pod gets only what the
// node admin gave its namespace: a directory, on a line of the root-owned file that names
// the namespace exactly. A node-wide line and a pattern were written without this namespace
// in mind, a delegated user's line is not the admin's, and a socket leads to whatever
// listens on it.
//
// That a pod only reads a share it was given read-only rests on the provider's check and on
// the write deny of the pod's sandbox profile. The ACL that k3sm share add puts on the
// files is for the service user that every pod runs as, so it does not hold a pod to
// reading and is no second layer to depend on.
func stampedPodShares(pod *corev1.Pod, eff hostshare.Effective) ([]hostshare.Entry, bool) {
	if _, ok := pod.Annotations[boundsStampAnnotation]; !ok {
		return nil, false
	}
	var named []hostshare.Entry
	for _, e := range eff.Entries {
		if _, delegated := eff.Owner(e); delegated {
			continue
		}
		if e.Mode != hostshare.ModeReadOnly && e.Mode != hostshare.ModeReadWrite {
			continue
		}
		if slices.Contains(e.Namespaces, pod.Namespace) {
			named = append(named, e)
		}
	}
	return named, true
}
