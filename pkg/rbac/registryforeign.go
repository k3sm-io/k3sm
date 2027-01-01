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

package rbac

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"k3sm.io/k3sm/pkg/registrysvc"
)

// foreignObjectsLimit is the most objects of one kind ForeignRegistryObjects reads.
const foreignObjectsLimit = 50

// ForeignRegistryObjects returns each Pod, RoleBinding and Role in the registry's namespace
// that k3sm did not create, as "Kind/name", reading at most foreignObjectsLimit of a kind.
// k3sm creates no Pod there, one RoleBinding and two Roles, which are told by their names:
// an edited copy of one of those is not reported. The result is for a report. Nothing is
// provisioned or deleted on it.
func ForeignRegistryObjects(ctx context.Context, cs kubernetes.Interface) ([]string, error) {
	ns := registrysvc.BuilderNamespace
	opts := metav1.ListOptions{Limit: foreignObjectsLimit}
	var found []string

	pods, err := cs.CoreV1().Pods(ns).List(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("list the pods in %s: %w", ns, err)
	}
	for _, p := range pods.Items {
		found = append(found, "Pod/"+p.Name)
	}
	bindings, err := cs.RbacV1().RoleBindings(ns).List(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("list the role bindings in %s: %w", ns, err)
	}
	for _, b := range bindings.Items {
		if b.Name != registryAdvertReaderRole {
			found = append(found, "RoleBinding/"+b.Name)
		}
	}
	roles, err := cs.RbacV1().Roles(ns).List(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("list the roles in %s: %w", ns, err)
	}
	for _, r := range roles.Items {
		if r.Name != registryAdvertReaderRole && r.Name != RegistryBuilderTokenRole {
			found = append(found, "Role/"+r.Name)
		}
	}
	return found, nil
}
