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
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	namespaceServicePortsPolicyName  = "k3sm-namespace-service-ports"
	namespaceServicePortsBindingName = "k3sm-namespace-service-ports-binding"
)

// namespaceServicePortsVariables returns the variables the rules on the control-plane
// ports read, in dependency order. ports must not be empty.
//
// The policy judges two kinds of object, and a variable is evaluated only when a rule
// reads it, so the ones for a Service may assume a spec and the ones for an EndpointSlice
// need not.
func namespaceServicePortsVariables(ports []int) []admissionregistrationv1.Variable {
	numbers := make([]string, 0, len(ports))
	for _, p := range ports {
		numbers = append(numbers, strconv.Itoa(p))
	}
	// An EndpointSlice with no ports or no endpoints has the field as null, not absent, so
	// both are tested for.
	list := func(object, field string) string {
		return fmt.Sprintf("(has(%[1]s.%[2]s) && %[1]s.%[2]s != null ? %[1]s.%[2]s : [])", object, field)
	}
	// An empty label and none are the same to the Service proxy.
	service := func(object string) string {
		return fmt.Sprintf("(has(%[1]s.metadata.labels) && '%[2]s' in %[1]s.metadata.labels ? %[1]s.metadata.labels['%[2]s'] : '')",
			object, discoveryv1.LabelServiceName)
	}
	// A target port is a number or a name. The apiserver puts port in the place of one that
	// is absent, 0 or empty, and so does this.
	targets := func(object string) string {
		return fmt.Sprintf("%s.spec.ports.map(p, has(p.targetPort) && p.targetPort != 0 && p.targetPort != '' ? p.targetPort : p.port)", object)
	}
	return []admissionregistrationv1.Variable{
		{Name: "controlPlanePorts", Expression: "[" + strings.Join(numbers, ", ") + "]"},
		{Name: "refusedSlicePorts", Expression: list("object", "ports") +
			".filter(p, has(p.port) && p.port in variables.controlPlanePorts).map(p, p.port)"},
		{Name: "sameBackends", Expression: "oldObject != null" +
			" && " + list("object", "ports") + " == " + list("oldObject", "ports") +
			" && " + list("object", "endpoints") + " == " + list("oldObject", "endpoints") +
			" && " + service("object") + " == " + service("oldObject")},
		{Name: "targets", Expression: "has(object.spec.ports) ? " + targets("object") + " : []"},
		{Name: "oldTargets", Expression: "oldObject != null && has(oldObject.spec.ports) ? " + targets("oldObject") + " : []"},
		{Name: "refusedTargets", Expression: "variables.targets.filter(t, t in variables.controlPlanePorts && !(t in variables.oldTargets))"},
	}
}

// namespaceServicePortsRules returns the rules on the control-plane ports in order. Each
// passes the kind of object that is the other's to judge.
//
// E1 is the control: the Service proxy takes its backends from EndpointSlices alone. It
// looks at the port number only, since the proxy matches a slice port by name and ignores
// its protocol, and it exempts no writer. An update that leaves the backends as they are
// passes, so a slice stored before its namespace was marked can still lose a finalizer.
//
// S4 refuses the same port on the Service, where its author sees the refusal. A named
// target port passes, because only the Pods say what it stands for; the slice made from it
// meets E1.
func namespaceServicePortsRules() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("E1", "request.resource.resource != 'endpointslices' || variables.refusedSlicePorts.size() == 0 || variables.sameBackends",
			"this namespace has pod bounds: an EndpointSlice with a control-plane port is refused",
			`"this namespace has pod bounds: an EndpointSlice with port " + string(variables.refusedSlicePorts[0]) + " is refused"`),
		newNamespaceBound("S4", "request.resource.resource != 'services' || variables.refusedTargets.size() == 0",
			"this namespace has pod bounds: a Service with a control-plane target port is refused",
			`"this namespace has pod bounds: a Service with target port " + string(variables.refusedTargets[0]) + " is refused"`),
	}
}

// ProvisionNamespaceServicePorts idempotently provisions the ValidatingAdmissionPolicy,
// and its binding, that keeps the Services of a namespace labelled k3sm.io/pod-bounds off
// ports, the control-plane ports of a node. The node denies a Pod of such a namespace
// those ports when it dials them directly, but the Service proxy dials from the node, so
// the deny does not hold for a connection through a Service. In such a namespace an
// EndpointSlice with one of the ports is refused, whoever writes it, and so is a Service
// with one of them as a numeric target port.
//
// An empty ports is an error: it would provision a policy that refuses nothing. Safe to
// call on every server start (create-or-update; an unchanged spec is not rewritten, and
// neither the order of ports nor a repeated one changes it).
//
// It does not reach:
//   - an EndpointSlice stored before its namespace was marked, which keeps its backends
//     until it is changed or deleted;
//   - a Service in a namespace that is not marked, which a Pod of a marked one can dial;
//   - the ports of a server started with other port flags. The policy is one object for
//     the cluster, and holds the ports of the server that provisioned it last.
//
// The numbers are refused for any backend, so a Pod's own server on one of them cannot be
// put behind a Service in such a namespace either.
func ProvisionNamespaceServicePorts(ctx context.Context, cs kubernetes.Interface, ports []int) error {
	if len(ports) == 0 {
		return errors.New("namespace service ports are not enforced: no ports to refuse")
	}
	ports = slices.Compact(slices.Sorted(slices.Values(ports)))
	create, update := admissionregistrationv1.Create, admissionregistrationv1.Update
	if err := provisionNamespaceBoundsPolicy(ctx, cs, namespaceServicePortsPolicyName, namespaceServicePortsBindingName, podBoundsLabel,
		admissionregistrationv1.ValidatingAdmissionPolicySpec{
			MatchConstraints: &admissionregistrationv1.MatchResources{
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
					namespaceBoundsGroupMatch(discoveryv1.GroupName, "endpointslices", create, update),
					namespaceBoundsMatch("services", create, update),
				},
			},
			Variables: namespaceServicePortsVariables(ports),
		}, namespaceServicePortsRules()); err != nil {
		return fmt.Errorf("namespace service ports are not enforced: %w", err)
	}
	return nil
}
