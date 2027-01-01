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
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// boundsSlice is an EndpointSlice of the Service s with one endpoint, a Pod's address, and
// no ports, changed by mutate.
func boundsSlice(mutate ...func(*discoveryv1.EndpointSlice)) *discoveryv1.EndpointSlice {
	sl := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: "s-1", Namespace: "work", Labels: map[string]string{"kubernetes.io/service-name": "s"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.42.0.7"}}},
	}
	for _, m := range mutate {
		m(sl)
	}
	return sl
}

// withSlicePort adds a port with the given name, protocol and number.
func withSlicePort(name string, protocol corev1.Protocol, port int32) func(*discoveryv1.EndpointSlice) {
	return func(s *discoveryv1.EndpointSlice) {
		s.Ports = append(s.Ports, discoveryv1.EndpointPort{Name: &name, Protocol: &protocol, Port: &port})
	}
}

// withEndpoints replaces the endpoints by one for each address, or by none.
func withEndpoints(addresses ...string) func(*discoveryv1.EndpointSlice) {
	return func(s *discoveryv1.EndpointSlice) {
		s.Endpoints = nil
		for _, a := range addresses {
			s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{a}})
		}
	}
}

// rawObject is an object as a map, for the fields a typed one always has.
func rawObject(apiVersion, kind string, fields map[string]any) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   map[string]any{"name": "s", "namespace": "work"},
	}
	for k, v := range fields {
		obj[k] = v
	}
	return &unstructured.Unstructured{Object: obj}
}

// TestBoundedNamespaceRefusesControlPlaneBackends evaluates the policy on EndpointSlices
// and Services: in a bounded namespace neither may send the Service proxy to a
// control-plane port of a node.
func TestBoundedNamespaceRefusesControlPlaneBackends(t *testing.T) {
	provision := func(ctx context.Context, cs kubernetes.Interface) error {
		return ProvisionNamespaceServicePorts(ctx, cs, []int{9345, 10250})
	}
	policy := compileBoundsPolicy(t, provision, "k3sm-namespace-service-ports", namespaceServicePortsRules())
	const (
		msgSliceJoin     = "this namespace has pod bounds: an EndpointSlice with port 9345 is refused"
		msgSliceKubelet  = "this namespace has pod bounds: an EndpointSlice with port 10250 is refused"
		msgStoredJoin    = msgSliceJoin + "; the stored slice already has this port: delete the slice"
		msgTargetJoin    = "this namespace has pod bounds: a Service with target port 9345 is refused"
		msgTargetKubelet = "this namespace has pod bounds: a Service with target port 10250 is refused"

		tcp, udp = corev1.ProtocolTCP, corev1.ProtocolUDP
	)
	join, kubelet := withSlicePort("http", tcp, 9345), withSlicePort("http", tcp, 10250)
	ofService := func(name string) func(*discoveryv1.EndpointSlice) {
		return func(s *discoveryv1.EndpointSlice) { s.Labels = map[string]string{"kubernetes.io/service-name": name} }
	}
	noLabels := func(s *discoveryv1.EndpointSlice) { s.Labels = nil }
	held := func(s *discoveryv1.EndpointSlice) { s.Finalizers = []string{"example.com/hold"} }
	noted := func(s *discoveryv1.EndpointSlice) {
		s.Annotations = map[string]string{"example.com/note": "x"}
		s.Labels["example.com/note"] = "x"
	}
	// state sets the conditions of every endpoint.
	state := func(ready, serving, terminating bool) func(*discoveryv1.EndpointSlice) {
		return func(s *discoveryv1.EndpointSlice) {
			for i := range s.Endpoints {
				s.Endpoints[i].Conditions = discoveryv1.EndpointConditions{Ready: &ready, Serving: &serving, Terminating: &terminating}
			}
		}
	}
	// readyOnly sets ready and leaves the other two conditions out.
	readyOnly := func(ready bool) func(*discoveryv1.EndpointSlice) {
		return func(s *discoveryv1.EndpointSlice) {
			for i := range s.Endpoints {
				s.Endpoints[i].Conditions = discoveryv1.EndpointConditions{Ready: &ready}
			}
		}
	}
	// firstReady makes the first endpoint ready and the others not.
	firstReady := func(s *discoveryv1.EndpointSlice) {
		for i := range s.Endpoints {
			first := i == 0
			s.Endpoints[i].Conditions.Ready = &first
		}
	}
	// many is as many addresses as the EndpointSlice controller puts in one slice.
	var many []string
	for i := range 100 {
		many = append(many, fmt.Sprintf("10.42.1.%d", i+1))
	}
	emptyEndpoints := func(s *discoveryv1.EndpointSlice) { s.Endpoints = []discoveryv1.Endpoint{} }
	noPortNumber := func(s *discoveryv1.EndpointSlice) { s.Ports = []discoveryv1.EndpointPort{{}} }

	target := func(port int32, target intstr.IntOrString) corev1.ServicePort {
		return corev1.ServicePort{Name: "p" + target.String(), Port: port, TargetPort: target}
	}
	number, named := intstr.FromInt32, intstr.FromString
	ports := func(p ...corev1.ServicePort) *corev1.Service { return boundsService(withServicePorts(p...)) }
	heldService := func(s *corev1.Service) { s.Finalizers = []string{"example.com/hold"} }

	for _, tt := range []struct {
		name    string
		req     boundsRequest
		skipped bool
		ids     []string
		message string
	}{
		{name: "slice with a Pod address on the join port", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join)}, ids: []string{"E1"}, message: msgSliceJoin},
		{name: "slice with a node address on the kubelet port", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(kubelet, withEndpoints("192.0.2.10"))}, ids: []string{"E1"}, message: msgSliceKubelet},
		{name: "slice port marked UDP", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(withSlicePort("http", udp, 10250))}, ids: []string{"E1"}, message: msgSliceKubelet},
		{name: "slice with the refused port second", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(withSlicePort("web", tcp, 8080), kubelet)}, ids: []string{"E1"}, message: msgSliceKubelet},
		{name: "slice with no endpoints yet", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, withEndpoints())}, ids: []string{"E1"}, message: msgSliceJoin},
		{name: "slice of no Service", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, noLabels)}, ids: []string{"E1"}, message: msgSliceJoin},
		{name: "slice from the EndpointSlice controller", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join),
			user: "system:serviceaccount:kube-system:endpointslice-controller", groups: []string{"system:serviceaccounts"}}, ids: []string{"E1"}, message: msgSliceJoin},
		{name: "slice in a signed namespace", req: boundsRequest{ns: signedNamespace, obj: boundsSlice(join)}, ids: []string{"E1"}, message: msgSliceJoin},
		{name: "stored slice given a refused port", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join), old: boundsSlice(withSlicePort("http", tcp, 8080))}, ids: []string{"E1"}, message: msgSliceJoin},
		{name: "stored slice with null ports given a refused one", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join), old: boundsSlice()}, ids: []string{"E1"}, message: msgSliceJoin},
		{name: "stored slice relabelled to another Service", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, ofService("other")), old: boundsSlice(join)}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "stored slice of no Service given one", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join), old: boundsSlice(join, noLabels)}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "stored slice given another address", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, withEndpoints("192.0.2.10")), old: boundsSlice(join)}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "stored slice with null endpoints given one", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join), old: boundsSlice(join, withEndpoints())}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "stored slice port given another name", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join), old: boundsSlice(withSlicePort("web", tcp, 9345))}, ids: []string{"E1"}, message: msgStoredJoin},

		{name: "endpoint added to a stored slice", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8")), old: boundsSlice(join, withEndpoints("10.42.0.7"))}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "endpoint of a stored slice replaced as another goes", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints("10.42.0.9")), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"))}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "address added to an endpoint of a stored slice", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, func(s *discoveryv1.EndpointSlice) { s.Endpoints[0].Addresses = []string{"10.42.0.7", "10.42.0.8"} }), old: boundsSlice(join)}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "endpoint removed from a stored slice as its port changes", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(kubelet, withEndpoints("10.42.0.7")), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"))}, ids: []string{"E1"}, message: msgSliceKubelet},
		{name: "endpoint removed from a stored slice as it is relabelled", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, ofService("other"), withEndpoints("10.42.0.7")), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"))}, ids: []string{"E1"}, message: msgStoredJoin},

		{name: "endpoint of a stored slice ready again", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, state(true, true, false)), old: boundsSlice(join, state(false, false, false))}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "endpoint of a stored slice ready again, still serving", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, state(true, true, false)), old: boundsSlice(join, state(false, true, false))}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "endpoint of a stored slice with no conditions made ready", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, readyOnly(true)), old: boundsSlice(join)}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "endpoint of a stored slice serving again", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, state(false, true, false)), old: boundsSlice(join, state(false, false, false))}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "endpoint of a stored slice no longer terminating", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, state(false, true, false)), old: boundsSlice(join, state(false, true, true))}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "one endpoint of a stored slice made ready beside a ready one", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"), readyOnly(true)), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"), firstReady)}, ids: []string{"E1"}, message: msgStoredJoin},
		{name: "one endpoint of a stored slice made ready as the ready one goes", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints("10.42.0.8"), readyOnly(true)), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"), firstReady)}, ids: []string{"E1"}, message: msgStoredJoin},

		{name: "endpoint removed from a stored slice", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints("10.42.0.8")), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"))}},
		{name: "endpoint removed from a full stored slice", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints(many[1:]...)), old: boundsSlice(join, withEndpoints(many...))}},
		{name: "every endpoint removed from a stored slice", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, withEndpoints()), old: boundsSlice(join)}},
		{name: "endpoints of a stored slice in another order", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints("10.42.0.8", "10.42.0.7")), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"))}},
		{name: "endpoint of a stored slice no longer ready", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, state(false, false, false)), old: boundsSlice(join, state(true, true, false))}},
		{name: "endpoint of a stored slice no longer ready, other conditions absent", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, readyOnly(false)), old: boundsSlice(join, readyOnly(true))}},
		{name: "endpoint of a stored slice that starts to terminate", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, state(false, true, true)), old: boundsSlice(join, state(true, true, false))}},
		{name: "ready endpoint removed from a stored slice as the other stays ready", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(join, withEndpoints("10.42.0.8"), state(true, true, false)), old: boundsSlice(join, withEndpoints("10.42.0.7", "10.42.0.8"), state(true, true, false))}},
		{name: "slice on an ordinary port", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(withSlicePort("http", tcp, 8080))}},
		{name: "slice on the ports next to a refused one", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(withSlicePort("a", tcp, 10249), withSlicePort("b", tcp, 10251))}},
		{name: "slice with null ports", req: boundsRequest{ns: markedNamespace, obj: boundsSlice()}},
		{name: "slice with null ports and null endpoints", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(withEndpoints())}},
		{name: "slice with neither field", req: boundsRequest{ns: markedNamespace, obj: rawObject("discovery.k8s.io/v1", "EndpointSlice", map[string]any{"addressType": "IPv4"})}},
		{name: "slice port with no number", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(noPortNumber)}},
		{name: "ordinary stored slice given another address", req: boundsRequest{ns: markedNamespace,
			obj: boundsSlice(withSlicePort("http", tcp, 8080), withEndpoints("10.42.0.8")), old: boundsSlice(withSlicePort("http", tcp, 8080))}},
		{name: "finalizer removed from a stored slice", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join), old: boundsSlice(join, held)}},
		{name: "annotation and label added to a stored slice", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, noted), old: boundsSlice(join)}},
		{name: "finalizer removed from a stored slice of no Service", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, noLabels), old: boundsSlice(join, noLabels, held)}},
		{name: "null endpoints of a stored slice written as an empty list", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(join, emptyEndpoints), old: boundsSlice(join, withEndpoints())}},
		{name: "refused port removed from a stored slice", req: boundsRequest{ns: markedNamespace, obj: boundsSlice(), old: boundsSlice(join)}},

		{name: "Service with a refused target port", req: boundsRequest{ns: markedNamespace, obj: ports(target(80, number(9345)))}, ids: []string{"S4"}, message: msgTargetJoin},
		{name: "Service with the refused target port second", req: boundsRequest{ns: markedNamespace, obj: ports(target(80, number(8080)), target(443, number(10250)))}, ids: []string{"S4"}, message: msgTargetKubelet},
		{name: "Service with a refused port and no target port", req: boundsRequest{ns: markedNamespace, obj: ports(corev1.ServicePort{Port: 10250})}, ids: []string{"S4"}, message: msgTargetKubelet},
		{name: "Service with a refused port and no target port field", req: boundsRequest{ns: markedNamespace,
			obj: rawObject("v1", "Service", map[string]any{"spec": map[string]any{"ports": []any{map[string]any{"port": int64(10250)}}}})}, ids: []string{"S4"}, message: msgTargetKubelet},
		{name: "stored Service pointed at a refused target port", req: boundsRequest{ns: markedNamespace, obj: ports(target(80, number(9345))), old: ports(target(80, number(8080)))}, ids: []string{"S4"}, message: msgTargetJoin},
		{name: "stored Service given a second refused target port", req: boundsRequest{ns: markedNamespace,
			obj: ports(target(80, number(9345)), target(443, number(10250))), old: ports(target(80, number(9345)))}, ids: []string{"S4"}, message: msgTargetKubelet},

		{name: "Service on ordinary ports", req: boundsRequest{ns: markedNamespace, obj: ports(target(80, number(8080)), corev1.ServicePort{Port: 443})}},
		{name: "Service with a refused port and an ordinary target port", req: boundsRequest{ns: markedNamespace, obj: ports(target(10250, number(8080)))}},
		{name: "Service with a refused port and a named target port", req: boundsRequest{ns: markedNamespace, obj: ports(target(10250, named("http")))}},
		{name: "Service with no ports", req: boundsRequest{ns: markedNamespace, obj: ports()}},
		{name: "finalizer removed from a stored Service", req: boundsRequest{ns: markedNamespace,
			obj: ports(target(80, number(9345))), old: boundsService(withServicePorts(target(80, number(9345))), heldService)}},
		{name: "stored Service that keeps its target port behind another port", req: boundsRequest{ns: markedNamespace,
			obj: ports(target(81, number(9345)), target(443, number(8443))), old: ports(target(80, number(9345)))}},
		{name: "stored Service pointed away from a refused target port", req: boundsRequest{ns: markedNamespace, obj: ports(target(80, number(8080))), old: ports(target(80, number(9345)))}},

		{name: "slice on a refused port in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsSlice(join)}, skipped: true},
		{name: "relabelled slice in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsSlice(join, ofService("other")), old: boundsSlice(join)}, skipped: true},
		{name: "Service with a refused target port in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: ports(target(80, number(9345)))}, skipped: true},
		{name: "Service with a refused port and no target port in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: ports(corev1.ServicePort{Port: 10250})}, skipped: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			judged, refused := policy.review(t, tt.req)
			if judged == tt.skipped {
				t.Fatalf("evaluated = %v, want %v", judged, !tt.skipped)
			}
			if ids := refusedIDs(refused); !slices.Equal(ids, tt.ids) {
				t.Fatalf("refused by %v, want %v", refused, tt.ids)
			}
			if len(refused) > 0 && refused[0].message != tt.message {
				t.Errorf("message = %q,\n     want %q", refused[0].message, tt.message)
			}
		})
	}
}

// TestProvisionNamespaceServicePorts holds the provisioned objects to their shape, and the
// provisioning to create-or-update.
func TestProvisionNamespaceServicePorts(t *testing.T) {
	ctx := context.Background()
	const name = "k3sm-namespace-service-ports"

	t.Run("shape", func(t *testing.T) {
		cs := fake.NewClientset()
		if err := ProvisionNamespaceServicePorts(ctx, cs, []int{9345, 10250}); err != nil {
			t.Fatalf("ProvisionNamespaceServicePorts: %v", err)
		}
		pol, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get policy: %v", err)
		}
		if pol.Labels[managedLabel] != "true" {
			t.Errorf("labels = %v", pol.Labels)
		}
		if pol.Spec.FailurePolicy == nil || *pol.Spec.FailurePolicy != admissionregistrationv1.Fail {
			t.Errorf("failurePolicy = %v, want Fail", pol.Spec.FailurePolicy)
		}
		if len(pol.Spec.MatchConditions) != 0 {
			t.Errorf("match conditions = %v, want none", pol.Spec.MatchConditions)
		}
		wantMatch := []string{
			"CREATE endpointslices.discovery.k8s.io", "UPDATE endpointslices.discovery.k8s.io",
			"CREATE services", "UPDATE services",
		}
		if match := matchArms(pol.Spec.MatchConstraints); !slices.Equal(match, wantMatch) {
			t.Errorf("matches %q, want %q", match, wantMatch)
		}
		for i, v := range pol.Spec.Validations {
			if !strings.HasPrefix(v.Message, "this namespace ") {
				t.Errorf("validation %d has the static message %q", i, v.Message)
			}
		}
		binding, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, name+"-binding", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get binding: %v", err)
		}
		if binding.Spec.PolicyName != name || !slices.Equal(binding.Spec.ValidationActions, []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}) {
			t.Errorf("binding spec = %+v", binding.Spec)
		}
		selectsMarked(t, name, binding.Spec.MatchResources)
	})

	t.Run("a restart writes only what changed", func(t *testing.T) {
		fakeAPI := newPopulatedAPIServer()
		cfg := fakeConfig(fakeAPI)
		cfg.ContentType = "application/json"
		cs, err := NewClient(cfg)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		const policyKey, bindingKey = "validatingadmissionpolicies/" + name, "validatingadmissionpolicybindings/" + name + "-binding"
		for _, step := range []struct {
			name    string
			ports   []int
			updates int // of the policy, in all
		}{
			{"first start", []int{9345, 10250}, 0},
			{"same ports", []int{9345, 10250}, 0},
			{"same ports in another order, one twice", []int{10250, 9345, 10250}, 0},
			{"another port", []int{9346, 10250}, 1},
			{"the other port again", []int{9346, 10250}, 1},
		} {
			ports := slices.Clone(step.ports)
			if err := ProvisionNamespaceServicePorts(ctx, cs, ports); err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
			if !slices.Equal(ports, step.ports) {
				t.Errorf("%s: the caller's ports became %v", step.name, ports)
			}
			if len(fakeAPI.objects) != 2 {
				t.Fatalf("%s: %d objects stored, want 2", step.name, len(fakeAPI.objects))
			}
			if got := fakeAPI.updates[policyKey]; got != step.updates {
				t.Errorf("%s: the policy was rewritten %d times, want %d", step.name, got, step.updates)
			}
			if got := fakeAPI.updates[bindingKey]; got != 0 {
				t.Errorf("%s: the binding was rewritten %d times, want none", step.name, got)
			}
		}
	})

	t.Run("no ports is an error", func(t *testing.T) {
		for _, ports := range [][]int{nil, {}} {
			cs := fake.NewClientset()
			if err := ProvisionNamespaceServicePorts(ctx, cs, ports); err == nil {
				t.Errorf("ports %#v: no error", ports)
			}
			if actions := cs.Actions(); len(actions) != 0 {
				t.Errorf("ports %#v: sent %v, want nothing", ports, actions)
			}
		}
	})

	t.Run("a failure says the ports are not enforced", func(t *testing.T) {
		cs := fake.NewClientset()
		errRefused := errors.New("seeded create failure")
		cs.PrependReactor("create", "validatingadmissionpolicies", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errRefused
		})
		err := ProvisionNamespaceServicePorts(ctx, cs, []int{9345})
		if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "namespace service ports are not enforced") {
			t.Fatalf("error = %v, want the seeded one, saying the ports are not enforced", err)
		}
	})
}
