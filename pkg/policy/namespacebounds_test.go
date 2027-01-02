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
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	celtypes "github.com/google/cel-go/common/types"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/cel/environment"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// The namespaces the requests go to, by their labels.
var (
	plainNamespace  = map[string]string{"kubernetes.io/metadata.name": "work"}
	markedNamespace = map[string]string{"k3sm.io/pod-bounds": "v1"}
	signedNamespace = map[string]string{"k3sm.io/pod-bounds": "v1", "k3sm.io/require-signature": "signed"}
)

// boundsRequest is an admission request for a Pod, a Service, an EndpointSlice, a Secret, an
// Ingress, a Helm chart object, a Binding or a TokenRequest in a namespace with the labels
// ns, or for a Namespace, which has no ns. It is a CREATE unless old is set. A Binding goes to
// pods/binding, or to bindings when subResource is empty.
// user is who sends it, "tester" when empty, groups are that user's, and authz is what the policy's authorizer
// variable asks.
type boundsRequest struct {
	ns          map[string]string
	obj, old    runtime.Object
	subResource string
	user        string
	groups      []string
	authz       authorizer.UnconditionalAuthorizer
}

// boundsRefusal is one rule's refusal and the text it gives.
type boundsRefusal struct{ id, message string }

// boundsPolicy is a policy read back after it was provisioned, compiled as the
// apiserver compiles it.
type boundsPolicy struct {
	arms     []string // what it matches, as matchArms lists it
	selector labels.Selector
	matcher  matchconditions.Matcher // nil when the policy has no match condition
	compiled *vmFitCompiled
	ids      []string
}

// compileBoundsPolicy compiles the policy that provision lays down under policyName,
// whose rules are bounds, with the selector of its binding.
func compileBoundsPolicy(t *testing.T, provision func(context.Context, kubernetes.Interface) error, policyName string, bounds []namespaceBound) *boundsPolicy {
	t.Helper()
	ctx := context.Background()
	cs := fake.NewClientset()
	if err := provision(ctx, cs); err != nil {
		t.Fatalf("provision: %v", err)
	}
	pol, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, policyName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	binding, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, policyName+"-binding", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get binding: %v", err)
	}
	selector := labels.Everything()
	if binding.Spec.MatchResources != nil {
		if selector, err = metav1.LabelSelectorAsSelector(binding.Spec.MatchResources.NamespaceSelector); err != nil {
			t.Fatalf("namespace selector: %v", err)
		}
	}
	if len(pol.Spec.Validations) != len(bounds) {
		t.Fatalf("%s has %d validations, want %d", policyName, len(pol.Spec.Validations), len(bounds))
	}
	p := &boundsPolicy{
		arms:     matchArms(pol.Spec.MatchConstraints),
		selector: selector,
		compiled: compileVMFit(t, pol.Spec.Variables, nil, pol.Spec.Validations),
	}
	for _, b := range bounds {
		p.ids = append(p.ids, b.id)
	}
	if conds := pol.Spec.MatchConditions; len(conds) > 0 {
		// A compiler with no variables, which is what the apiserver checks a match
		// condition with before it stores the policy.
		accessors := make([]plugincel.ExpressionAccessor, len(conds))
		for i := range conds {
			accessors[i] = (*matchconditions.MatchCondition)(&conds[i])
		}
		match := plugincel.NewConditionCompiler(environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())).
			CompileCondition(accessors, plugincel.OptionalVariableDeclarations{HasAuthorizer: true}, environment.StoredExpressions)
		if errs := match.CompilationErrors(); len(errs) > 0 {
			t.Fatalf("match conditions do not compile: %v", errs)
		}
		p.matcher = matchconditions.NewMatcher(match, pol.Spec.FailurePolicy, "policy", "validate", pol.Name)
	}
	return p
}

// matchArms lists each operation and resource that m matches, as
// "UPDATE pods/ephemeralcontainers", or "CREATE ingresses.networking.k8s.io" for a
// resource outside the core group.
func matchArms(m *admissionregistrationv1.MatchResources) []string {
	var arms []string
	for _, r := range m.ResourceRules {
		for _, op := range r.Operations {
			for _, group := range r.APIGroups {
				for _, res := range r.Resources {
					arms = append(arms, armOf(op, group, res))
				}
			}
		}
	}
	return arms
}

func armOf(op admissionregistrationv1.OperationType, group, resource string) string {
	arm := string(op) + " " + resource
	if group != "" {
		arm += "." + group
	}
	return arm
}

// review takes the apiserver's steps for one request: the resource rules, the
// binding's selector, the match conditions, the validations, the messages. judged is
// false when anything before the validations left the request out. Refusals are in rule
// order, and the first is the one the apiserver reports.
func (p *boundsPolicy) review(t *testing.T, req boundsRequest) (judged bool, refused []boundsRefusal) {
	t.Helper()
	if !p.selector.Matches(labels.Set(req.ns)) {
		return false, nil
	}
	ctx := context.Background()
	var (
		gvk  schema.GroupVersionKind
		gvr  schema.GroupVersionResource
		meta metav1.Object
	)
	switch o := req.obj.(type) {
	case *corev1.Pod:
		gvk, gvr, meta = vmFitPodGVK, vmFitPodGVR, o
	case *corev1.Service:
		gvk = schema.GroupVersionKind{Version: "v1", Kind: "Service"}
		gvr = schema.GroupVersionResource{Version: "v1", Resource: "services"}
		meta = o
	case *discoveryv1.EndpointSlice:
		gvk = schema.GroupVersionKind{Group: "discovery.k8s.io", Version: "v1", Kind: "EndpointSlice"}
		gvr = schema.GroupVersionResource{Group: "discovery.k8s.io", Version: "v1", Resource: "endpointslices"}
		meta = o
	case *corev1.Secret:
		gvk = schema.GroupVersionKind{Version: "v1", Kind: "Secret"}
		gvr = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
		meta = o
	case *networkingv1.Ingress:
		gvk = schema.GroupVersionKind{Group: "networking.k8s.io", Version: "v1", Kind: "Ingress"}
		gvr = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"}
		meta = o
	case *unstructured.Unstructured:
		// A custom resource, or a built-in one without the fields a typed object always
		// has. The plural of each one sent here is the lower-case kind with an s.
		gvk = o.GroupVersionKind()
		gvr = gvk.GroupVersion().WithResource(strings.ToLower(gvk.Kind) + "s")
		meta = o
	case *corev1.Namespace:
		gvk = schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}
		gvr = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
		meta = o
	case *corev1.Binding:
		gvk = schema.GroupVersionKind{Version: "v1", Kind: "Binding"}
		gvr = schema.GroupVersionResource{Version: "v1", Resource: "bindings"}
		if req.subResource != "" {
			gvr = vmFitPodGVR
		}
		meta = o
	case *authenticationv1.TokenRequest:
		// The kind and the resource it is sent to are in different API groups.
		gvk = schema.GroupVersionKind{Group: "authentication.k8s.io", Version: "v1", Kind: "TokenRequest"}
		gvr = schema.GroupVersionResource{Version: "v1", Resource: "serviceaccounts"}
		meta = o
	default:
		t.Fatalf("no request for a %T", req.obj)
	}
	op, options := admission.Create, runtime.Object(&metav1.CreateOptions{})
	if req.old != nil {
		op, options = admission.Update, &metav1.UpdateOptions{}
	}
	resource := gvr.Resource
	if req.subResource != "" {
		resource += "/" + req.subResource
	}
	if !slices.Contains(p.arms, armOf(admissionregistrationv1.OperationType(op), gvr.Group, resource)) {
		return false, nil
	}
	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), discoveryv1.AddToScheme(scheme), networkingv1.AddToScheme(scheme), authenticationv1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	attrs, err := admission.NewVersionedAttributes(
		admission.NewAttributesRecord(req.obj, req.old, gvk, meta.GetNamespace(), meta.GetName(), gvr,
			req.subResource, op, options, false, &user.DefaultInfo{Name: cmp.Or(req.user, "tester"), Groups: req.groups}),
		gvk, admission.NewObjectInterfacesFromScheme(scheme))
	if err != nil {
		t.Fatalf("versioned attributes: %v", err)
	}
	if p.matcher != nil {
		res := p.matcher.Match(ctx, attrs, nil, req.authz)
		if res.Error != nil {
			t.Fatalf("a match condition error refuses the request under Fail: %v", res.Error)
		}
		if !res.Matches {
			return false, nil
		}
	}
	var namespace *corev1.Namespace // null in CEL for a request on a Namespace itself
	if gvk.Kind != "Namespace" {
		namespace = plugincel.CreateNamespaceObject(&corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: meta.GetNamespace(), Labels: req.ns},
		})
	}
	request := plugincel.CreateAdmissionRequest(attrs.Attributes, metav1.GroupVersionResource(gvr), metav1.GroupVersionKind(gvk))
	results, left, err := p.compiled.validations.ForInput(ctx, attrs, request, plugincel.OptionalVariableBindings{Authorizer: req.authz}, namespace, celconfig.RuntimeCELCostBudget)
	if err != nil {
		t.Fatalf("validations: %v", err)
	}
	messages, _, err := p.compiled.messages.ForInput(ctx, attrs, request, plugincel.OptionalVariableBindings{}, namespace, left)
	if err != nil {
		t.Fatalf("message expressions: %v", err)
	}
	for i, r := range results {
		if r.Error != nil {
			t.Fatalf("%s: an evaluation error refuses the request under Fail: %v", p.ids[i], r.Error)
		}
		if r.EvalResult != celtypes.True {
			refused = append(refused, boundsRefusal{p.ids[i], vmFitMessage(messages[i], p.compiled.rules[i])})
		}
	}
	return true, refused
}

// boundsPod is a Pod that every bound admits, changed by mutate.
func boundsPod(mutate ...func(*corev1.Pod)) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "work"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: "registry.example/app:1"}}},
	}
	for _, m := range mutate {
		m(pod)
	}
	return pod
}

func boundsService(mutate ...func(*corev1.Service)) *corev1.Service {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "work"},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Ports: []corev1.ServicePort{{Port: 80}}},
	}
	for _, m := range mutate {
		m(svc)
	}
	return svc
}

func withServiceType(typ corev1.ServiceType) func(*corev1.Service) {
	return func(s *corev1.Service) { s.Spec.Type = typ }
}

func withExternalIPs(ips ...string) func(*corev1.Service) {
	return func(s *corev1.Service) { s.Spec.ExternalIPs = ips }
}

func withServicePorts(ports ...corev1.ServicePort) func(*corev1.Service) {
	return func(s *corev1.Service) { s.Spec.Ports = ports }
}

// boundsIngress is an Ingress that sends everything to the Service backend.
func boundsIngress(backend string, mutate ...func(*networkingv1.Ingress)) *networkingv1.Ingress {
	class := "k3sm"
	ing := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "i", Namespace: "work"},
		Spec: networkingv1.IngressSpec{
			IngressClassName: &class,
			DefaultBackend: &networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
				Name: backend, Port: networkingv1.ServiceBackendPort{Number: 80},
			}},
		},
	}
	for _, m := range mutate {
		m(ing)
	}
	return ing
}

// boundsChart is a Helm chart object of the given kind.
func boundsChart(kind string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "helm.k3sm.io/v1",
		"kind":       kind,
		"metadata":   map[string]any{"name": "c", "namespace": "work"},
		"spec":       map[string]any{},
	}}
}

func withSpec(set func(*corev1.PodSpec)) func(*corev1.Pod) {
	return func(p *corev1.Pod) { set(&p.Spec) }
}

func withRuntimeClass(name string) func(*corev1.Pod) {
	return withSpec(func(s *corev1.PodSpec) { s.RuntimeClassName = &name })
}

func withPodAnnotation(key, value string) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		if p.Annotations == nil {
			p.Annotations = map[string]string{}
		}
		p.Annotations[key] = value
	}
}

func withPorts(ports ...corev1.ContainerPort) func(*corev1.Pod) {
	return withSpec(func(s *corev1.PodSpec) { s.Containers[0].Ports = ports })
}

func withInitPorts(ports ...corev1.ContainerPort) func(*corev1.Pod) {
	return withSpec(func(s *corev1.PodSpec) {
		s.InitContainers = []corev1.Container{{Name: "init", Image: "registry.example/init:1", Ports: ports}}
	})
}

func withEphemeral(image string, ports ...corev1.ContainerPort) func(*corev1.Pod) {
	return withSpec(func(s *corev1.PodSpec) {
		s.EphemeralContainers = []corev1.EphemeralContainer{{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: image, Ports: ports},
		}}
	})
}

func projectedSrc(sources ...corev1.VolumeProjection) corev1.VolumeSource {
	return corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: sources}}
}

// judgesAgree compares PodBoundRefusals, the pod rules in Go, with refused, what the
// provisioned CEL answered. Only the CREATE of a Pod has both answers.
func judgesAgree(t *testing.T, req boundsRequest, refused []boundsRefusal) {
	t.Helper()
	if !createsPod(req) {
		return
	}
	var want []PodBoundRefusal
	for _, r := range refused {
		want = append(want, PodBoundRefusal{Bound: r.id, Reason: r.message})
	}
	if got := PodBoundRefusals(req.obj.(*corev1.Pod), req.ns); !slices.Equal(got, want) {
		t.Errorf("PodBoundRefusals = %v,\n  the policy says %v", got, want)
	}
}

func createsPod(req boundsRequest) bool {
	_, pod := req.obj.(*corev1.Pod)
	return pod && req.old == nil
}

// hostPathOfType is a hostPath volume of the given type.
func hostPathOfType(typ corev1.HostPathType) corev1.VolumeSource {
	return corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/data", Type: &typ}}
}

// TestNamespaceBoundsRefuseEachBound evaluates the provisioned policies with the
// apiserver's own compiler, evaluators and matcher against typed objects. Each bound
// refuses its shape with its own message, and the nearest legal shape is admitted.
func TestNamespaceBoundsRefuseEachBound(t *testing.T) {
	pods := compileBoundsPolicy(t, ProvisionNamespaceBounds, "k3sm-namespace-pod-bounds", namespacePodBounds())
	services := compileBoundsPolicy(t, ProvisionNamespaceBounds, "k3sm-namespace-service-bounds", namespaceServiceBounds())
	ingresses := compileBoundsPolicy(t, ProvisionNamespaceBounds, "k3sm-namespace-ingress-bounds", namespaceIngressBounds())
	charts := compileBoundsPolicy(t, ProvisionNamespaceBounds, "k3sm-namespace-chart-bounds", namespaceChartBounds())
	review := func(t *testing.T, req boundsRequest) (bool, []boundsRefusal) {
		t.Helper()
		switch req.obj.(type) {
		case *corev1.Service:
			return services.review(t, req)
		case *networkingv1.Ingress:
			return ingresses.review(t, req)
		case *unstructured.Unstructured:
			return charts.review(t, req)
		default:
			return pods.review(t, req)
		}
	}

	const (
		msgHostPath     = "this namespace has pod bounds: a hostPath volume is refused on a pod without the bounds stamp and its node selector"
		msgHostPathType = "this namespace has pod bounds: a hostPath volume must be a directory"
		msgSource       = "this namespace has pod bounds: volume data uses a source that is refused here"
		msgHostNS       = "this namespace has pod bounds: hostNetwork, hostPID and hostIPC are refused"
		msgHostPort     = "this namespace has pod bounds: hostPort is refused"
		msgClass        = "this namespace has pod bounds: runtimeClassName other is refused"
		msgSignedClass  = "this namespace requires signed start programs: a RuntimeClass is refused"
		msgToken        = "this namespace has pod bounds: an API token is refused; set automountServiceAccountToken: false on the Pod or on its ServiceAccount"
		msgPriority     = "this namespace has pod bounds: system priority classes are refused"
		msgHostBinary   = "this namespace requires signed start programs: a host binary image is refused"
		msgServiceType  = "this namespace has pod bounds: Services of type LoadBalancer and NodePort are refused"
		msgExternalIPs  = "this namespace has pod bounds: externalIPs are refused"
		msgPorts        = "this namespace has pod bounds: a Service that publishes outside the cluster can take no new port"
		msgIngress      = "this namespace has pod bounds: an Ingress is refused"
		msgChart        = "this namespace has pod bounds: HelmChart and HelmChartConfig are refused"
		msgSourceKey    = "this namespace has pod bounds: annotation kubernetes.io/config.source is refused"
		msgMirrorKey    = "this namespace has pod bounds: annotation kubernetes.io/config.mirror is refused"
		sourceKey       = "kubernetes.io/config.source"
		mirrorKey       = "kubernetes.io/config.mirror"
		msgToolchain    = "this namespace has pod bounds: annotation k3sm.io/xcode-toolchain is refused"
		msgDyldInsert   = "this namespace has pod bounds: annotation k3sm.io/dyld-insert-libraries is refused"
		msgEgress       = "this namespace has pod bounds: annotation k3sm.io/internet-egress is refused"
		toolchainKey    = "k3sm.io/xcode-toolchain"
		dyldInsertKey   = "k3sm.io/dyld-insert-libraries"
		egressKey       = "k3sm.io/internet-egress"
		registryImage   = "registry.example/debug:1"
		ephemeralUpdate = "ephemeralcontainers"
		statusUpdate    = "status"
	)
	withRunning := func(p *corev1.Pod) { p.Status.Phase = corev1.PodRunning }
	hostPort := corev1.ContainerPort{ContainerPort: 80, HostPort: 8080}
	token := corev1.VolumeProjection{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}}
	audienceToken := corev1.VolumeProjection{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token", Audience: "vault"}}
	projectedConfig := corev1.VolumeProjection{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: corev1.LocalObjectReference{Name: "cm"}}}
	csiSrc := corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "csi.example"}}
	nfsSrc := corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs.example", Path: "/x"}}
	secretSrc := corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "s"}}
	const lb, nodePort = corev1.ServiceTypeLoadBalancer, corev1.ServiceTypeNodePort
	http := corev1.ServicePort{Name: "http", Protocol: corev1.ProtocolTCP, Port: 80, NodePort: 30080}
	https := corev1.ServicePort{Name: "https", Protocol: corev1.ProtocolTCP, Port: 443, NodePort: 30443}
	httpAs := func(change func(*corev1.ServicePort)) corev1.ServicePort {
		p := http
		change(&p)
		return p
	}
	downwardSrc := corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{}}

	// A Pod stored before its namespace was marked, holding every grant.
	stored := func(mutate ...func(*corev1.Pod)) *corev1.Pod {
		return boundsPod(append([]func(*corev1.Pod){
			withVolume("data", hostPathSrc),
			withVolume("token", projectedSrc(token)),
			withPorts(hostPort),
			withRuntimeClass("other"),
			withSpec(func(s *corev1.PodSpec) {
				s.HostNetwork = true
				s.PriorityClassName = "system-node-critical"
			}),
		}, mutate...)...)
	}

	// ids lists every rule that refuses, in order; message is what the first one says.
	refusals := []struct {
		name    string
		ids     []string
		message string
		req     boundsRequest
	}{
		{"hostPath volume", []string{"P1"}, msgHostPath, boundsRequest{ns: markedNamespace, obj: boundsPod(withVolume("data", hostPathSrc))}},
		{"hostPath socket on a stamped Pod", []string{"P11"}, msgHostPathType, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(boundsStampKey, "v1"), withNodeSelector(map[string]string{boundsCapableKey: "shares"}), withVolume("ok", hostPathSrc), withVolume("data", hostPathOfType(corev1.HostPathSocket)))}},
		{"inline CSI volume", []string{"P2"}, msgSource, boundsRequest{ns: markedNamespace, obj: boundsPod(withVolume("data", csiSrc))}},
		{"NFS volume after a legal one", []string{"P2"}, msgSource, boundsRequest{ns: markedNamespace, obj: boundsPod(withVolume("ok", configMapSrc), withVolume("data", nfsSrc))}},
		{"hostNetwork", []string{"P3"}, msgHostNS, boundsRequest{ns: markedNamespace, obj: boundsPod(withSpec(func(s *corev1.PodSpec) { s.HostNetwork = true }))}},
		{"hostPID", []string{"P3"}, msgHostNS, boundsRequest{ns: markedNamespace, obj: boundsPod(withSpec(func(s *corev1.PodSpec) { s.HostPID = true }))}},
		{"hostIPC", []string{"P3"}, msgHostNS, boundsRequest{ns: markedNamespace, obj: boundsPod(withSpec(func(s *corev1.PodSpec) { s.HostIPC = true }))}},
		{"hostPort on a container", []string{"P4"}, msgHostPort, boundsRequest{ns: markedNamespace, obj: boundsPod(withPorts(corev1.ContainerPort{ContainerPort: 81}, hostPort))}},
		{"hostPort on an init container", []string{"P4"}, msgHostPort, boundsRequest{ns: markedNamespace, obj: boundsPod(withInitPorts(hostPort))}},
		{"hostPort on an ephemeral container", []string{"P4"}, msgHostPort, boundsRequest{ns: markedNamespace, obj: boundsPod(withEphemeral(registryImage, hostPort))}},
		{"another RuntimeClass", []string{"P5"}, msgClass, boundsRequest{ns: markedNamespace, obj: boundsPod(withRuntimeClass("other"))}},
		{"another RuntimeClass, signed", []string{"P5"}, msgSignedClass, boundsRequest{ns: signedNamespace, obj: boundsPod(withRuntimeClass("other"))}},
		{"the vm RuntimeClass, signed", []string{"P5"}, msgSignedClass, boundsRequest{ns: signedNamespace, obj: boundsPod(withRuntimeClass("vm"))}},
		{"projected API token", []string{"P7"}, msgToken, boundsRequest{ns: markedNamespace, obj: boundsPod(withVolume("data", projectedSrc(projectedConfig, token)))}},
		{"projected token for another audience", []string{"P7"}, msgToken, boundsRequest{ns: markedNamespace, obj: boundsPod(withVolume("data", projectedSrc(audienceToken)))}},
		{"toolchain annotation", []string{"P8"}, msgToolchain, boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation(toolchainKey, "true"))}},
		{"library insertion annotation", []string{"P8"}, msgDyldInsert, boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation(dyldInsertKey, "/x.dylib"))}},
		{"egress annotation with an empty value", []string{"P8"}, msgEgress, boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation(egressKey, ""))}},
		{"annotation added by an update", []string{"P8"}, msgEgress, boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation(egressKey, "true")), old: boundsPod()}},
		{"annotation added by a status write", []string{"P8"}, msgEgress, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(egressKey, "true"), withRunning), old: boundsPod(), subResource: statusUpdate}},
		{"second annotation added by a status write", []string{"P8"}, msgEgress, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(toolchainKey, "true"), withPodAnnotation(egressKey, "true")),
			old: boundsPod(withPodAnnotation(toolchainKey, "true")), subResource: statusUpdate}},
		{"annotation given another value by a status write", []string{"P8"}, msgEgress, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(egressKey, "true")), old: boundsPod(withPodAnnotation(egressKey, "false")), subResource: statusUpdate}},
		{"static Pod annotation", []string{"P8"}, msgSourceKey, boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation(sourceKey, "file"))}},
		{"mirror Pod annotation", []string{"P8"}, msgMirrorKey, boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation(mirrorKey, "x"))}},
		{"static Pod annotation added by an update", []string{"P8"}, msgSourceKey, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(sourceKey, "file")), old: boundsPod()}},
		{"mirror Pod annotation added by an update", []string{"P8"}, msgMirrorKey, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(mirrorKey, "x")), old: boundsPod()}},
		{"static Pod annotation added by a status write", []string{"P8"}, msgSourceKey, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(sourceKey, "file"), withRunning), old: boundsPod(), subResource: statusUpdate}},
		{"mirror Pod annotation added by a status write", []string{"P8"}, msgMirrorKey, boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(mirrorKey, "x"), withRunning), old: boundsPod(), subResource: statusUpdate}},
		{"every grant at once", []string{"P1", "P3", "P4", "P5", "P7", "P9"}, msgHostPath, boundsRequest{ns: markedNamespace, obj: stored()}},
		{"system priority class", []string{"P9"}, msgPriority, boundsRequest{ns: markedNamespace, obj: boundsPod(withSpec(func(s *corev1.PodSpec) { s.PriorityClassName = "system-node-critical" }))}},
		{"native image, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withImages("native"))}},
		{"absolute path image, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withImages(registryImage, "/bin/sleep"))}},
		{"empty image, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withImages(""))}},
		{"host binary init container, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withInit("native"))}},
		{"host binary ephemeral container, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withEphemeral("/bin/sh")), old: boundsPod(), subResource: ephemeralUpdate}},
		{"host binary ephemeral container of a whole Pod, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withEphemeral("/bin/sh"))}},
		{"image edit to a host binary, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withImages("native")), old: boundsPod(withImages(registryImage))}},
		{"init image edit to a host binary, signed", []string{"P10"}, msgHostBinary, boundsRequest{ns: signedNamespace, obj: boundsPod(withInit("native")), old: boundsPod(withInit(registryImage))}},
		{"a mark with an unknown value still bounds", []string{"P3"}, msgHostNS, boundsRequest{ns: map[string]string{"k3sm.io/pod-bounds": "v9"}, obj: boundsPod(withSpec(func(s *corev1.PodSpec) { s.HostPID = true }))}},
		{"an unknown signature value still asks for one", []string{"P10"}, msgHostBinary, boundsRequest{ns: map[string]string{"k3sm.io/pod-bounds": "v1", "k3sm.io/require-signature": ""}, obj: boundsPod(withImages("native"))}},
		{"LoadBalancer Service", []string{"S1"}, msgServiceType, boundsRequest{ns: markedNamespace, obj: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer))}},
		{"NodePort Service", []string{"S1"}, msgServiceType, boundsRequest{ns: markedNamespace, obj: boundsService(withServiceType(corev1.ServiceTypeNodePort))}},
		{"Service updated to LoadBalancer", []string{"S1"}, msgServiceType, boundsRequest{ns: markedNamespace, obj: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer)), old: boundsService()}},
		{"externalIPs", []string{"S2"}, msgExternalIPs, boundsRequest{ns: markedNamespace, obj: boundsService(withExternalIPs("192.0.2.1"))}},
		{"externalIPs added by an update", []string{"S2"}, msgExternalIPs, boundsRequest{ns: markedNamespace, obj: boundsService(withExternalIPs("192.0.2.1")), old: boundsService()}},
		{"NodePort Service updated to LoadBalancer", []string{"S1"}, msgServiceType, boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer)), old: boundsService(withServiceType(corev1.ServiceTypeNodePort))}},
		{"another external IP on a Service that has one", []string{"S2"}, msgExternalIPs, boundsRequest{ns: markedNamespace,
			obj: boundsService(withExternalIPs("192.0.2.1", "192.0.2.2")), old: boundsService(withExternalIPs("192.0.2.1"))}},
		{"an external IP replaced by another", []string{"S2"}, msgExternalIPs, boundsRequest{ns: markedNamespace,
			obj: boundsService(withExternalIPs("192.0.2.2")), old: boundsService(withExternalIPs("192.0.2.1"))}},
		{"externalIPs added to a stored LoadBalancer Service", []string{"S2"}, msgExternalIPs, boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer), withExternalIPs("192.0.2.1")),
			old: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer))}},
		{"a port added to a stored LoadBalancer Service", []string{"S3"}, msgPorts, boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(lb), withServicePorts(http, https)), old: boundsService(withServiceType(lb), withServicePorts(http))}},
		{"a port added to a stored NodePort Service", []string{"S3"}, msgPorts, boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(nodePort), withServicePorts(http, https)), old: boundsService(withServiceType(nodePort), withServicePorts(http))}},
		{"a port added to a stored Service with externalIPs", []string{"S3"}, msgPorts, boundsRequest{ns: markedNamespace,
			obj: boundsService(withExternalIPs("192.0.2.1"), withServicePorts(corev1.ServicePort{Port: 80}, corev1.ServicePort{Port: 443})),
			old: boundsService(withExternalIPs("192.0.2.1"))}},
		{"another port number on a stored LoadBalancer Service", []string{"S3"}, msgPorts, boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(lb), withServicePorts(httpAs(func(p *corev1.ServicePort) { p.Port = 8080 }))),
			old: boundsService(withServiceType(lb), withServicePorts(http))}},
		{"another protocol on a stored LoadBalancer Service", []string{"S3"}, msgPorts, boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(lb), withServicePorts(httpAs(func(p *corev1.ServicePort) { p.Protocol = corev1.ProtocolUDP }))),
			old: boundsService(withServiceType(lb), withServicePorts(http))}},
		{"another node port on a stored NodePort Service", []string{"S3"}, msgPorts, boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(nodePort), withServicePorts(httpAs(func(p *corev1.ServicePort) { p.NodePort = 30081 }))),
			old: boundsService(withServiceType(nodePort), withServicePorts(http))}},
		{"an Ingress", []string{"I1"}, msgIngress, boundsRequest{ns: markedNamespace, obj: boundsIngress("web")}},
		{"a stored Ingress given another backend", []string{"I1"}, msgIngress, boundsRequest{ns: markedNamespace, obj: boundsIngress("api"), old: boundsIngress("web")}},
		{"a HelmChart", []string{"H1"}, msgChart, boundsRequest{ns: markedNamespace, obj: boundsChart("HelmChart")}},
		{"a HelmChartConfig", []string{"H1"}, msgChart, boundsRequest{ns: markedNamespace, obj: boundsChart("HelmChartConfig")}},
	}
	covered, judgedInGo := map[string]bool{}, map[string]bool{}
	for _, tt := range refusals {
		covered[tt.ids[0]] = true
		judgedInGo[tt.ids[0]] = judgedInGo[tt.ids[0]] || createsPod(tt.req)
		t.Run("refused/"+tt.name, func(t *testing.T) {
			judged, refused := review(t, tt.req)
			if !judged {
				t.Fatal("the request was not evaluated")
			}
			var ids []string
			for _, r := range refused {
				ids = append(ids, r.id)
			}
			if !slices.Equal(ids, tt.ids) {
				t.Fatalf("refused by %v, want %v", refused, tt.ids)
			}
			if refused[0].message != tt.message {
				t.Errorf("message = %q,\n     want %q", refused[0].message, tt.message)
			}
			judgesAgree(t, tt.req, refused)
		})
	}
	for _, b := range namespacePodBounds() {
		if b.judge == nil {
			t.Errorf("%s has no judge in Go", b.id)
		}
		if !judgedInGo[b.id] {
			t.Errorf("no created Pod has %s refuse first, so its judge is not compared", b.id)
		}
	}
	for _, id := range []string{"P1", "P2", "P3", "P4", "P5", "P7", "P8", "P9", "P10", "P11", "S1", "S2", "S3", "I1", "H1"} {
		if !covered[id] {
			t.Errorf("no case has %s refuse first", id)
		}
	}

	withServiceFinalizer := func(s *corev1.Service) { s.Finalizers = []string{"example.com/hold"} }
	withServiceAnnotation := func(s *corev1.Service) { s.Annotations = map[string]string{"example.com/note": "x"} }
	withIngressFinalizer := func(i *networkingv1.Ingress) { i.Finalizers = []string{"example.com/hold"} }
	withIngressLabel := func(i *networkingv1.Ingress) { i.Labels = map[string]string{"example.com/note": "x"} }
	withStoredImage := withSpec(func(s *corev1.PodSpec) { s.Containers[0].Image = "registry.example/app:2" })

	admitted := []struct {
		name string
		req  boundsRequest
	}{
		{"a plain Pod", boundsRequest{ns: markedNamespace, obj: boundsPod()}},
		{"a plain Pod, signed", boundsRequest{ns: signedNamespace, obj: boundsPod()}},
		{"a PersistentVolumeClaim", boundsRequest{ns: markedNamespace, obj: boundsPod(withVolume("data", pvcSrc))}},
		{"the other listed sources", boundsRequest{ns: markedNamespace, obj: boundsPod(
			withVolume("a", configMapSrc), withVolume("b", secretSrc), withVolume("c", emptyDirSrc("")), withVolume("d", downwardSrc))}},
		{"a projected volume with no token source", boundsRequest{ns: markedNamespace, obj: boundsPod(withVolume("data", projectedSrc(projectedConfig)))}},
		{"hostPort 0", boundsRequest{ns: markedNamespace, obj: boundsPod(withPorts(corev1.ContainerPort{ContainerPort: 80, HostPort: 0}))}},
		{"the vm RuntimeClass, not signed", boundsRequest{ns: markedNamespace, obj: boundsPod(withRuntimeClass("vm"))}},
		{"an empty runtimeClassName, signed", boundsRequest{ns: signedNamespace, obj: boundsPod(withRuntimeClass(""))}},
		{"an unrelated annotation", boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation("example.com/note", "k3sm.io/internet-egress"))}},
		{"another annotation the kubelet writes", boundsRequest{ns: markedNamespace, obj: boundsPod(withPodAnnotation("kubernetes.io/config.hash", "x"))}},
		{"a status write that keeps a stored static Pod annotation", boundsRequest{ns: markedNamespace,
			obj: boundsPod(withPodAnnotation(sourceKey, "file"), withPodAnnotation("example.com/note", "x"), withRunning),
			old: boundsPod(withPodAnnotation(sourceKey, "file")), subResource: statusUpdate}},
		{"priority class system without the dash", boundsRequest{ns: markedNamespace, obj: boundsPod(withSpec(func(s *corev1.PodSpec) { s.PriorityClassName = "system" }))}},
		{"host binary images, not signed", boundsRequest{ns: markedNamespace, obj: boundsPod(withImages("native", "/bin/sleep"))}},
		{"registry images that look like native, signed", boundsRequest{ns: signedNamespace, obj: boundsPod(withImages("native:1", "registry.example/native"))}},
		{"a registry ephemeral container, signed", boundsRequest{ns: signedNamespace, obj: boundsPod(withEphemeral(registryImage)), old: boundsPod(), subResource: ephemeralUpdate}},
		{"an image edit of a stored Pod", boundsRequest{ns: markedNamespace, obj: stored(withStoredImage), old: stored()}},
		{"kubectl debug on a stored Pod", boundsRequest{ns: markedNamespace,
			obj: stored(withPodAnnotation(egressKey, "true"), withEphemeral(registryImage)),
			old: stored(withPodAnnotation(egressKey, "true")), subResource: ephemeralUpdate}},
		{"a status write that adds another annotation to a stored host binary Pod, signed", boundsRequest{ns: signedNamespace,
			obj: stored(withImages("native"), withPodAnnotation(egressKey, "true"), withPodAnnotation("example.com/note", "x"), withRunning),
			old: stored(withImages("native"), withPodAnnotation(egressKey, "true")), subResource: statusUpdate}},
		{"a refused annotation removed by a status write", boundsRequest{ns: markedNamespace,
			obj: boundsPod(withRunning), old: boundsPod(withPodAnnotation(egressKey, "true")), subResource: statusUpdate}},
		{"a refused annotation removed", boundsRequest{ns: markedNamespace, obj: boundsPod(), old: boundsPod(withPodAnnotation(egressKey, "true"))}},
		{"a ClusterIP Service", boundsRequest{ns: markedNamespace, obj: boundsService()}},
		{"a Service with no type", boundsRequest{ns: markedNamespace, obj: boundsService(withServiceType(""))}},
		{"an ExternalName Service", boundsRequest{ns: markedNamespace, obj: boundsService(withServiceType(corev1.ServiceTypeExternalName))}},
		{"an empty externalIPs list", boundsRequest{ns: markedNamespace, obj: boundsService(withExternalIPs())}},
		{"a Service updated to ClusterIP", boundsRequest{ns: markedNamespace, obj: boundsService(), old: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer))}},
		{"a finalizer removed from a stored LoadBalancer Service", boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer)),
			old: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer), withServiceFinalizer)}},
		{"an annotation on a stored NodePort Service", boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(corev1.ServiceTypeNodePort), withServiceAnnotation),
			old: boundsService(withServiceType(corev1.ServiceTypeNodePort))}},
		{"a finalizer removed from a stored Service with externalIPs", boundsRequest{ns: markedNamespace,
			obj: boundsService(withExternalIPs("192.0.2.1")), old: boundsService(withExternalIPs("192.0.2.1"), withServiceFinalizer)}},
		{"one of two external IPs removed", boundsRequest{ns: markedNamespace,
			obj: boundsService(withExternalIPs("192.0.2.2")), old: boundsService(withExternalIPs("192.0.2.1", "192.0.2.2"))}},
		{"one of two ports removed from a stored LoadBalancer Service", boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(lb), withServicePorts(https)), old: boundsService(withServiceType(lb), withServicePorts(http, https))}},
		{"a stored NodePort Service pointed at another target port", boundsRequest{ns: markedNamespace,
			obj: boundsService(withServiceType(nodePort), withServicePorts(httpAs(func(p *corev1.ServicePort) { p.Name = "web"; p.TargetPort.IntVal = 8080 }))),
			old: boundsService(withServiceType(nodePort), withServicePorts(http))}},
		{"a port added to a stored ClusterIP Service", boundsRequest{ns: markedNamespace,
			obj: boundsService(withServicePorts(corev1.ServicePort{Port: 80}, corev1.ServicePort{Port: 443})), old: boundsService()}},
		{"a port added as a LoadBalancer Service becomes ClusterIP", boundsRequest{ns: markedNamespace,
			obj: boundsService(withServicePorts(corev1.ServicePort{Port: 80}, corev1.ServicePort{Port: 443})),
			old: boundsService(withServiceType(lb), withServicePorts(http))}},
		{"a finalizer removed from a stored Ingress", boundsRequest{ns: markedNamespace,
			obj: boundsIngress("web"), old: boundsIngress("web", withIngressFinalizer)}},
		{"a label on a stored Ingress", boundsRequest{ns: markedNamespace,
			obj: boundsIngress("web", withIngressLabel), old: boundsIngress("web")}},
	}
	for _, tt := range admitted {
		t.Run("admitted/"+tt.name, func(t *testing.T) {
			judged, refused := review(t, tt.req)
			if !judged {
				t.Fatal("the request was not evaluated, so its admission proves nothing")
			}
			if len(refused) != 0 {
				t.Errorf("refused by %v", refused)
			}
			judgesAgree(t, tt.req, refused)
		})
	}

	withFinalizer := func(p *corev1.Pod) { p.Finalizers = []string{"example.com/hold"} }
	skipped := []struct {
		name string
		req  boundsRequest
	}{
		{"a finalizer write on a stored Pod", boundsRequest{ns: markedNamespace, obj: stored(withFinalizer), old: stored()}},
		{"a finalizer write that leaves a refused annotation", boundsRequest{ns: markedNamespace,
			obj: stored(withPodAnnotation(egressKey, "true"), withFinalizer), old: stored(withPodAnnotation(egressKey, "true"))}},
		{"a finalizer write on a stored host binary Pod, signed", boundsRequest{ns: signedNamespace,
			obj: boundsPod(withImages("native"), withFinalizer), old: boundsPod(withImages("native"))}},
		{"a status write that changes no annotation", boundsRequest{ns: signedNamespace,
			obj: boundsPod(withRunning), old: boundsPod(), subResource: statusUpdate}},
		{"a status write that changes no annotation of a stored Pod", boundsRequest{ns: signedNamespace,
			obj: stored(withImages("native"), withPodAnnotation(egressKey, "true"), withRunning),
			old: stored(withImages("native"), withPodAnnotation(egressKey, "true")), subResource: statusUpdate}},
		{"a Pod with every grant in an unmarked namespace", boundsRequest{ns: plainNamespace, obj: stored()}},
		{"a Pod in a namespace with no labels", boundsRequest{obj: stored()}},
		{"a LoadBalancer Service in an unmarked namespace", boundsRequest{ns: plainNamespace, obj: boundsService(withServiceType(corev1.ServiceTypeLoadBalancer))}},
		{"an Ingress in an unmarked namespace", boundsRequest{ns: plainNamespace, obj: boundsIngress("web")}},
		{"a HelmChart in an unmarked namespace", boundsRequest{ns: plainNamespace, obj: boundsChart("HelmChart")}},
		{"a HelmChartConfig in an unmarked namespace", boundsRequest{ns: plainNamespace, obj: boundsChart("HelmChartConfig")}},
		{"an update of a stored HelmChart", boundsRequest{ns: markedNamespace, obj: boundsChart("HelmChart"), old: boundsChart("HelmChart")}},
	}
	for _, tt := range skipped {
		t.Run("not evaluated/"+tt.name, func(t *testing.T) {
			if judged, refused := review(t, tt.req); judged {
				t.Errorf("the request was evaluated (refused by %v)", refused)
			}
			judgesAgree(t, tt.req, nil)
		})
	}

	// There is no P6: the cluster-wide foreign user policy is the bound on a uid.
	t.Run("a foreign uid is refused by the cluster-wide policy", func(t *testing.T) {
		prg := celProgram(t, foreignUserExpr(allowedTestUID))
		for uid, want := range map[int64]bool{allowedTestUID: true, allowedTestUID + 1: false} {
			out, _, err := prg.Eval(map[string]any{
				"object": foreignUserPod(sc(map[string]any{"runAsUser": uid}), []map[string]any{nil}, nil, nil),
			})
			if err != nil {
				t.Fatalf("eval: %v", err)
			}
			if got := out.Value(); got != want {
				t.Errorf("runAsUser %d: admitted = %v, want %v", uid, got, want)
			}
		}
	})
}

// TestBoundedNamespaceRefusesTokenSecrets evaluates the policy on Secrets: a bounded
// namespace takes no new ServiceAccount token Secret, and a stored one keeps its account
// but can still be finalized.
func TestBoundedNamespaceRefusesTokenSecrets(t *testing.T) {
	policy := compileBoundsPolicy(t, ProvisionNamespaceBounds, "k3sm-namespace-secret-bounds", namespaceSecretBounds())
	const (
		tokenType  = "kubernetes.io/service-account-token"
		nameKey    = "kubernetes.io/service-account.name"
		uidKey     = "kubernetes.io/service-account.uid"
		msgToken   = "this namespace has pod bounds: a ServiceAccount token Secret is refused"
		msgAccount = "this namespace has pod bounds: the ServiceAccount of a token Secret cannot be changed"
	)
	secret := func(typ corev1.SecretType, annotations map[string]string, mutate ...func(*corev1.Secret)) *corev1.Secret {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "work", Annotations: annotations}, Type: typ}
		for _, m := range mutate {
			m(s)
		}
		return s
	}
	held := func(s *corev1.Secret) { s.Finalizers = []string{"example.com/hold"} }
	filled := func(s *corev1.Secret) { s.Data = map[string][]byte{"token": []byte("x")} }
	account := map[string]string{nameKey: "default", uidKey: "1"}

	for _, tt := range []struct {
		name    string
		req     boundsRequest
		skipped bool
		ids     []string
		message string
	}{
		{name: "token Secret", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, map[string]string{nameKey: "default"})}, ids: []string{"K1"}, message: msgToken},
		{name: "token Secret with no annotation", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, nil)}, ids: []string{"K1"}, message: msgToken},
		{name: "token Secret in a signed namespace", req: boundsRequest{ns: signedNamespace, obj: secret(tokenType, account)}, ids: []string{"K1"}, message: msgToken},
		{name: "Opaque Secret turned into a token Secret", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, account), old: secret(corev1.SecretTypeOpaque, account)}, ids: []string{"K1"}, message: msgToken},
		{name: "Secret with no type turned into a token Secret", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, account), old: secret("", nil)}, ids: []string{"K1"}, message: msgToken},
		{name: "account name changed", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, map[string]string{nameKey: "admin", uidKey: "1"}), old: secret(tokenType, account)}, ids: []string{"K2"}, message: msgAccount},
		{name: "account uid changed", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, map[string]string{nameKey: "default", uidKey: "2"}), old: secret(tokenType, account)}, ids: []string{"K2"}, message: msgAccount},
		{name: "account uid removed", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, map[string]string{nameKey: "default"}), old: secret(tokenType, account)}, ids: []string{"K2"}, message: msgAccount},
		{name: "account uid added", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, account), old: secret(tokenType, map[string]string{nameKey: "default"})}, ids: []string{"K2"}, message: msgAccount},
		{name: "every annotation removed", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, nil), old: secret(tokenType, account)}, ids: []string{"K2"}, message: msgAccount},

		{name: "Opaque Secret", req: boundsRequest{ns: markedNamespace, obj: secret(corev1.SecretTypeOpaque, nil, filled)}},
		{name: "Secret with no type", req: boundsRequest{ns: markedNamespace, obj: secret("", nil)}},
		{name: "TLS Secret", req: boundsRequest{ns: markedNamespace, obj: secret(corev1.SecretTypeTLS, nil)}},
		{name: "account annotation changed on an Opaque Secret", req: boundsRequest{ns: markedNamespace, obj: secret(corev1.SecretTypeOpaque, account), old: secret(corev1.SecretTypeOpaque, nil)}},
		{name: "finalizer removed from a stored token Secret", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, account), old: secret(tokenType, account, held)}},
		{name: "finalizer removed from a stored token Secret with no annotation", req: boundsRequest{ns: markedNamespace, obj: secret(tokenType, nil), old: secret(tokenType, nil, held)}},
		{name: "another annotation added to a stored token Secret", req: boundsRequest{ns: markedNamespace,
			obj: secret(tokenType, map[string]string{nameKey: "default", uidKey: "1", "example.com/note": "x"}), old: secret(tokenType, account)}},

		{name: "token Secret in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: secret(tokenType, account)}, skipped: true},
		{name: "account changed in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: secret(tokenType, nil), old: secret(tokenType, account)}, skipped: true},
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

// TestBoundedNamespaceCapsTokenLifetime evaluates the policy on token requests: a bounded
// namespace takes none for a ServiceAccount token of more than a day, and none that the
// apiserver would extend to a year, but from a node.
func TestBoundedNamespaceCapsTokenLifetime(t *testing.T) {
	policy := compileBoundsPolicy(t, ProvisionNamespaceBounds, "k3sm-namespace-token-bounds", namespaceTokenBounds())
	const (
		msgLong     = "this namespace has pod bounds: a ServiceAccount token may be requested for at most 86400 seconds"
		msgExtended = "this namespace has pod bounds: a ServiceAccount token bound to a Pod cannot be requested for exactly 3607 seconds, which the apiserver extends to a year"
	)
	request := func(expirationSeconds *int64) *authenticationv1.TokenRequest {
		return &authenticationv1.TokenRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "work"},
			Spec:       authenticationv1.TokenRequestSpec{ExpirationSeconds: expirationSeconds},
		}
	}
	lifetime := func(seconds int64) *authenticationv1.TokenRequest { return request(&seconds) }
	boundTo := func(kind string, seconds int64) *authenticationv1.TokenRequest {
		r := lifetime(seconds)
		r.Spec.BoundObjectRef = &authenticationv1.BoundObjectReference{Kind: kind, APIVersion: "v1", Name: "p", UID: "1"}
		return r
	}
	nodes := []string{"system:nodes", "system:authenticated"}
	// noField is a request whose spec has no expirationSeconds. A typed request always
	// has the field, which is null when it is not set.
	noField := map[string]any{"spec": map[string]any{}}

	for _, tt := range []struct {
		name    string
		ns      map[string]string
		obj     *authenticationv1.TokenRequest
		user    string   // "tester" when empty
		groups  []string // the user's
		skipped bool
		ids     []string
		message string
	}{
		{name: "one second over a day", ns: markedNamespace, obj: lifetime(86401), ids: []string{"K3"}, message: msgLong},
		{name: "a year", ns: markedNamespace, obj: lifetime(365 * 86400), ids: []string{"K3"}, message: msgLong},
		{name: "the longest the API takes", ns: markedNamespace, obj: lifetime(1 << 32), ids: []string{"K3"}, message: msgLong},
		{name: "a year in a signed namespace", ns: signedNamespace, obj: lifetime(365 * 86400), ids: []string{"K3"}, message: msgLong},
		{name: "a year bound to a Pod, from a node", ns: markedNamespace, obj: boundTo("Pod", 365*86400), user: "system:node:mac-0", groups: nodes, ids: []string{"K3"}, message: msgLong},
		{name: "3607 seconds bound to a Pod", ns: markedNamespace, obj: boundTo("Pod", 3607), ids: []string{"K4"}, message: msgExtended},
		{name: "3607 seconds bound to a Pod, from a user in another group", ns: markedNamespace, obj: boundTo("Pod", 3607), groups: []string{"system:authenticated"}, ids: []string{"K4"}, message: msgExtended},
		{name: "3607 seconds bound to a Pod, from a user only named like a node", ns: markedNamespace, obj: boundTo("Pod", 3607), user: "system:node:mac-0", ids: []string{"K4"}, message: msgExtended},

		{name: "a day", ns: markedNamespace, obj: lifetime(86400)},
		{name: "an hour", ns: markedNamespace, obj: lifetime(3600)},
		{name: "no lifetime", ns: markedNamespace, obj: request(nil)},
		{name: "3607 seconds bound to a Pod, from a node", ns: markedNamespace, obj: boundTo("Pod", 3607), user: "system:node:mac-0", groups: nodes},
		{name: "3606 seconds bound to a Pod", ns: markedNamespace, obj: boundTo("Pod", 3606)},
		{name: "3608 seconds bound to a Pod", ns: markedNamespace, obj: boundTo("Pod", 3608)},
		{name: "3607 seconds, not bound", ns: markedNamespace, obj: lifetime(3607)},
		{name: "3607 seconds bound to a Secret", ns: markedNamespace, obj: boundTo("Secret", 3607)},

		{name: "a year in an unmarked namespace", ns: plainNamespace, obj: lifetime(365 * 86400), skipped: true},
		{name: "3607 seconds bound to a Pod in an unmarked namespace", ns: plainNamespace, obj: boundTo("Pod", 3607), skipped: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			judged, refused := policy.review(t, boundsRequest{ns: tt.ns, obj: tt.obj, subResource: "token", user: tt.user, groups: tt.groups})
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
	t.Run("no lifetime field", func(t *testing.T) {
		out, _, err := celProgram(t, namespaceTokenBounds()[0].validation.Expression).Eval(map[string]any{"object": noField})
		if err != nil {
			t.Fatalf("eval: %v", err)
		}
		if got := out.Value(); got != true {
			t.Errorf("admitted = %v, want true", got)
		}
	})
}

// TestBoundedNamespaceAdmitsNamedShare runs a Pod with a hostPath volume through the stamp
// mutation and then through each policy that judges the CREATE. A directory on a stamped
// Pod is admitted, so that the node can decide it from its shares. A Pod that reaches the
// policies without a valid stamp is refused, and so is every other hostPath type and
// volume source.
func TestBoundedNamespaceAdmitsNamedShare(t *testing.T) {
	expression := boundsStampExpression(t)
	pods := compileBoundsPolicy(t, ProvisionNamespaceBounds, "k3sm-namespace-pod-bounds", namespacePodBounds())
	required := compileBoundsPolicy(t, ProvisionNamespaceBoundsStamp, "k3sm-namespace-bounds-stamp-required", boundsStampRequiredRules())
	check := compileBoundsPolicy(t, ProvisionNamespaceBoundsStamp, "k3sm-namespace-bounds-stamp-check", boundsStampCheckRules())

	// refusedBy is every rule of the three policies that refuses obj, pod bounds first.
	refusedBy := func(t *testing.T, obj *corev1.Pod) []string {
		t.Helper()
		req := boundsRequest{ns: markedNamespace, obj: obj}
		judged, refused := pods.review(t, req)
		if !judged {
			t.Fatal("the pod bounds did not judge the Pod")
		}
		judgesAgree(t, req, refused)
		ids := refusedIDs(refused)
		judged, refused = required.review(t, req)
		if !judged {
			t.Fatal("the policy that needs the stamp did not judge the Pod")
		}
		ids = append(ids, refusedIDs(refused)...)
		judged, refused = check.review(t, req)
		if _, stamped := obj.Annotations[boundsStampKey]; judged != stamped {
			t.Fatalf("the policy that checks a stamp judged the Pod = %v, want %v", judged, stamped)
		}
		return append(ids, refusedIDs(refused)...)
	}
	csiSrc := corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "csi.example"}}
	nfsSrc := corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs.example", Path: "/x"}}

	for _, tt := range []struct {
		name string
		src  corev1.VolumeSource
		ids  []string
	}{
		{"no type", hostPathSrc, nil},
		{"an empty type", hostPathOfType(corev1.HostPathUnset), nil},
		{"Directory", hostPathOfType(corev1.HostPathDirectory), nil},

		{"Socket", hostPathOfType(corev1.HostPathSocket), []string{"P11"}},
		{"DirectoryOrCreate", hostPathOfType(corev1.HostPathDirectoryOrCreate), []string{"P11"}},
		{"File", hostPathOfType(corev1.HostPathFile), []string{"P11"}},
		{"FileOrCreate", hostPathOfType(corev1.HostPathFileOrCreate), []string{"P11"}},
		{"CharDevice", hostPathOfType(corev1.HostPathCharDev), []string{"P11"}},
		{"BlockDevice", hostPathOfType(corev1.HostPathBlockDev), []string{"P11"}},
		{"CSI", csiSrc, []string{"P2"}},
		{"NFS", nfsSrc, []string{"P2"}},
	} {
		t.Run("stamped/"+tt.name, func(t *testing.T) {
			pod := stampPod(t, expression, markedNamespace, boundsPod(withVolume("data", tt.src)))
			if got := pod.Annotations[boundsStampKey]; got != "v1" {
				t.Fatalf("the mutation stamped the Pod %q, want v1", got)
			}
			if got := pod.Spec.NodeSelector[boundsCapableKey]; got != "shares" {
				t.Fatalf("the mutation selects the nodes %q, want shares", got)
			}
			if ids := refusedBy(t, pod); !slices.Equal(ids, tt.ids) {
				t.Errorf("refused by %v, want %v", ids, tt.ids)
			}
		})
	}

	capable := withNodeSelector(map[string]string{boundsCapableKey: "shares"})
	t.Run("stamped/a directory and a socket", func(t *testing.T) {
		pod := stampPod(t, expression, markedNamespace, boundsPod(
			withVolume("ok", hostPathOfType(corev1.HostPathDirectory)), withVolume("data", hostPathOfType(corev1.HostPathSocket))))
		if ids, want := refusedBy(t, pod), []string{"P11"}; !slices.Equal(ids, want) {
			t.Errorf("refused by %v, want %v", ids, want)
		}
	})
	// The mutation leaves an author's own selector entry as it is.
	t.Run("stamped/selects the nodes that do not check shares", func(t *testing.T) {
		pod := stampPod(t, expression, markedNamespace, boundsPod(
			withVolume("data", hostPathSrc), withNodeSelector(map[string]string{boundsCapableKey: "true"})))
		if ids, want := refusedBy(t, pod), []string{"P1", "D1"}; !slices.Equal(ids, want) {
			t.Errorf("refused by %v, want %v", ids, want)
		}
	})
	// Of the pod bounds P1 alone refuses it, also when the policy behind D1 is missing.
	t.Run("stamped by hand with no selector", func(t *testing.T) {
		pod := boundsPod(withVolume("data", hostPathSrc), withPodAnnotation(boundsStampKey, "v1"))
		if _, refused := pods.review(t, boundsRequest{ns: markedNamespace, obj: pod}); !slices.Equal(refusedIDs(refused), []string{"P1"}) {
			t.Errorf("the pod bounds refused by %v, want P1", refused)
		}
		if ids, want := refusedBy(t, pod), []string{"P1", "D1"}; !slices.Equal(ids, want) {
			t.Errorf("refused by %v, want %v", ids, want)
		}
	})
	t.Run("without the mutation", func(t *testing.T) {
		if ids, want := refusedBy(t, boundsPod(withVolume("data", hostPathSrc))), []string{"P1", "D1"}; !slices.Equal(ids, want) {
			t.Errorf("refused by %v, want %v", ids, want)
		}
	})
	t.Run("an unknown stamp", func(t *testing.T) {
		pod := boundsPod(withVolume("data", hostPathSrc), withPodAnnotation(boundsStampKey, "v2"), capable)
		if ids, want := refusedBy(t, pod), []string{"P1", "D1", "D2"}; !slices.Equal(ids, want) {
			t.Errorf("refused by %v, want %v", ids, want)
		}
	})
	t.Run("the stamp removed by an update", func(t *testing.T) {
		stored := stampPod(t, expression, markedNamespace, boundsPod(withVolume("data", hostPathSrc)))
		bare := stored.DeepCopy()
		delete(bare.Annotations, boundsStampKey)
		judged, refused := check.review(t, boundsRequest{ns: markedNamespace, obj: bare, old: stored})
		if ids := refusedIDs(refused); !judged || !slices.Equal(ids, []string{"D3"}) {
			t.Errorf("evaluated = %v, refused by %v, want D3", judged, refused)
		}
	})
}

// TestProvisionNamespaceBounds holds the provisioned objects to their shape, and the
// provisioning to create-or-update.
func TestProvisionNamespaceBounds(t *testing.T) {
	ctx := context.Background()

	t.Run("shape", func(t *testing.T) {
		cs := fake.NewClientset()
		if err := ProvisionNamespaceBounds(ctx, cs); err != nil {
			t.Fatalf("ProvisionNamespaceBounds: %v", err)
		}
		for name, wantMatch := range map[string][]string{
			"k3sm-namespace-pod-bounds":     {"CREATE pods", "UPDATE pods", "UPDATE pods/ephemeralcontainers", "UPDATE pods/status"},
			"k3sm-namespace-service-bounds": {"CREATE services", "UPDATE services"},
			"k3sm-namespace-ingress-bounds": {"CREATE ingresses.networking.k8s.io", "UPDATE ingresses.networking.k8s.io"},
			"k3sm-namespace-secret-bounds":  {"CREATE secrets", "UPDATE secrets"},
			"k3sm-namespace-token-bounds":   {"CREATE serviceaccounts/token"},
			"k3sm-namespace-chart-bounds":   {"CREATE helmcharts.helm.k3sm.io", "CREATE helmchartconfigs.helm.k3sm.io"},
		} {
			pol, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("get policy: %v", err)
			}
			if pol.Labels[managedLabel] != "true" {
				t.Errorf("%s labels = %v", name, pol.Labels)
			}
			if pol.Spec.FailurePolicy == nil || *pol.Spec.FailurePolicy != admissionregistrationv1.Fail {
				t.Errorf("%s failurePolicy = %v, want Fail", name, pol.Spec.FailurePolicy)
			}
			if match := matchArms(pol.Spec.MatchConstraints); !slices.Equal(match, wantMatch) {
				t.Errorf("%s matches %q, want %q", name, match, wantMatch)
			}
			// The static text is what a user reads when a message cannot render.
			for i, v := range pol.Spec.Validations {
				if !strings.HasPrefix(v.Message, "this namespace ") {
					t.Errorf("%s validation %d has the static message %q", name, i, v.Message)
				}
			}
			binding, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, name+"-binding", metav1.GetOptions{})
			if err != nil {
				t.Fatalf("get binding: %v", err)
			}
			if binding.Spec.PolicyName != name || !slices.Equal(binding.Spec.ValidationActions, []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}) {
				t.Errorf("%s binding spec = %+v", name, binding.Spec)
			}
		}
	})

	t.Run("a restart writes only what drifted", func(t *testing.T) {
		fakeAPI := newPopulatedAPIServer()
		cfg := fakeConfig(fakeAPI)
		cfg.ContentType = "application/json"
		cs, err := NewClient(cfg)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		for range 2 {
			if err := ProvisionNamespaceBounds(ctx, cs); err != nil {
				t.Fatalf("ProvisionNamespaceBounds: %v", err)
			}
		}
		if len(fakeAPI.objects) != 12 {
			t.Fatalf("%d objects stored, want 12", len(fakeAPI.objects))
		}
		if len(fakeAPI.updates) != 0 {
			t.Fatalf("an unchanged set was rewritten: %v", fakeAPI.updates)
		}
		drift := map[string]struct {
			field string
			value any
		}{
			"validatingadmissionpolicies/k3sm-namespace-pod-bounds":                   {"failurePolicy", "Ignore"},
			"validatingadmissionpolicies/k3sm-namespace-service-bounds":               {"failurePolicy", "Ignore"},
			"validatingadmissionpolicies/k3sm-namespace-ingress-bounds":               {"failurePolicy", "Ignore"},
			"validatingadmissionpolicies/k3sm-namespace-chart-bounds":                 {"failurePolicy", "Ignore"},
			"validatingadmissionpolicies/k3sm-namespace-secret-bounds":                {"failurePolicy", "Ignore"},
			"validatingadmissionpolicies/k3sm-namespace-token-bounds":                 {"failurePolicy", "Ignore"},
			"validatingadmissionpolicybindings/k3sm-namespace-secret-bounds-binding":  {"matchResources", map[string]any{}},
			"validatingadmissionpolicybindings/k3sm-namespace-token-bounds-binding":   {"matchResources", map[string]any{}},
			"validatingadmissionpolicybindings/k3sm-namespace-pod-bounds-binding":     {"matchResources", map[string]any{}},
			"validatingadmissionpolicybindings/k3sm-namespace-ingress-bounds-binding": {"matchResources", map[string]any{}},
			"validatingadmissionpolicybindings/k3sm-namespace-chart-bounds-binding":   {"validationActions", []any{"Warn"}},
			"validatingadmissionpolicybindings/k3sm-namespace-service-bounds-binding": {"validationActions", []any{"Warn"}},
		}
		for key, d := range drift {
			obj, ok := fakeAPI.objects[key]
			if !ok {
				t.Fatalf("%s was not provisioned", key)
			}
			obj["spec"].(map[string]any)[d.field] = d.value
		}
		for range 2 {
			if err := ProvisionNamespaceBounds(ctx, cs); err != nil {
				t.Fatalf("ProvisionNamespaceBounds on drifted objects: %v", err)
			}
		}
		for key := range drift {
			if fakeAPI.updates[key] != 1 {
				t.Errorf("%s was rewritten %d times, want once", key, fakeAPI.updates[key])
			}
		}
	})

	t.Run("one failure does not keep the other policies out", func(t *testing.T) {
		cs := fake.NewClientset()
		errRefused := errors.New("seeded create failure")
		cs.PrependReactor("create", "validatingadmissionpolicies", func(action k8stesting.Action) (bool, runtime.Object, error) {
			obj, err := metaOf(action)
			if err != nil || obj.GetName() != "k3sm-namespace-pod-bounds" {
				return false, nil, err
			}
			return true, nil, errRefused
		})
		err := ProvisionNamespaceBounds(ctx, cs)
		if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "namespace bounds are not enforced") {
			t.Fatalf("error = %v, want the seeded one, saying the bounds are not enforced", err)
		}
		for _, name := range []string{"k3sm-namespace-service-bounds-binding", "k3sm-namespace-ingress-bounds-binding", "k3sm-namespace-chart-bounds-binding", "k3sm-namespace-secret-bounds-binding", "k3sm-namespace-token-bounds-binding"} {
			if _, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, name, metav1.GetOptions{}); err != nil {
				t.Errorf("%s was not provisioned: %v", name, err)
			}
		}
	})
}

// metaOf returns the object a create action carries.
func metaOf(action k8stesting.Action) (metav1.Object, error) {
	create, ok := action.(k8stesting.CreateAction)
	if !ok {
		return nil, errors.New("not a create action")
	}
	obj, ok := create.GetObject().(metav1.Object)
	if !ok {
		return nil, errors.New("the created object has no metadata")
	}
	return obj, nil
}
