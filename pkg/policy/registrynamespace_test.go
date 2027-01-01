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
	"slices"
	"strings"
	"testing"

	celtypes "github.com/google/cel-go/common/types"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/registrysvc"
)

// registryAuthorizer answers as RBAC does for a user with one grant to create
// ServiceAccount tokens in one namespace, for every ServiceAccount or, when names is set,
// for those alone. It records what it was asked: the verb, group, resource, subresource,
// namespace and name, joined by "|".
type registryAuthorizer struct {
	namespace string
	names     []string
	asked     []string
}

func (a *registryAuthorizer) Authorize(_ context.Context, attrs authorizer.Attributes) (authorizer.Decision, string, error) {
	a.asked = append(a.asked, strings.Join([]string{attrs.GetVerb(), attrs.GetAPIGroup(), attrs.GetResource(),
		attrs.GetSubresource(), attrs.GetNamespace(), attrs.GetName()}, "|"))
	if attrs.GetVerb() == "create" && attrs.GetAPIGroup() == "" && attrs.GetResource() == "serviceaccounts" &&
		attrs.GetSubresource() == "token" && attrs.GetNamespace() == a.namespace &&
		(len(a.names) == 0 || slices.Contains(a.names, attrs.GetName())) {
		return authorizer.DecisionAllow, "", nil
	}
	return authorizer.DecisionDeny, "", nil
}

// registryRequest is one admission request. It is a CREATE unless old is set.
type registryRequest struct {
	gvk         schema.GroupVersionKind
	gvr         schema.GroupVersionResource
	subResource string
	name        string
	obj, old    runtime.Object
}

// reviewRegistryRequest takes the apiserver's steps for one request in the namespace ns: the
// resource rules of pol, the selector of binding, the validations. judged is false when a
// step before the validations left the request out. refused holds the message of each
// validation that refuses the request.
func reviewRegistryRequest(t *testing.T, pol *admissionregistrationv1.ValidatingAdmissionPolicy, binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding,
	compiled *vmFitCompiled, ns string, req registryRequest, who user.Info, authz authorizer.UnconditionalAuthorizer) (judged bool, refused []string) {
	t.Helper()
	op, options := admission.Create, runtime.Object(&metav1.CreateOptions{})
	if req.old != nil {
		op, options = admission.Update, &metav1.UpdateOptions{}
	}
	resource := req.gvr.Resource
	if req.subResource != "" {
		resource += "/" + req.subResource
	}
	if !slices.ContainsFunc(pol.Spec.MatchConstraints.ResourceRules, func(r admissionregistrationv1.NamedRuleWithOperations) bool {
		return slices.Contains(r.Operations, admissionregistrationv1.OperationType(op)) && slices.Contains(r.APIGroups, req.gvr.Group) &&
			slices.Contains(r.APIVersions, req.gvr.Version) && slices.Contains(r.Resources, resource)
	}) {
		return false, nil
	}
	selector, err := metav1.LabelSelectorAsSelector(binding.Spec.MatchResources.NamespaceSelector)
	if err != nil {
		t.Fatalf("namespace selector: %v", err)
	}
	// The label the apiserver sets on every namespace.
	nsLabels := map[string]string{"kubernetes.io/metadata.name": ns}
	if !selector.Matches(labels.Set(nsLabels)) {
		return false, nil
	}

	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), rbacv1.AddToScheme(scheme), authenticationv1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	attrs, err := admission.NewVersionedAttributes(
		admission.NewAttributesRecord(req.obj, req.old, req.gvk, ns, req.name, req.gvr, req.subResource, op, options, false, who),
		req.gvk, admission.NewObjectInterfacesFromScheme(scheme))
	if err != nil {
		t.Fatalf("versioned attributes: %v", err)
	}
	namespace := plugincel.CreateNamespaceObject(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: nsLabels}})
	request := plugincel.CreateAdmissionRequest(attrs.Attributes, metav1.GroupVersionResource(req.gvr), metav1.GroupVersionKind(req.gvk))
	results, _, err := compiled.validations.ForInput(context.Background(), attrs, request,
		plugincel.OptionalVariableBindings{Authorizer: authz}, namespace, celconfig.RuntimeCELCostBudget)
	if err != nil {
		t.Fatalf("validations: %v", err)
	}
	for i, r := range results {
		if r.Error != nil {
			t.Fatalf("validation %d: an evaluation error refuses the request under Fail: %v", i, r.Error)
		}
		if r.EvalResult != celtypes.True {
			refused = append(refused, compiled.rules[i].Message)
		}
	}
	return true, refused
}

// TestRegistryNamespaceIsGuarded evaluates the provisioned policy, with the apiserver's own
// compiler and evaluators, on each request it matches, from each kind of requester, in the
// registry's namespace and in another one.
func TestRegistryNamespaceIsGuarded(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewClientset()
	for range 2 { // every server start
		if err := EnsureRegistryNamespaceGuard(ctx, cs); err != nil {
			t.Fatalf("EnsureRegistryNamespaceGuard: %v", err)
		}
	}
	pol, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, "k3sm-guard-registry-namespace", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get policy: %v", err)
	}
	binding, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, "k3sm-guard-registry-namespace-binding", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get binding: %v", err)
	}
	// What the evaluation below takes as given: a refusal denies, and so does a fault.
	if p := pol.Spec.FailurePolicy; p == nil || *p != admissionregistrationv1.Fail {
		t.Errorf("failurePolicy = %v, want Fail", p)
	}
	if binding.Spec.PolicyName != pol.Name {
		t.Errorf("the binding names the policy %q, want %q", binding.Spec.PolicyName, pol.Name)
	}
	if got := binding.Spec.ValidationActions; !slices.Equal(got, []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}) {
		t.Errorf("validationActions = %v, want [Deny]", got)
	}
	if binding.Spec.MatchResources == nil || binding.Spec.MatchResources.NamespaceSelector == nil {
		t.Fatal("the binding selects every namespace")
	}
	compiled := compileVMFit(t, pol.Spec.Variables, pol.Spec.MatchConditions, pol.Spec.Validations)

	const (
		podCreate     = "Pod create"
		podUpdate     = "Pod update"
		podDebug      = "ephemeral container"
		bindingCreate = "RoleBinding create"
		bindingUpdate = "RoleBinding update"
		tokenCreate   = "token request"

		ns            = registrysvc.BuilderNamespace
		unnamedToken  = "create||serviceaccounts|token|" + ns + "|"
		authenticated = "system:authenticated"
	)
	const (
		msgPod     = "namespace k3sm-registry is reserved for the cluster registry: run this Pod in another namespace"
		msgBinding = "namespace k3sm-registry is reserved for the cluster registry: ask a cluster admin to make this RoleBinding"
		msgToken   = "namespace k3sm-registry is reserved for the cluster registry: ask for this token as a user whose only right to create tokens there is the Role k3sm:registry-builder-token"
	)

	pod := func(mutate ...func(*corev1.Pod)) *corev1.Pod {
		p := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p"},
			Spec: corev1.PodSpec{
				ServiceAccountName: registrysvc.BuilderServiceAccount,
				Containers:         []corev1.Container{{Name: "main", Image: "registry.example/app:1"}},
			},
		}
		for _, m := range mutate {
			m(p)
		}
		return p
	}
	debugged := func(p *corev1.Pod) {
		p.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "registry.example/debug:1"},
		}}
	}
	roleBinding := func(user string) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "b"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "edit"},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: user}},
		}
	}
	var (
		bindingGVK = schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "RoleBinding"}
		bindingGVR = schema.GroupVersionResource{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"}
		// The kind and the resource it is sent to are in different API groups.
		tokenGVK = schema.GroupVersionKind{Group: "authentication.k8s.io", Version: "v1", Kind: "TokenRequest"}
		tokenGVR = schema.GroupVersionResource{Version: "v1", Resource: "serviceaccounts"}
	)
	requests := []struct {
		name    string
		message string // what a refusal of it says
		req     registryRequest
	}{
		{podCreate, msgPod, registryRequest{gvk: vmFitPodGVK, gvr: vmFitPodGVR, name: "p", obj: pod()}},
		{podUpdate, msgPod, registryRequest{gvk: vmFitPodGVK, gvr: vmFitPodGVR, name: "p", obj: pod(withImages("registry.example/app:2")), old: pod()}},
		{podDebug, msgPod, registryRequest{gvk: vmFitPodGVK, gvr: vmFitPodGVR, name: "p", subResource: "ephemeralcontainers", obj: pod(debugged), old: pod()}},
		{bindingCreate, msgBinding, registryRequest{gvk: bindingGVK, gvr: bindingGVR, name: "b", obj: roleBinding("alice")}},
		{bindingUpdate, msgBinding, registryRequest{gvk: bindingGVK, gvr: bindingGVR, name: "b", obj: roleBinding("bob"), old: roleBinding("alice")}},
		{tokenCreate, msgToken, registryRequest{gvk: tokenGVK, gvr: tokenGVR, name: registrysvc.BuilderServiceAccount, subResource: "token",
			obj: &authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{Audiences: []string{registrysvc.RegistryAudience}}}}},
	}

	// Every requester but the holder of the token Role may create a token for any
	// ServiceAccount of the namespace, as a holder of edit or admin there may.
	requesters := []struct {
		name      string
		user      string
		groups    []string
		tokenRole bool     // holds the builder token Role and nothing else
		admitted  []string // every other request is refused
		asked     bool     // the authorizer is asked about its token request
	}{
		{name: "cluster admin", user: "admin", groups: []string{"system:masters", authenticated},
			admitted: []string{podCreate, podUpdate, podDebug, bindingCreate, bindingUpdate, tokenCreate}},
		{name: "garbage collector", user: "system:serviceaccount:kube-system:generic-garbage-collector",
			groups: []string{"system:serviceaccounts", "system:serviceaccounts:kube-system", authenticated}, asked: true,
			admitted: []string{podUpdate, bindingUpdate}},
		{name: "Job controller", user: "system:serviceaccount:kube-system:job-controller",
			groups: []string{"system:serviceaccounts", "system:serviceaccounts:kube-system", authenticated}, asked: true,
			admitted: []string{podUpdate}},
		{name: "node", user: "system:node:mac-0", groups: []string{"system:nodes", authenticated},
			admitted: []string{tokenCreate}},
		{name: "holder of the builder token Role", user: "alice", groups: []string{authenticated}, tokenRole: true, asked: true,
			admitted: []string{tokenCreate}},

		{name: "namespace admin", user: "bob", groups: []string{"registry-admins", authenticated}, asked: true},
		{name: "editor", user: "carol", groups: []string{"registry-editors", authenticated}, asked: true},
		{name: "ServiceAccount of another namespace", user: "system:serviceaccount:team:ci",
			groups: []string{"system:serviceaccounts", "system:serviceaccounts:team", authenticated}, asked: true},
		{name: "builder ServiceAccount", user: "system:serviceaccount:k3sm-registry:builder",
			groups: []string{"system:serviceaccounts", "system:serviceaccounts:k3sm-registry", authenticated}, asked: true},
		{name: "ReplicaSet controller", user: "system:serviceaccount:kube-system:replicaset-controller",
			groups: []string{"system:serviceaccounts", "system:serviceaccounts:kube-system", authenticated}, asked: true},
		{name: "user only named like the admin", user: "admin", groups: []string{authenticated}, asked: true},
		{name: "ServiceAccount named like the garbage collector", user: "system:serviceaccount:k3sm-registry:generic-garbage-collector",
			groups: []string{"system:serviceaccounts", "system:serviceaccounts:k3sm-registry", authenticated}, asked: true},
		{name: "user in no group", user: "dave", asked: true},
	}

	for _, who := range requesters {
		for _, what := range requests {
			send := func(t *testing.T, ns string) (bool, []string, []string) {
				t.Helper()
				authz := &registryAuthorizer{namespace: ns}
				if who.tokenRole {
					authz.names = []string{registrysvc.BuilderServiceAccount}
				}
				judged, refused := reviewRegistryRequest(t, pol, binding, compiled, ns, what.req,
					&user.DefaultInfo{Name: who.user, Groups: who.groups}, authz)
				return judged, refused, authz.asked
			}
			t.Run(who.name+"/"+what.name, func(t *testing.T) {
				judged, refused, asked := send(t, ns)
				if !judged {
					t.Fatal("the policy does not judge the request")
				}
				var want []string
				if !slices.Contains(who.admitted, what.name) {
					want = []string{what.message}
				}
				if !slices.Equal(refused, want) {
					t.Errorf("refused by %q,\n    want %q", refused, want)
				}
				var wantAsked []string
				if who.asked && what.name == tokenCreate {
					wantAsked = []string{unnamedToken}
				}
				if !slices.Equal(asked, wantAsked) {
					t.Errorf("the authorizer was asked %q, want %q", asked, wantAsked)
				}
			})
			t.Run(who.name+"/"+what.name+" in another namespace", func(t *testing.T) {
				if judged, refused, _ := send(t, "work"); judged || len(refused) != 0 {
					t.Errorf("judged = %v, refused by %q; want the request left alone", judged, refused)
				}
			})
		}
	}
}
