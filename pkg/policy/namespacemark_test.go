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
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/diff"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/policy/mutating/patch"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/cel/environment"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"k3sm.io/k3sm/pkg/builder"
	"k3sm.io/k3sm/pkg/registrysvc"
)

const (
	markKey      = "k3sm.io/pod-bounds"
	signatureKey = "k3sm.io/require-signature"
	stampKey     = "k3sm.io/signature-policy"
	capableKey   = "k3sm.io/signature-policy-capable"
)

// markAuthorizer allows the question allow, and every question about the namespace
// allowIn, as a Role there with every verb on every resource does. It denies every other,
// and records what it was asked. A question is the verb, group, resource, subresource,
// namespace and name, joined by "|".
type markAuthorizer struct {
	allow   string
	allowIn string
	asked   []string
}

func (a *markAuthorizer) Authorize(_ context.Context, attrs authorizer.Attributes) (authorizer.Decision, string, error) {
	question := strings.Join([]string{attrs.GetVerb(), attrs.GetAPIGroup(), attrs.GetResource(), attrs.GetSubresource(), attrs.GetNamespace(), attrs.GetName()}, "|")
	a.asked = append(a.asked, question)
	if question == a.allow || (a.allowIn != "" && attrs.GetNamespace() == a.allowIn) {
		return authorizer.DecisionAllow, "", nil
	}
	return authorizer.DecisionDeny, "", nil
}

// refusedIDs lists the rules behind refused, in order.
func refusedIDs(refused []boundsRefusal) []string {
	var ids []string
	for _, r := range refused {
		ids = append(ids, r.id)
	}
	return ids
}

// TestNamespaceMarkProtected evaluates the provisioned mark policy on each resource a
// namespace's labels can be written through.
func TestNamespaceMarkProtected(t *testing.T) {
	policy := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-bounds-mark", namespaceMarkRules())

	namespace := func(name string, labels map[string]string) *corev1.Namespace {
		return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	}
	var (
		none     = map[string]string{"team": "a"}
		marked   = map[string]string{markKey: "v1"}
		signed   = map[string]string{markKey: "v1", signatureKey: "signed"}
		unknown  = map[string]string{markKey: "v9"}
		sigAlone = map[string]string{signatureKey: "signed"}
	)
	const (
		msgMark      = `label k3sm.io/pod-bounds must be "v1"`
		msgSignature = `label k3sm.io/require-signature must be "signed" and needs k3sm.io/pod-bounds`
		msgRelax     = "removing or changing pod bounds needs the relax-pod-bounds verb on this namespace"
		question     = "relax-pod-bounds||namespaces|||work"
	)

	// Every case is an UPDATE from old to new, sent to the namespace and to each of its
	// subresources. A case with create set is sent as a CREATE of new as well, which must
	// answer the same.
	tests := []struct {
		name     string
		ns       string // "work" when empty
		old, new map[string]string
		create   bool
		holder   bool // the requester holds the unmark verb

		skipped bool     // no rule is evaluated
		ids     []string // the rules that refuse, in order
		message string   // what the first of them says
		asked   []string // what the authorizer is asked by an UPDATE
	}{
		{name: "mark added", old: none, new: marked, create: true},
		{name: "both labels added", old: none, new: signed, create: true},
		{name: "signature label added to a marked namespace", old: marked, new: signed},
		{name: "mark on a name with the k3sm- prefix", ns: "k3sm-work", old: none, new: marked, create: true},
		{name: "mark on a name that only looks protected", ns: "kubelet", old: none, new: marked, create: true},

		{name: "unknown mark", old: none, new: unknown, create: true, ids: []string{"N1"}, message: msgMark},
		{name: "empty mark", old: none, new: map[string]string{markKey: ""}, create: true, ids: []string{"N1"}, message: msgMark},
		{name: "reserved signature value", old: none, new: map[string]string{markKey: "v1", signatureKey: "notarized"}, create: true, ids: []string{"N2"}, message: msgSignature},
		{name: "signature label with no mark", old: none, new: sigAlone, create: true, ids: []string{"N2"}, message: msgSignature},

		{name: "mark on kube-system", ns: "kube-system", old: none, new: marked, create: true, ids: []string{"N3"}, message: "namespace kube-system cannot carry pod bounds"},
		{name: "both labels on kube-public", ns: "kube-public", old: none, new: signed, create: true, ids: []string{"N3"}, message: "namespace kube-public cannot carry pod bounds"},
		{name: "mark on the registry's namespace", ns: "k3sm-registry", old: none, new: marked, create: true, ids: []string{"N3"}, message: "namespace k3sm-registry cannot carry pod bounds"},
		{name: "mark on the builder's namespace", ns: "k3sm-builder", old: none, new: marked, create: true, ids: []string{"N3"}, message: "namespace k3sm-builder cannot carry pod bounds"},

		{name: "mark removed without the verb", old: marked, new: none, ids: []string{"N4"}, message: msgRelax, asked: []string{question}},
		{name: "every label removed without the verb", old: signed, new: nil, ids: []string{"N4"}, message: msgRelax, asked: []string{question}},
		{name: "signature label removed without the verb", old: signed, new: marked, ids: []string{"N4"}, message: msgRelax, asked: []string{question}},
		{name: "mark changed without the verb", old: marked, new: unknown, ids: []string{"N1", "N4"}, message: msgMark, asked: []string{question}},
		{name: "mark removed with the verb", old: marked, new: none, holder: true, asked: []string{question}},
		{name: "signature label removed with the verb", old: signed, new: marked, holder: true, asked: []string{question}},
		{name: "mark removed from under the signature label", old: signed, new: sigAlone, holder: true, ids: []string{"N2"}, message: msgSignature, asked: []string{question}},
		{name: "the verb on one namespace does not count on another", ns: "other", old: marked, new: none, holder: true, ids: []string{"N4"}, message: msgRelax,
			asked: []string{"relax-pod-bounds||namespaces|||other"}},

		// What the namespace controller writes, with an authorizer that denies all.
		{name: "labels unchanged", old: signed, new: signed},
		{name: "an unrelated label changed", old: marked, new: map[string]string{markKey: "v1", "team": "b"}},
		{name: "a bad value that was stored before", old: unknown, new: unknown},
		{name: "a mark that was stored on a protected namespace", ns: "kube-system", old: marked, new: marked},
		{name: "a namespace with neither label", old: none, new: map[string]string{"team": "b"}, create: true, skipped: true},
	}
	for _, tt := range tests {
		name := tt.ns
		if name == "" {
			name = "work"
		}
		check := func(t *testing.T, req boundsRequest, asked []string) {
			t.Helper()
			authz := &markAuthorizer{}
			if tt.holder {
				authz.allow = question
			}
			req.authz = authz
			judged, refused := policy.review(t, req)
			if judged == tt.skipped {
				t.Fatalf("evaluated = %v, want %v", judged, !tt.skipped)
			}
			if ids := refusedIDs(refused); !slices.Equal(ids, tt.ids) {
				t.Fatalf("refused by %v, want %v", refused, tt.ids)
			}
			if len(refused) > 0 && refused[0].message != tt.message {
				t.Errorf("message = %q,\n     want %q", refused[0].message, tt.message)
			}
			if !slices.Equal(authz.asked, asked) {
				t.Errorf("the authorizer was asked %q, want %q", authz.asked, asked)
			}
		}
		for _, sub := range []string{"", "status", "finalize"} {
			t.Run(tt.name+"/UPDATE namespaces/"+sub, func(t *testing.T) {
				check(t, boundsRequest{obj: namespace(name, tt.new), old: namespace(name, tt.old), subResource: sub}, tt.asked)
			})
		}
		if tt.create {
			t.Run(tt.name+"/CREATE", func(t *testing.T) {
				check(t, boundsRequest{obj: namespace(name, tt.new)}, nil)
			})
		}
	}
}

// TestProtectedNamespaceExpr evaluates the one rendering of the protected names, and
// holds the exact list to the constants the namespaces are created from.
func TestProtectedNamespaceExpr(t *testing.T) {
	want := []string{builder.DefaultNamespace, registrysvc.AdvertisementNamespace}
	slices.Sort(want)
	if !slices.Equal(protectedNamespaces, want) {
		t.Errorf("protectedNamespaces = %q, want %q", protectedNamespaces, want)
	}
	prg := celProgram(t, protectedNamespaceExpr("object.metadata.name"))
	for name, protected := range map[string]bool{
		"kube-system":     true,
		"kube-public":     true,
		"kube-node-lease": true,
		"k3sm-builder":    true,
		"k3sm-registry":   true,
		"kube":            false,
		"my-kube-system":  false,
		"k3sm-registry-2": false,
		"k3sm-work":       false,
		"default":         false,
		"":                false,
	} {
		out, _, err := prg.Eval(map[string]any{"object": map[string]any{"metadata": map[string]any{"name": name}}})
		if err != nil {
			t.Fatalf("eval %q: %v", name, err)
		}
		if got := out.Value(); got != protected {
			t.Errorf("%q protected = %v, want %v", name, got, protected)
		}
	}
}

// stampPod runs the provisioned stamp mutation on a CREATE of pod, with the
// apiserver's own compiler and patcher, in a namespace with the labels ns. The
// binding's selector is not consulted.
func stampPod(t *testing.T, expression string, ns map[string]string, pod *corev1.Pod) *corev1.Pod {
	t.Helper()
	compiler, err := plugincel.NewCompositedCompiler(environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion()))
	if err != nil {
		t.Fatalf("compiler: %v", err)
	}
	eval := compiler.CompileMutatingEvaluator(&patch.JSONPatchCondition{Expression: expression},
		plugincel.OptionalVariableDeclarations{HasAuthorizer: true, HasPatchTypes: true}, environment.StoredExpressions)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	objects := admission.NewObjectInterfacesFromScheme(scheme)
	attrs, err := admission.NewVersionedAttributes(
		admission.NewAttributesRecord(pod, nil, vmFitPodGVK, pod.Namespace, pod.Name, vmFitPodGVR,
			"", admission.Create, &metav1.CreateOptions{}, false, &user.DefaultInfo{Name: "tester"}),
		vmFitPodGVK, objects)
	if err != nil {
		t.Fatalf("versioned attributes: %v", err)
	}
	got, err := patch.NewJSONPatcher(eval).Patch(context.Background(), patch.Request{
		MatchedResource:     vmFitPodGVR,
		VersionedAttributes: attrs,
		ObjectInterfaces:    objects,
		Namespace:           &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: pod.Namespace, Labels: ns}},
	}, celconfig.RuntimeCELCostBudget)
	if err != nil {
		t.Fatalf("patch: %v\nexpression:\n%s", err, expression)
	}
	stamped, ok := got.(*corev1.Pod)
	if !ok {
		t.Fatalf("patched object is %T, want *corev1.Pod", got)
	}
	return stamped
}

// stampExpression returns the provisioned stamp mutation.
func stampExpression(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	cs := fake.NewClientset()
	if err := ProvisionNamespaceMark(ctx, cs); err != nil {
		t.Fatalf("ProvisionNamespaceMark: %v", err)
	}
	mutation, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(ctx, "k3sm-namespace-signature-stamp", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get mutating policy: %v", err)
	}
	if len(mutation.Spec.Mutations) != 1 || mutation.Spec.Mutations[0].JSONPatch == nil {
		t.Fatalf("mutations = %+v, want one JSONPatch", mutation.Spec.Mutations)
	}
	return mutation.Spec.Mutations[0].JSONPatch.Expression
}

// withNodeSelector gives the Pod the nodeSelector sel.
func withNodeSelector(sel map[string]string) func(*corev1.Pod) {
	return withSpec(func(s *corev1.PodSpec) { s.NodeSelector = maps.Clone(sel) })
}

// TestSignatureStampAdmission evaluates the provisioned stamp mutation, the policy that
// needs the stamp in a signed namespace, and the one that checks a stamp in every
// namespace.
func TestSignatureStampAdmission(t *testing.T) {
	expression := stampExpression(t)
	required := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-signature-stamp-required", signatureStampRequiredRules())
	check := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-signature-stamp-check", signatureStampCheckRules())

	for _, tt := range []struct {
		name     string
		ns       map[string]string
		in, want map[string]string
	}{
		{"no annotations", signedNamespace, nil, map[string]string{stampKey: "signed"}},
		{"an annotations map with no entry", signedNamespace, map[string]string{}, map[string]string{stampKey: "signed"}},
		{"other annotations are kept", signedNamespace, map[string]string{"example.com/note": "x"}, map[string]string{"example.com/note": "x", stampKey: "signed"}},
		{"an author's own value is replaced", signedNamespace, map[string]string{stampKey: "none"}, map[string]string{stampKey: "signed"}},
		{"already stamped", signedNamespace, map[string]string{stampKey: "signed"}, map[string]string{stampKey: "signed"}},
		{"a marked namespace that asks for no signature", markedNamespace, nil, nil},
		{"an unmarked namespace", plainNamespace, map[string]string{"example.com/note": "x"}, map[string]string{"example.com/note": "x"}},
	} {
		t.Run("mutation/"+tt.name, func(t *testing.T) {
			in := boundsPod(func(p *corev1.Pod) { p.Annotations = maps.Clone(tt.in) })
			want := in.DeepCopy()
			want.Annotations = tt.want
			_, stamped := tt.want[stampKey]
			if stamped {
				want.Spec.NodeSelector = map[string]string{capableKey: "true"}
			}
			got := stampPod(t, expression, tt.ns, in)
			// The patcher decodes the Pod from JSON, which fills in the kind and the API
			// version that a typed Pod leaves empty. Every other field is compared.
			got.TypeMeta = metav1.TypeMeta{}
			if !apiequality.Semantic.DeepEqual(got, want) {
				t.Fatalf("the stamped Pod is not the one sent with the annotations %v and their selector (- want, + got):\n%s", tt.want, diff.Diff(want, got))
			}
			// What the mutation returns, both policies admit, and a Pod with no stamp
			// outside a signed namespace is evaluated by neither.
			for name, policy := range map[string]*boundsPolicy{"required": required, "check": check} {
				judged, refused := policy.review(t, boundsRequest{ns: tt.ns, obj: got})
				if judged != stamped || len(refused) != 0 {
					t.Errorf("%s: evaluated = %v, want %v; refused by %v", name, judged, stamped, refused)
				}
			}
		})
	}

	stamp := func(value string) func(*corev1.Pod) { return withPodAnnotation(stampKey, value) }
	capable := withNodeSelector(map[string]string{capableKey: "true"})
	finalizer := func(p *corev1.Pod) { p.Finalizers = []string{"example.com/hold"} }
	running := func(p *corev1.Pod) { p.Status.Phase = corev1.PodRunning }
	const (
		msgStored  = "this pod predates the namespace's signature requirement: recreate it to change an image or add an ephemeral container"
		msgAbsent  = "this namespace requires signed start programs: the pod was not stamped (is the stamp policy installed?)"
		msgValue   = `annotation k3sm.io/signature-policy must be "signed"`
		msgChanged = "annotation k3sm.io/signature-policy cannot be changed after the pod is created"
	)
	const debug = "ephemeralcontainers"
	image := withImages("registry.example/app:2")
	twoEphemeral := func(p *corev1.Pod) {
		withEphemeral("registry.example/debug:1")(p)
		p.Spec.EphemeralContainers = append(p.Spec.EphemeralContainers, corev1.EphemeralContainer{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug-2", Image: "registry.example/debug:1"},
		})
	}
	for _, tt := range []struct {
		policy  *boundsPolicy
		name    string
		req     boundsRequest
		skipped bool
		ids     []string
		message string
	}{
		{policy: required, name: "stamp absent", req: boundsRequest{ns: signedNamespace, obj: boundsPod()}, ids: []string{"T1"}, message: msgAbsent},
		{policy: required, name: "stamp absent beside another annotation", req: boundsRequest{ns: signedNamespace, obj: boundsPod(withPodAnnotation("example.com/note", "signed"))}, ids: []string{"T1"}, message: msgAbsent},
		{policy: required, name: "stamp wrong", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("none"))}, ids: []string{"T1"}, message: msgAbsent},
		{policy: required, name: "image edit of an unstamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(image), old: boundsPod()}, ids: []string{"T4"}, message: msgStored},
		{policy: required, name: "init image edit of an unstamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(withInit("registry.example/init:2")), old: boundsPod(withInit("registry.example/init:1"))}, ids: []string{"T4"}, message: msgStored},
		{policy: required, name: "image edit that brings the stamp along", req: boundsRequest{ns: signedNamespace, obj: boundsPod(image, stamp("signed")), old: boundsPod()}, ids: []string{"T4"}, message: msgStored},
		{policy: required, name: "image edit of a Pod stored with an unknown stamp", req: boundsRequest{ns: signedNamespace, obj: boundsPod(image, stamp("none")), old: boundsPod(stamp("none"))}, ids: []string{"T4"}, message: msgStored},
		{policy: required, name: "ephemeral container on an unstamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(withEphemeral("registry.example/debug:1")), old: boundsPod(), subResource: debug}, ids: []string{"T4"}, message: msgStored},
		{policy: required, name: "second ephemeral container of the same image on an unstamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(twoEphemeral), old: boundsPod(withEphemeral("registry.example/debug:1")), subResource: debug}, ids: []string{"T4"}, message: msgStored},
		{policy: required, name: "ephemeral container on an unstamped Pod through the Pod itself", req: boundsRequest{ns: signedNamespace, obj: boundsPod(withEphemeral("registry.example/debug:1")), old: boundsPod()}, ids: []string{"T4"}, message: msgStored},

		{policy: required, name: "stamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("signed"))}},
		{policy: required, name: "image edit of a stamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(image, stamp("signed")), old: boundsPod(stamp("signed"))}},
		{policy: required, name: "ephemeral container on a stamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(withEphemeral("registry.example/debug:1"), stamp("signed")), old: boundsPod(stamp("signed")), subResource: debug}},

		{policy: required, name: "finalizer write on an unstamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(finalizer), old: boundsPod()}, skipped: true},
		{policy: required, name: "annotation write on an unstamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(withPodAnnotation("example.com/note", "x")), old: boundsPod()}, skipped: true},
		{policy: required, name: "status write on an unstamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(running), old: boundsPod(), subResource: "status"}, skipped: true},
		{policy: required, name: "unstamped Pod in a marked namespace", req: boundsRequest{ns: markedNamespace, obj: boundsPod()}, skipped: true},
		{policy: required, name: "image edit of an unstamped Pod in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(image), old: boundsPod()}, skipped: true},

		{policy: check, name: "unknown stamp in a signed namespace", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("none"))}, ids: []string{"T2"}, message: msgValue},
		{policy: check, name: "unknown stamp in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp("notarized"))}, ids: []string{"T2"}, message: msgValue},
		{policy: check, name: "empty stamp in a marked namespace", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp(""))}, ids: []string{"T2"}, message: msgValue},
		{policy: check, name: "stamp removed", req: boundsRequest{ns: signedNamespace, obj: boundsPod(), old: boundsPod(stamp("signed"))}, ids: []string{"T3"}, message: msgChanged},
		{policy: check, name: "stamp changed", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("none")), old: boundsPod(stamp("signed"))}, ids: []string{"T3"}, message: msgChanged},
		{policy: check, name: "stamp added later", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("signed")), old: boundsPod()}, ids: []string{"T3"}, message: msgChanged},
		{policy: check, name: "stamp removed in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(), old: boundsPod(stamp("signed"))}, ids: []string{"T3"}, message: msgChanged},
		{policy: check, name: "stamp removed by a status write", req: boundsRequest{ns: signedNamespace, obj: boundsPod(running), old: boundsPod(stamp("signed")), subResource: "status"}, ids: []string{"T3"}, message: msgChanged},
		{policy: check, name: "stamp changed by a status write", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("none")), old: boundsPod(stamp("signed")), subResource: "status"}, ids: []string{"T3"}, message: msgChanged},
		{policy: check, name: "stamp added by a status write", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp("signed")), old: boundsPod(), subResource: "status"}, ids: []string{"T3"}, message: msgChanged},

		{policy: check, name: "status write on a stamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("signed"), running), old: boundsPod(stamp("signed")), subResource: "status"}},
		{policy: check, name: "stamped Pod in a signed namespace", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("signed"), capable)}},
		{policy: check, name: "stamp set by hand in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp("signed"), capable)}},
		{policy: check, name: "unstamped Pod in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod()}, skipped: true},
		{policy: check, name: "unstamped Pod in a namespace with no labels", req: boundsRequest{obj: boundsPod()}, skipped: true},
		{policy: check, name: "finalizer write on a stamped Pod", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("signed"), finalizer), old: boundsPod(stamp("signed"))}},
		{policy: check, name: "finalizer write on a Pod stored with an unknown stamp", req: boundsRequest{ns: signedNamespace, obj: boundsPod(stamp("none"), finalizer), old: boundsPod(stamp("none"))}},

		{policy: check, name: "unstamped Pod in a signed namespace", req: boundsRequest{ns: signedNamespace, obj: boundsPod()}, skipped: true},
		{policy: check, name: "finalizer write on an unstamped Pod of a signed namespace", req: boundsRequest{ns: signedNamespace, obj: boundsPod(finalizer), old: boundsPod()}, skipped: true},
		{policy: check, name: "status write on an unstamped Pod of a signed namespace", req: boundsRequest{ns: signedNamespace, obj: boundsPod(running), old: boundsPod(), subResource: "status"}, skipped: true},
		{policy: check, name: "an update of an unstamped Pod", req: boundsRequest{ns: plainNamespace, obj: boundsPod(withPodAnnotation("example.com/note", "x")), old: boundsPod()}, skipped: true},
	} {
		group := "check/"
		if tt.policy == required {
			group = "required/"
		}
		t.Run(group+tt.name, func(t *testing.T) {
			judged, refused := tt.policy.review(t, tt.req)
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

// TestSignedPodsSelectCapableNodes holds a stamped Pod to the nodes that enforce the
// stamp: the mutation adds the nodeSelector entry, the check needs it on a CREATE and
// keeps it on an UPDATE, a new Pod cannot name its node, and the entry is the label those
// nodes carry.
func TestSignedPodsSelectCapableNodes(t *testing.T) {
	expression := stampExpression(t)
	check := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-signature-stamp-check", signatureStampCheckRules())
	const (
		msgMissing = `a pod that requires signed start programs must have the nodeSelector entry k3sm.io/signature-policy-capable: "true"`
		msgRemoved = "nodeSelector entry k3sm.io/signature-policy-capable cannot be removed or changed after the pod is created"
		msgPlaced  = "a pod that requires signed start programs cannot set spec.nodeName: the scheduler must place it"
	)
	onNode := withSpec(func(s *corev1.PodSpec) { s.NodeName = "mac-0" })
	type selector = map[string]string

	for _, tt := range []struct {
		name     string
		ns       map[string]string
		in, want selector
		ids      []string // the rules that refuse the mutated Pod
	}{
		{name: "selector added", ns: signedNamespace, want: selector{capableKey: "true"}},
		{name: "added to a map with no entry", ns: signedNamespace, in: selector{}, want: selector{capableKey: "true"}},
		{name: "merged with the Pod's own", ns: signedNamespace, in: selector{"disk": "ssd"}, want: selector{"disk": "ssd", capableKey: "true"}},
		{name: "already selected", ns: signedNamespace, in: selector{capableKey: "true"}, want: selector{capableKey: "true"}},
		{name: "a conflicting value is kept and refused", ns: signedNamespace, in: selector{capableKey: "false", "disk": "ssd"}, want: selector{capableKey: "false", "disk": "ssd"}, ids: []string{"T5"}},
		{name: "an empty value is kept and refused", ns: signedNamespace, in: selector{capableKey: ""}, want: selector{capableKey: ""}, ids: []string{"T5"}},
		{name: "a namespace that asks for no signature", ns: markedNamespace, in: selector{"disk": "ssd"}, want: selector{"disk": "ssd"}},
	} {
		t.Run("mutation/"+tt.name, func(t *testing.T) {
			got := stampPod(t, expression, tt.ns, boundsPod(withNodeSelector(tt.in)))
			if !maps.Equal(got.Spec.NodeSelector, tt.want) {
				t.Errorf("nodeSelector = %v, want %v", got.Spec.NodeSelector, tt.want)
			}
			_, refused := check.review(t, boundsRequest{ns: tt.ns, obj: got})
			if ids := refusedIDs(refused); !slices.Equal(ids, tt.ids) {
				t.Fatalf("refused by %v, want %v", refused, tt.ids)
			}
			if len(refused) > 0 && refused[0].message != msgMissing {
				t.Errorf("message = %q,\n     want %q", refused[0].message, msgMissing)
			}
		})
	}

	t.Run("mutation/a Pod that names its node is stamped and refused", func(t *testing.T) {
		_, refused := check.review(t, boundsRequest{ns: signedNamespace, obj: stampPod(t, expression, signedNamespace, boundsPod(onNode))})
		if ids := refusedIDs(refused); !slices.Equal(ids, []string{"T7"}) {
			t.Fatalf("refused by %v, want T7", refused)
		}
	})

	// pod is a stamped Pod with the nodeSelector sel.
	pod := func(sel selector, mutate ...func(*corev1.Pod)) *corev1.Pod {
		return boundsPod(append(mutate, withPodAnnotation(stampKey, "signed"), withNodeSelector(sel))...)
	}
	finalizer := func(p *corev1.Pod) { p.Finalizers = []string{"example.com/hold"} }
	capable := selector{capableKey: "true"}
	for _, tt := range []struct {
		name    string
		req     boundsRequest
		skipped bool
		ids     []string
		message string
	}{
		{name: "stamped with nodeName", req: boundsRequest{ns: signedNamespace, obj: pod(capable, onNode)}, ids: []string{"T7"}, message: msgPlaced},
		{name: "stamped by hand with nodeName", req: boundsRequest{ns: plainNamespace, obj: pod(capable, onNode)}, ids: []string{"T7"}, message: msgPlaced},
		{name: "stamped with nodeName and no selector", req: boundsRequest{ns: signedNamespace, obj: pod(nil, onNode)}, ids: []string{"T5", "T7"}, message: msgMissing},
		{name: "finalizer write on a placed Pod", req: boundsRequest{ns: signedNamespace, obj: pod(capable, onNode, finalizer), old: pod(capable, onNode)}},
		{name: "status write on a placed Pod", req: boundsRequest{ns: signedNamespace, obj: pod(capable, onNode), old: pod(capable, onNode), subResource: "status"}},
		{name: "unstamped with nodeName", req: boundsRequest{ns: plainNamespace, obj: boundsPod(onNode)}, skipped: true},

		{name: "missing selector", req: boundsRequest{ns: signedNamespace, obj: pod(nil)}, ids: []string{"T5"}, message: msgMissing},
		{name: "another selector alone", req: boundsRequest{ns: signedNamespace, obj: pod(selector{"disk": "ssd"})}, ids: []string{"T5"}, message: msgMissing},
		{name: "missing selector beside a stamp set by hand", req: boundsRequest{ns: plainNamespace, obj: pod(nil)}, ids: []string{"T5"}, message: msgMissing},
		{name: "selector removed", req: boundsRequest{ns: signedNamespace, obj: pod(nil), old: pod(capable)}, ids: []string{"T6"}, message: msgRemoved},
		{name: "selector changed", req: boundsRequest{ns: signedNamespace, obj: pod(selector{capableKey: "false"}), old: pod(capable)}, ids: []string{"T6"}, message: msgRemoved},

		{name: "stamped and selected without nodeName", req: boundsRequest{ns: signedNamespace, obj: pod(capable)}},
		{name: "another entry added to a gated Pod", req: boundsRequest{ns: signedNamespace, obj: pod(selector{capableKey: "true", "disk": "ssd"}), old: pod(capable)}},
		{name: "finalizer write", req: boundsRequest{ns: signedNamespace, obj: pod(capable, finalizer), old: pod(capable)}},
		{name: "finalizer write on a Pod stored without the entry", req: boundsRequest{ns: signedNamespace, obj: pod(nil, finalizer), old: pod(nil)}},
	} {
		t.Run("check/"+tt.name, func(t *testing.T) {
			judged, refused := check.review(t, tt.req)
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

	// A selector the node side spells differently would leave every stamped Pod Pending,
	// and a stamp it spells differently would be ignored.
	t.Run("the node side declares the same strings", func(t *testing.T) {
		node := stringConstants(t, "../provider/signaturestamp.go")
		for name, want := range map[string]string{
			"signatureCapableLabel":     signatureCapableLabel,
			"signatureCapableValue":     signatureCapableValue,
			"signaturePolicyAnnotation": signatureStampAnnotation,
			"signaturePolicySigned":     signatureStampSigned,
		} {
			if got, ok := node[name]; !ok || got != want {
				t.Errorf("pkg/provider %s = %q (declared: %t), want %q", name, got, ok, want)
			}
		}
	})
}

// stringConstants parses the Go file at path and returns its package constants that are
// string literals. This package does not import the provider.
func stringConstants(t *testing.T, path string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	constants := map[string]string{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, value := range vs.Values {
				lit, ok := value.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				text, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("%s: %v", vs.Names[i].Name, err)
				}
				constants[vs.Names[i].Name] = text
			}
		}
	}
	return constants
}

// TestBindingAnnotationsRefused evaluates the policy on a Binding, sent through both
// resources that take one.
func TestBindingAnnotationsRefused(t *testing.T) {
	policy := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-binding-check", bindingCheckRules())
	const (
		msgStamp  = "annotation k3sm.io/signature-policy cannot be set by a Binding"
		msgEgress = "this namespace has pod bounds: annotation k3sm.io/internet-egress is refused"
		msgBounds = "annotation k3sm.io/pod-bounds cannot be set by a Binding"
	)
	for _, tt := range []struct {
		name        string
		ns          map[string]string
		annotations map[string]string
		skipped     bool
		ids         []string
		message     string
	}{
		{name: "stamp in a signed namespace", ns: signedNamespace, annotations: map[string]string{stampKey: "none"}, ids: []string{"B1"}, message: msgStamp},
		{name: "stamp with its own value", ns: signedNamespace, annotations: map[string]string{stampKey: "signed"}, ids: []string{"B1"}, message: msgStamp},
		{name: "stamp in a marked namespace", ns: markedNamespace, annotations: map[string]string{stampKey: "signed"}, ids: []string{"B1"}, message: msgStamp},
		{name: "stamp in an unmarked namespace", ns: plainNamespace, annotations: map[string]string{stampKey: ""}, ids: []string{"B1"}, message: msgStamp},
		{name: "toolchain annotation", ns: markedNamespace, annotations: map[string]string{"k3sm.io/xcode-toolchain": "true"}, ids: []string{"B2"},
			message: "this namespace has pod bounds: annotation k3sm.io/xcode-toolchain is refused"},
		{name: "library insertion annotation", ns: markedNamespace, annotations: map[string]string{"k3sm.io/dyld-insert-libraries": "/x.dylib"}, ids: []string{"B2"},
			message: "this namespace has pod bounds: annotation k3sm.io/dyld-insert-libraries is refused"},
		{name: "static Pod annotation", ns: markedNamespace, annotations: map[string]string{"kubernetes.io/config.source": "file"}, ids: []string{"B2"},
			message: "this namespace has pod bounds: annotation kubernetes.io/config.source is refused"},
		{name: "mirror Pod annotation", ns: markedNamespace, annotations: map[string]string{"kubernetes.io/config.mirror": "x"}, ids: []string{"B2"},
			message: "this namespace has pod bounds: annotation kubernetes.io/config.mirror is refused"},
		{name: "egress annotation with an empty value", ns: markedNamespace, annotations: map[string]string{"k3sm.io/internet-egress": ""}, ids: []string{"B2"}, message: msgEgress},
		{name: "stamp beside a refused annotation", ns: signedNamespace, annotations: map[string]string{stampKey: "none", "k3sm.io/internet-egress": "true"}, ids: []string{"B1", "B2"}, message: msgStamp},

		{name: "bounds stamp with an unknown value", ns: markedNamespace, annotations: map[string]string{boundsStampKey: "none"}, ids: []string{"B4"}, message: msgBounds},
		{name: "bounds stamp with its own value", ns: markedNamespace, annotations: map[string]string{boundsStampKey: "v1"}, ids: []string{"B4"}, message: msgBounds},
		{name: "empty bounds stamp in an unmarked namespace", ns: plainNamespace, annotations: map[string]string{boundsStampKey: ""}, ids: []string{"B4"}, message: msgBounds},
		{name: "both stamps", ns: signedNamespace, annotations: map[string]string{stampKey: "signed", boundsStampKey: "v1"}, ids: []string{"B1", "B4"}, message: msgStamp},

		{name: "unrelated annotation", ns: signedNamespace, annotations: map[string]string{"example.com/note": "x"}},
		{name: "egress annotation in an unmarked namespace", ns: plainNamespace, annotations: map[string]string{"k3sm.io/internet-egress": "true"}},
		{name: "egress annotation in a namespace with no labels", annotations: map[string]string{"k3sm.io/internet-egress": "true"}},

		{name: "what the scheduler sends", ns: signedNamespace, skipped: true},
	} {
		for _, sub := range []string{"binding", ""} {
			resource := "bindings"
			if sub != "" {
				resource = "pods/" + sub
			}
			t.Run(tt.name+"/"+resource, func(t *testing.T) {
				binding := &corev1.Binding{
					ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "work", UID: "1", Annotations: tt.annotations},
					Target:     corev1.ObjectReference{Kind: "Node", Name: "node"},
				}
				judged, refused := policy.review(t, boundsRequest{ns: tt.ns, obj: binding, subResource: sub})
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
	// The match rules must name both, or the cases above would be skipped, not refused.
	if want := []string{"CREATE pods/binding", "CREATE bindings"}; !slices.Equal(policy.arms, want) {
		t.Errorf("matches %q, want %q", policy.arms, want)
	}
}

// TestSignedNamespaceBindingsOnlyFromScheduler evaluates the policy on who sends a
// Binding, through both resources that take one: in a signed namespace only the scheduler
// and a holder of the verb on that namespace, granted cluster-wide, may bind a Pod.
func TestSignedNamespaceBindingsOnlyFromScheduler(t *testing.T) {
	policy := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-binding-sender", bindingSenderRules())
	const (
		scheduler = "system:kube-scheduler"
		question  = "bind-signed-pods||namespaces|||work"
		message   = "this namespace requires signed start programs: only the scheduler, or a holder of the bind-signed-pods verb on this namespace, may bind a pod to a node"
	)
	for _, tt := range []struct {
		name        string
		ns          map[string]string
		user        string // "tester" when empty
		annotations map[string]string
		allow       string // the one question the authorizer allows
		allowIn     string // the namespace whose every question it allows

		skipped bool
		ids     []string
		asked   []string
	}{
		{name: "another client", ns: signedNamespace, ids: []string{"B3"}, asked: []string{question}},
		{name: "another client with an annotation", ns: signedNamespace, annotations: map[string]string{"example.com/note": "x"}, ids: []string{"B3"}, asked: []string{question}},
		{name: "a wildcard Role inside the namespace", ns: signedNamespace, allowIn: "work", ids: []string{"B3"}, asked: []string{question}},
		{name: "the verb on another namespace", ns: signedNamespace, allow: "bind-signed-pods||namespaces|||other", ids: []string{"B3"}, asked: []string{question}},
		{name: "the verb that relaxes the bounds", ns: signedNamespace, allow: "relax-pod-bounds||namespaces|||work", ids: []string{"B3"}, asked: []string{question}},
		{name: "a ServiceAccount named like the scheduler", ns: signedNamespace, user: "system:serviceaccount:work:kube-scheduler", ids: []string{"B3"}, asked: []string{question}},
		{name: "the controller manager", ns: signedNamespace, user: "system:kube-controller-manager", ids: []string{"B3"}, asked: []string{question}},

		{name: "the scheduler", ns: signedNamespace, user: scheduler},
		{name: "a holder of the verb", ns: signedNamespace, allow: question, asked: []string{question}},

		{name: "another client in a namespace that asks for no signature", ns: markedNamespace, skipped: true},
		{name: "another client in an unmarked namespace", ns: plainNamespace, skipped: true},
	} {
		for _, sub := range []string{"binding", ""} {
			resource := "bindings"
			if sub != "" {
				resource = "pods/" + sub
			}
			t.Run(tt.name+"/"+resource, func(t *testing.T) {
				binding := &corev1.Binding{
					ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "work", UID: "1", Annotations: tt.annotations},
					Target:     corev1.ObjectReference{Kind: "Node", Name: "node"},
				}
				authz := &markAuthorizer{allow: tt.allow, allowIn: tt.allowIn}
				judged, refused := policy.review(t, boundsRequest{ns: tt.ns, obj: binding, subResource: sub, user: tt.user, authz: authz})
				if judged == tt.skipped {
					t.Fatalf("evaluated = %v, want %v", judged, !tt.skipped)
				}
				if ids := refusedIDs(refused); !slices.Equal(ids, tt.ids) {
					t.Fatalf("refused by %v, want %v", refused, tt.ids)
				}
				if len(refused) > 0 && refused[0].message != message {
					t.Errorf("message = %q,\n     want %q", refused[0].message, message)
				}
				if !slices.Equal(authz.asked, tt.asked) {
					t.Errorf("the authorizer was asked %q, want %q", authz.asked, tt.asked)
				}
			})
		}
	}
	// The match rules must name both, or the cases above would be skipped, not refused.
	if want := []string{"CREATE pods/binding", "CREATE bindings"}; !slices.Equal(policy.arms, want) {
		t.Errorf("matches %q, want %q", policy.arms, want)
	}

	// Under another name the scheduler could place no Pod of a signed namespace.
	t.Run("the executor names the scheduler the same", func(t *testing.T) {
		if got, ok := stringConstants(t, "../executor/supervised.go")["schedulerCN"]; !ok || got != schedulerUsername {
			t.Errorf("pkg/executor schedulerCN = %q (declared: %t), want %q", got, ok, schedulerUsername)
		}
	})
}

// selectsSigned holds a binding of the policy name to the namespaces that ask for
// signatures.
func selectsSigned(t *testing.T, name string, match *admissionregistrationv1.MatchResources) {
	t.Helper()
	if match == nil {
		t.Errorf("%s covers every namespace, want the signed ones", name)
		return
	}
	selector, err := metav1.LabelSelectorAsSelector(match.NamespaceSelector)
	if err != nil {
		t.Fatalf("%s namespace selector: %v", name, err)
	}
	for _, tt := range []struct {
		ns   map[string]string
		want bool
	}{{signedNamespace, true}, {markedNamespace, false}, {plainNamespace, false}} {
		if got := selector.Matches(labels.Set(tt.ns)); got != tt.want {
			t.Errorf("%s selects %v = %v, want %v", name, tt.ns, got, tt.want)
		}
	}
}

// TestProvisionNamespaceMark holds the provisioned objects to their shape, and the
// provisioning to create-or-update.
func TestProvisionNamespaceMark(t *testing.T) {
	ctx := context.Background()

	t.Run("shape", func(t *testing.T) {
		cs := fake.NewClientset()
		if err := ProvisionNamespaceMark(ctx, cs); err != nil {
			t.Fatalf("ProvisionNamespaceMark: %v", err)
		}
		api := cs.AdmissionregistrationV1()
		for name, wantMatch := range map[string][]string{
			"k3sm-namespace-bounds-mark": {
				"CREATE namespaces", "UPDATE namespaces",
				"CREATE namespaces/status", "UPDATE namespaces/status",
				"CREATE namespaces/finalize", "UPDATE namespaces/finalize",
			},
			"k3sm-namespace-signature-stamp-required": {"CREATE pods", "UPDATE pods", "UPDATE pods/ephemeralcontainers"},
			"k3sm-namespace-signature-stamp-check":    {"CREATE pods", "UPDATE pods", "UPDATE pods/status"},
			"k3sm-namespace-binding-check":            {"CREATE pods/binding", "CREATE bindings"},
			"k3sm-namespace-binding-sender":           {"CREATE pods/binding", "CREATE bindings"},
		} {
			pol, err := api.ValidatingAdmissionPolicies().Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("get policy: %v", err)
			}
			if pol.Spec.FailurePolicy == nil || *pol.Spec.FailurePolicy != admissionregistrationv1.Fail {
				t.Errorf("%s failurePolicy = %v, want Fail", name, pol.Spec.FailurePolicy)
			}
			if match := matchArms(pol.Spec.MatchConstraints); !slices.Equal(match, wantMatch) {
				t.Errorf("%s matches %q, want %q", name, match, wantMatch)
			}
			binding, err := api.ValidatingAdmissionPolicyBindings().Get(ctx, name+"-binding", metav1.GetOptions{})
			if err != nil {
				t.Fatalf("get binding: %v", err)
			}
			if binding.Spec.PolicyName != name || !slices.Equal(binding.Spec.ValidationActions, []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}) {
				t.Errorf("%s binding spec = %+v", name, binding.Spec)
			}
			if name == "k3sm-namespace-signature-stamp-required" || name == "k3sm-namespace-binding-sender" {
				selectsSigned(t, name, binding.Spec.MatchResources)
			} else if binding.Spec.MatchResources != nil {
				t.Errorf("%s does not cover every namespace: %+v", name, binding.Spec.MatchResources)
			}
		}

		pol, err := api.MutatingAdmissionPolicies().Get(ctx, "k3sm-namespace-signature-stamp", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get mutating policy: %v", err)
		}
		if pol.Spec.FailurePolicy == nil || *pol.Spec.FailurePolicy != admissionregistrationv1.Fail {
			t.Errorf("stamp failurePolicy = %v, want Fail", pol.Spec.FailurePolicy)
		}
		if pol.Spec.ReinvocationPolicy != admissionregistrationv1.NeverReinvocationPolicy {
			t.Errorf("stamp reinvocationPolicy = %q, want Never", pol.Spec.ReinvocationPolicy)
		}
		if match := matchArms(pol.Spec.MatchConstraints); !slices.Equal(match, []string{"CREATE pods"}) {
			t.Errorf("stamp matches %q, want only CREATE pods", match)
		}
		binding, err := api.MutatingAdmissionPolicyBindings().Get(ctx, "k3sm-namespace-signature-stamp-binding", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get mutating binding: %v", err)
		}
		if binding.Spec.PolicyName != pol.Name {
			t.Errorf("stamp binding spec = %+v", binding.Spec)
		}
		selectsSigned(t, pol.Name, binding.Spec.MatchResources)
	})

	t.Run("a restart writes only what drifted", func(t *testing.T) {
		fakeAPI := newPopulatedAPIServer()
		cfg := fakeConfig(fakeAPI)
		cfg.ContentType = "application/json"
		cs, err := NewClient(cfg)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		provisionTwice := func() {
			t.Helper()
			for range 2 {
				if err := ProvisionNamespaceMark(ctx, cs); err != nil {
					t.Fatalf("ProvisionNamespaceMark: %v", err)
				}
			}
		}
		provisionTwice()
		if len(fakeAPI.objects) != 12 {
			t.Fatalf("%d objects stored, want 12", len(fakeAPI.objects))
		}
		if len(fakeAPI.updates) != 0 {
			t.Fatalf("an unchanged set was rewritten: %v", fakeAPI.updates)
		}
		for key, obj := range fakeAPI.objects {
			spec := obj["spec"].(map[string]any)
			if strings.Contains(key, "bindings/") {
				spec["matchResources"] = map[string]any{"objectSelector": map[string]any{"matchLabels": map[string]any{"drifted": "true"}}}
			} else {
				spec["failurePolicy"] = "Ignore"
			}
		}
		provisionTwice()
		for key := range fakeAPI.objects {
			if fakeAPI.updates[key] != 1 {
				t.Errorf("%s was rewritten %d times, want once", key, fakeAPI.updates[key])
			}
		}
	})

	t.Run("without the stamp policy the checks are still provisioned", func(t *testing.T) {
		cs := fake.NewClientset()
		errRefused := errors.New("seeded create failure")
		cs.PrependReactor("create", "mutatingadmissionpolicies", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errRefused
		})
		err := ProvisionNamespaceMark(ctx, cs)
		if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "namespace bounds are not enforced") {
			t.Fatalf("error = %v, want the seeded one, saying the bounds are not enforced", err)
		}
		for _, name := range []string{"k3sm-namespace-bounds-mark-binding", "k3sm-namespace-signature-stamp-required-binding", "k3sm-namespace-signature-stamp-check-binding", "k3sm-namespace-binding-sender-binding"} {
			if _, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, name, metav1.GetOptions{}); err != nil {
				t.Errorf("%s was not provisioned: %v", name, err)
			}
		}
	})
}
