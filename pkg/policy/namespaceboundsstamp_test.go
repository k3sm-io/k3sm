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
	"maps"
	"slices"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/diff"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	boundsStampKey   = "k3sm.io/pod-bounds"
	boundsCapableKey = "k3sm.io/pod-bounds-capable"
)

// boundsStampExpression returns the provisioned bounds stamp mutation.
func boundsStampExpression(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	cs := fake.NewClientset()
	if err := ProvisionNamespaceBoundsStamp(ctx, cs); err != nil {
		t.Fatalf("ProvisionNamespaceBoundsStamp: %v", err)
	}
	mutation, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(ctx, "k3sm-namespace-bounds-stamp", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get mutating policy: %v", err)
	}
	if len(mutation.Spec.Mutations) != 1 || mutation.Spec.Mutations[0].JSONPatch == nil {
		t.Fatalf("mutations = %+v, want one JSONPatch", mutation.Spec.Mutations)
	}
	return mutation.Spec.Mutations[0].JSONPatch.Expression
}

// TestBoundsStampAdmission evaluates the provisioned bounds stamp mutation, alone and
// beside the signature one, the policy that needs the stamp in a marked namespace, and the
// one that checks a stamp in every namespace.
func TestBoundsStampAdmission(t *testing.T) {
	expression := boundsStampExpression(t)
	required := compileBoundsPolicy(t, ProvisionNamespaceBoundsStamp, "k3sm-namespace-bounds-stamp-required", boundsStampRequiredRules())
	check := compileBoundsPolicy(t, ProvisionNamespaceBoundsStamp, "k3sm-namespace-bounds-stamp-check", boundsStampCheckRules())
	type entries = map[string]string
	const (
		msgAbsent  = "this namespace has pod bounds: the pod was not stamped (is the stamp policy installed?)"
		msgOthers  = "this namespace has pod bounds: the pod's nodeSelector entry k3sm.io/pod-bounds-capable conflicts with them; remove it"
		msgValue   = `annotation k3sm.io/pod-bounds must be "v1"`
		msgChanged = "annotation k3sm.io/pod-bounds cannot be changed after the pod is created"
		msgPlaced  = "this namespace has pod bounds: a pod that names its node is refused"
	)
	onNode := withSpec(func(s *corev1.PodSpec) { s.NodeName = "mac-0" })

	for _, tt := range []struct {
		name                      string
		ns                        map[string]string
		annotations, selector     entries
		wantAnnotations, wantNode entries
		conflict                  bool // the Pod is refused for its selector
	}{
		{name: "no annotations and no selector", ns: markedNamespace,
			wantAnnotations: entries{boundsStampKey: "v1"}, wantNode: entries{boundsCapableKey: "shares"}},
		{name: "maps with no entry", ns: markedNamespace, annotations: entries{}, selector: entries{},
			wantAnnotations: entries{boundsStampKey: "v1"}, wantNode: entries{boundsCapableKey: "shares"}},
		{name: "other entries are kept", ns: markedNamespace, annotations: entries{"example.com/note": "x"}, selector: entries{"disk": "ssd"},
			wantAnnotations: entries{"example.com/note": "x", boundsStampKey: "v1"}, wantNode: entries{"disk": "ssd", boundsCapableKey: "shares"}},
		{name: "an author's own value is replaced", ns: markedNamespace, annotations: entries{boundsStampKey: "none"},
			wantAnnotations: entries{boundsStampKey: "v1"}, wantNode: entries{boundsCapableKey: "shares"}},
		{name: "already stamped", ns: markedNamespace, annotations: entries{boundsStampKey: "v1"}, selector: entries{boundsCapableKey: "shares"},
			wantAnnotations: entries{boundsStampKey: "v1"}, wantNode: entries{boundsCapableKey: "shares"}},
		{name: "a mark with an unknown value still stamps", ns: entries{markKey: "v9"},
			wantAnnotations: entries{boundsStampKey: "v1"}, wantNode: entries{boundsCapableKey: "shares"}},
		{name: "a conflicting selector is kept and refused", ns: markedNamespace, selector: entries{boundsCapableKey: "false"},
			wantAnnotations: entries{boundsStampKey: "v1"}, wantNode: entries{boundsCapableKey: "false"}, conflict: true},
		{name: "the value of an older node is kept and refused", ns: markedNamespace, selector: entries{boundsCapableKey: "true"},
			wantAnnotations: entries{boundsStampKey: "v1"}, wantNode: entries{boundsCapableKey: "true"}, conflict: true},
		{name: "an unmarked namespace", ns: plainNamespace, annotations: entries{"example.com/note": "x"}, selector: entries{"disk": "ssd"},
			wantAnnotations: entries{"example.com/note": "x"}, wantNode: entries{"disk": "ssd"}},
		{name: "a namespace with no labels"},
	} {
		t.Run("mutation/"+tt.name, func(t *testing.T) {
			in := boundsPod(withNodeSelector(tt.selector), func(p *corev1.Pod) { p.Annotations = maps.Clone(tt.annotations) })
			want := in.DeepCopy()
			want.Annotations, want.Spec.NodeSelector = tt.wantAnnotations, tt.wantNode
			got := stampPod(t, expression, tt.ns, in)
			// The patcher decodes the Pod from JSON, which fills in the kind and the API
			// version that a typed Pod leaves empty. Every other field is compared.
			got.TypeMeta = metav1.TypeMeta{}
			if !apiequality.Semantic.DeepEqual(got, want) {
				t.Fatalf("the mutation changed more, or less, than the stamp and the selector (- want, + got):\n%s", diff.Diff(want, got))
			}
			// A Pod the mutation left alone is evaluated by neither policy.
			_, stamped := tt.wantAnnotations[boundsStampKey]
			judged, refused := check.review(t, boundsRequest{ns: tt.ns, obj: got})
			if judged != stamped || len(refused) != 0 {
				t.Errorf("check: evaluated = %v, want %v; refused by %v", judged, stamped, refused)
			}
			var wantRefused []boundsRefusal
			if tt.conflict {
				wantRefused = []boundsRefusal{{"D1", msgOthers}}
			}
			judged, refused = required.review(t, boundsRequest{ns: tt.ns, obj: got})
			if judged != stamped || !slices.Equal(refused, wantRefused) {
				t.Errorf("required: evaluated = %v, want %v; refused by %v, want %v", judged, stamped, refused, wantRefused)
			}
		})
	}

	t.Run("mutation/a Pod that names its node is stamped and refused", func(t *testing.T) {
		_, refused := check.review(t, boundsRequest{ns: markedNamespace, obj: stampPod(t, expression, markedNamespace, boundsPod(onNode))})
		if ids := refusedIDs(refused); !slices.Equal(ids, []string{"D4"}) {
			t.Fatalf("refused by %v, want D4", refused)
		}
	})

	// The apiserver runs both mutations on a Pod of a signed namespace, in either order,
	// and each patches the maps the other may just have created.
	signature := stampExpression(t)
	signatureCheck := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-signature-stamp-check", signatureStampCheckRules())
	for name, order := range map[string][]string{
		"the signature stamp first": {signature, expression},
		"the bounds stamp first":    {expression, signature},
	} {
		t.Run("mutation/"+name, func(t *testing.T) {
			got := boundsPod()
			for _, e := range order {
				got = stampPod(t, e, signedNamespace, got)
			}
			got.TypeMeta = metav1.TypeMeta{}
			want := boundsPod(withPodAnnotation(stampKey, "signed"), withPodAnnotation(boundsStampKey, "v1"),
				withNodeSelector(entries{capableKey: "true", boundsCapableKey: "shares"}))
			if !apiequality.Semantic.DeepEqual(got, want) {
				t.Fatalf("the Pod does not carry both stamps and both selectors (- want, + got):\n%s", diff.Diff(want, got))
			}
			for name, policy := range map[string]*boundsPolicy{"bounds required": required, "bounds": check, "signature": signatureCheck} {
				judged, refused := policy.review(t, boundsRequest{ns: signedNamespace, obj: got})
				if !judged || len(refused) != 0 {
					t.Errorf("%s check: evaluated = %v, want true; refused by %v", name, judged, refused)
				}
			}
		})
	}

	stamp := func(value string) func(*corev1.Pod) { return withPodAnnotation(boundsStampKey, value) }
	capable := withNodeSelector(entries{boundsCapableKey: "shares"})
	others := withNodeSelector(entries{boundsCapableKey: "false"})
	finalizer := func(p *corev1.Pod) { p.Finalizers = []string{"example.com/hold"} }
	running := func(p *corev1.Pod) { p.Status.Phase = corev1.PodRunning }
	for _, tt := range []struct {
		policy  *boundsPolicy
		name    string
		req     boundsRequest
		skipped bool
		ids     []string
		message string
	}{
		{policy: required, name: "stamp and selector absent", req: boundsRequest{ns: markedNamespace, obj: boundsPod()}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "stamp absent", req: boundsRequest{ns: markedNamespace, obj: boundsPod(capable)}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "selector absent", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"))}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "another selector alone", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), withNodeSelector(entries{"disk": "ssd"}))}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "stamp and selector wrong", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v2"), others)}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "conflicting selector", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), others)}, ids: []string{"D1"}, message: msgOthers},
		{policy: required, name: "the signature stamp does not count", req: boundsRequest{ns: signedNamespace, obj: boundsPod(withPodAnnotation(stampKey, "signed"), withNodeSelector(entries{capableKey: "true"}))}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "stamp absent under a mark with an unknown value", req: boundsRequest{ns: entries{markKey: "v9"}, obj: boundsPod()}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "unknown stamp", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v2"), capable)}, ids: []string{"D1"}, message: msgAbsent},
		{policy: required, name: "stamped and selected", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), capable)}},
		{policy: required, name: "stamp set by hand in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp("v1"))}, skipped: true},
		{policy: required, name: "finalizer write on a Pod older than the mark", req: boundsRequest{ns: markedNamespace, obj: boundsPod(finalizer), old: boundsPod()}, skipped: true},

		{policy: check, name: "unknown stamp in a marked namespace", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v2"), capable)}, ids: []string{"D2"}, message: msgValue},
		{policy: check, name: "unknown stamp in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp("v2"))}, ids: []string{"D2"}, message: msgValue},
		{policy: check, name: "empty stamp in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp(""))}, ids: []string{"D2"}, message: msgValue},

		{policy: check, name: "stamp removed", req: boundsRequest{ns: markedNamespace, obj: boundsPod(), old: boundsPod(stamp("v1"))}, ids: []string{"D3"}, message: msgChanged},
		{policy: check, name: "stamp changed", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v2")), old: boundsPod(stamp("v1"))}, ids: []string{"D3"}, message: msgChanged},
		{policy: check, name: "stamp added later", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1")), old: boundsPod()}, ids: []string{"D3"}, message: msgChanged},
		{policy: check, name: "stamp removed in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(), old: boundsPod(stamp("v1"))}, ids: []string{"D3"}, message: msgChanged},
		{policy: check, name: "stamp removed by a status write", req: boundsRequest{ns: markedNamespace, obj: boundsPod(running), old: boundsPod(stamp("v1")), subResource: "status"}, ids: []string{"D3"}, message: msgChanged},

		{policy: check, name: "stamped with nodeName", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), capable, onNode)}, ids: []string{"D4"}, message: msgPlaced},
		{policy: check, name: "stamped by hand with nodeName", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp("v1"), onNode)}, ids: []string{"D4"}, message: msgPlaced},

		{policy: check, name: "stamped and selected", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), capable)}},
		{policy: check, name: "stamp set by hand in an unmarked namespace", req: boundsRequest{ns: plainNamespace, obj: boundsPod(stamp("v1"))}},
		{policy: check, name: "finalizer write on a placed Pod", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), capable, onNode, finalizer), old: boundsPod(stamp("v1"), capable, onNode)}},
		{policy: check, name: "finalizer write on a Pod stored with an unknown stamp", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v2"), finalizer), old: boundsPod(stamp("v2"))}},
		{policy: check, name: "another annotation written", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), withPodAnnotation("example.com/note", "x")), old: boundsPod(stamp("v1"))}},
		{policy: check, name: "status write on a stamped Pod", req: boundsRequest{ns: markedNamespace, obj: boundsPod(stamp("v1"), running), old: boundsPod(stamp("v1")), subResource: "status"}},

		{policy: check, name: "unstamped Pod in a marked namespace", req: boundsRequest{ns: markedNamespace, obj: boundsPod()}, skipped: true},
		{policy: check, name: "finalizer write on a Pod older than the mark", req: boundsRequest{ns: markedNamespace, obj: boundsPod(finalizer), old: boundsPod()}, skipped: true},
		{policy: check, name: "status write on a Pod older than the mark", req: boundsRequest{ns: markedNamespace, obj: boundsPod(running), old: boundsPod(), subResource: "status"}, skipped: true},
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

	// Neither validating policy evaluates an unstamped Pod outside a marked namespace.
	for name, req := range map[string]boundsRequest{
		"CREATE":                          {ns: plainNamespace, obj: boundsPod()},
		"CREATE with nodeName":            {ns: plainNamespace, obj: boundsPod(onNode)},
		"CREATE with no namespace labels": {obj: boundsPod()},
		"UPDATE":                          {ns: plainNamespace, obj: boundsPod(finalizer), old: boundsPod()},
		"UPDATE of the status":            {ns: plainNamespace, obj: boundsPod(running), old: boundsPod(), subResource: "status"},
	} {
		t.Run("unstamped in an unmarked namespace/"+name, func(t *testing.T) {
			for policyName, policy := range map[string]*boundsPolicy{"required": required, "check": check} {
				if judged, refused := policy.review(t, req); judged {
					t.Errorf("%s: evaluated, and refused by %v", policyName, refused)
				}
			}
		})
	}

	// A selector the node side spells differently would leave every stamped Pod Pending,
	// and a stamp it spells differently would be ignored.
	t.Run("the node side declares the same strings", func(t *testing.T) {
		node := stringConstants(t, "../provider/boundsports.go")
		for name, want := range map[string]string{
			"boundsCapableLabel":    boundsCapableLabel,
			"boundsCapableValue":    boundsCapableValue,
			"boundsStampAnnotation": boundsStampAnnotation,
			"boundsStampValue":      boundsStampVersion,
		} {
			if got, ok := node[name]; !ok || got != want {
				t.Errorf("pkg/provider %s = %q (declared: %t), want %q", name, got, ok, want)
			}
		}
	})
}

// TestBoundedNamespaceBindingsOnlyFromScheduler evaluates the policy on who sends a Binding
// in a namespace with pod bounds, through both resources that take one: only the scheduler
// and a holder of the verb on that namespace, granted cluster-wide, may bind a Pod.
func TestBoundedNamespaceBindingsOnlyFromScheduler(t *testing.T) {
	policy := compileBoundsPolicy(t, ProvisionNamespaceBoundsStamp, "k3sm-namespace-bounds-binding-sender", boundsBindingSenderRules())
	signedPolicy := compileBoundsPolicy(t, ProvisionNamespaceMark, "k3sm-namespace-binding-sender", bindingSenderRules())
	const (
		scheduler      = "system:kube-scheduler"
		question       = "bind-bounded-pods||namespaces|||work"
		signedQuestion = "bind-signed-pods||namespaces|||work"
		message        = "this namespace has pod bounds: only the scheduler, or a holder of the bind-bounded-pods verb on this namespace, may bind a pod to a node"
	)
	for _, tt := range []struct {
		name    string
		ns      map[string]string
		user    string // "tester" when empty
		allow   string // the one question the authorizer allows
		allowIn string // the namespace whose every question it allows

		skipped       bool
		ids           []string
		asked         []string
		signedRefuses bool // the sender policy of the signed namespaces refuses it
	}{
		{name: "another client", ns: markedNamespace, ids: []string{"D5"}, asked: []string{question}},
		{name: "another client under a mark with an unknown value", ns: map[string]string{markKey: "v9"}, ids: []string{"D5"}, asked: []string{question}},
		{name: "a wildcard Role inside the namespace", ns: markedNamespace, allowIn: "work", ids: []string{"D5"}, asked: []string{question}},
		{name: "the verb on another namespace", ns: markedNamespace, allow: "bind-bounded-pods||namespaces|||other", ids: []string{"D5"}, asked: []string{question}},
		{name: "the verb of the signed namespaces", ns: markedNamespace, allow: signedQuestion, ids: []string{"D5"}, asked: []string{question}},
		{name: "a ServiceAccount named like the scheduler", ns: markedNamespace, user: "system:serviceaccount:work:kube-scheduler", ids: []string{"D5"}, asked: []string{question}},

		{name: "the scheduler", ns: markedNamespace, user: scheduler},
		{name: "a holder of the verb", ns: markedNamespace, allow: question, asked: []string{question}},

		// With both marks both policies judge the Binding, each by its own verb.
		{name: "the scheduler in a signed namespace", ns: signedNamespace, user: scheduler},
		{name: "a holder of the verb in a signed namespace", ns: signedNamespace, allow: question, asked: []string{question}, signedRefuses: true},
		{name: "a holder of the signed verb in a signed namespace", ns: signedNamespace, allow: signedQuestion, ids: []string{"D5"}, asked: []string{question}},

		{name: "another client in an unmarked namespace", ns: plainNamespace, skipped: true},
		{name: "another client in a namespace with no labels", skipped: true},
	} {
		for _, sub := range []string{"binding", ""} {
			resource := "bindings"
			if sub != "" {
				resource = "pods/" + sub
			}
			t.Run(tt.name+"/"+resource, func(t *testing.T) {
				binding := &corev1.Binding{
					ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "work", UID: "1"},
					Target:     corev1.ObjectReference{Kind: "Node", Name: "node"},
				}
				authz := &markAuthorizer{allow: tt.allow, allowIn: tt.allowIn}
				req := boundsRequest{ns: tt.ns, obj: binding, subResource: sub, user: tt.user, authz: authz}
				judged, refused := policy.review(t, req)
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
				if _, refused := signedPolicy.review(t, req); (len(refused) > 0) != tt.signedRefuses {
					t.Errorf("the signed namespaces' policy refused by %v, want a refusal: %v", refused, tt.signedRefuses)
				}
			})
		}
	}
	// The match rules must name both, or the cases above would be skipped, not refused.
	if want := []string{"CREATE pods/binding", "CREATE bindings"}; !slices.Equal(policy.arms, want) {
		t.Errorf("matches %q, want %q", policy.arms, want)
	}
}

// selectsMarked holds a binding of the policy name to the namespaces that carry the mark,
// whatever its value.
func selectsMarked(t *testing.T, name string, match *admissionregistrationv1.MatchResources) {
	t.Helper()
	if match == nil {
		t.Errorf("%s covers every namespace, want the marked ones", name)
		return
	}
	selector, err := metav1.LabelSelectorAsSelector(match.NamespaceSelector)
	if err != nil {
		t.Fatalf("%s namespace selector: %v", name, err)
	}
	for _, tt := range []struct {
		ns   map[string]string
		want bool
	}{{markedNamespace, true}, {signedNamespace, true}, {map[string]string{markKey: "v9"}, true}, {plainNamespace, false}} {
		if got := selector.Matches(labels.Set(tt.ns)); got != tt.want {
			t.Errorf("%s selects %v = %v, want %v", name, tt.ns, got, tt.want)
		}
	}
}

// TestProvisionNamespaceBoundsStamp holds the provisioned objects to their shape, and the
// provisioning to create-or-update.
func TestProvisionNamespaceBoundsStamp(t *testing.T) {
	ctx := context.Background()

	t.Run("shape", func(t *testing.T) {
		cs := fake.NewClientset()
		if err := ProvisionNamespaceBoundsStamp(ctx, cs); err != nil {
			t.Fatalf("ProvisionNamespaceBoundsStamp: %v", err)
		}
		api := cs.AdmissionregistrationV1()

		stamp, err := api.MutatingAdmissionPolicies().Get(ctx, "k3sm-namespace-bounds-stamp", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get mutating policy: %v", err)
		}
		if stamp.Spec.FailurePolicy == nil || *stamp.Spec.FailurePolicy != admissionregistrationv1.Fail {
			t.Errorf("stamp failurePolicy = %v, want Fail", stamp.Spec.FailurePolicy)
		}
		if stamp.Spec.ReinvocationPolicy != admissionregistrationv1.NeverReinvocationPolicy {
			t.Errorf("stamp reinvocationPolicy = %q, want Never", stamp.Spec.ReinvocationPolicy)
		}
		if match := matchArms(stamp.Spec.MatchConstraints); !slices.Equal(match, []string{"CREATE pods"}) {
			t.Errorf("stamp matches %q, want only CREATE pods", match)
		}
		stampBinding, err := api.MutatingAdmissionPolicyBindings().Get(ctx, "k3sm-namespace-bounds-stamp-binding", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get mutating binding: %v", err)
		}
		if stampBinding.Spec.PolicyName != stamp.Name {
			t.Errorf("stamp binding spec = %+v", stampBinding.Spec)
		}
		selectsMarked(t, stamp.Name, stampBinding.Spec.MatchResources)

		for name, wantMatch := range map[string][]string{
			"k3sm-namespace-bounds-stamp-required": {"CREATE pods"},
			"k3sm-namespace-bounds-stamp-check":    {"CREATE pods", "UPDATE pods", "UPDATE pods/status"},
			"k3sm-namespace-bounds-binding-sender": {"CREATE pods/binding", "CREATE bindings"},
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
			if name == "k3sm-namespace-bounds-stamp-check" {
				if binding.Spec.MatchResources != nil {
					t.Errorf("%s does not cover every namespace: %+v", name, binding.Spec.MatchResources)
				}
				continue
			}
			if len(pol.Spec.MatchConditions) != 0 {
				t.Errorf("%s has the match conditions %v, want none", name, pol.Spec.MatchConditions)
			}
			selectsMarked(t, name, binding.Spec.MatchResources)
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
		provisionTwice := func() {
			t.Helper()
			for range 2 {
				if err := ProvisionNamespaceBoundsStamp(ctx, cs); err != nil {
					t.Fatalf("ProvisionNamespaceBoundsStamp: %v", err)
				}
			}
		}
		provisionTwice()
		if len(fakeAPI.objects) != 8 {
			t.Fatalf("%d objects stored, want 8", len(fakeAPI.objects))
		}
		if len(fakeAPI.updates) != 0 {
			t.Fatalf("an unchanged set was rewritten: %v", fakeAPI.updates)
		}
		drifted := map[string]any{"objectSelector": map[string]any{"matchLabels": map[string]any{"drifted": "true"}}}
		for key, obj := range fakeAPI.objects {
			spec := obj["spec"].(map[string]any)
			if strings.Contains(key, "bindings/") {
				spec["matchResources"] = drifted
			} else {
				spec["failurePolicy"] = "Ignore"
			}
		}
		provisionTwice()
		for key, obj := range fakeAPI.objects {
			if fakeAPI.updates[key] != 1 {
				t.Errorf("%s was rewritten %d times, want once", key, fakeAPI.updates[key])
			}
			spec := obj["spec"].(map[string]any)
			if !strings.Contains(key, "bindings/") && spec["failurePolicy"] != "Fail" {
				t.Errorf("%s failurePolicy = %v after the restart, want Fail", key, spec["failurePolicy"])
			}
			if apiequality.Semantic.DeepEqual(spec["matchResources"], drifted) {
				t.Errorf("%s kept its drifted matchResources", key)
			}
		}
	})

	t.Run("without the stamp policy the checks are still provisioned", func(t *testing.T) {
		cs := fake.NewClientset()
		errRefused := errors.New("seeded create failure")
		cs.PrependReactor("create", "mutatingadmissionpolicies", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errRefused
		})
		err := ProvisionNamespaceBoundsStamp(ctx, cs)
		if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "namespace bounds are not enforced") {
			t.Fatalf("error = %v, want the seeded one, saying the bounds are not enforced", err)
		}
		for _, name := range []string{"k3sm-namespace-bounds-stamp-required-binding", "k3sm-namespace-bounds-stamp-check-binding", "k3sm-namespace-bounds-binding-sender-binding"} {
			if _, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, name, metav1.GetOptions{}); err != nil {
				t.Errorf("%s was not provisioned: %v", name, err)
			}
		}
	})
}
