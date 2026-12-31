//go:build k3sm_flag_namespace_expiry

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

package nsexpiry

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	celtypes "github.com/google/cel-go/common/types"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
	"k8s.io/client-go/kubernetes/fake"
)

var (
	namespaceGVK = schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}
	namespaceGVR = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
)

// boolExpr is the accessor the apiserver's compiler takes for a validation.
type boolExpr string

func (e boolExpr) GetExpression() string  { return string(e) }
func (boolExpr) ReturnTypes() []*cel.Type { return []*cel.Type{cel.BoolType} }

// compiledPolicy is desiredPolicy compiled with the apiserver's own compiler.
type compiledPolicy struct {
	matcher     matchconditions.Matcher
	validations plugincel.ConditionEvaluator
	messages    []string
}

func compilePolicy(t *testing.T) *compiledPolicy {
	t.Helper()
	spec := desiredPolicy().Spec
	compiler, err := plugincel.NewCompositedCompiler(environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion()))
	if err != nil {
		t.Fatalf("compiler: %v", err)
	}
	decls := plugincel.OptionalVariableDeclarations{HasAuthorizer: true}
	var conditions, validations []plugincel.ExpressionAccessor
	for i := range spec.MatchConditions {
		conditions = append(conditions, (*matchconditions.MatchCondition)(&spec.MatchConditions[i]))
	}
	c := &compiledPolicy{}
	for _, v := range spec.Validations {
		validations = append(validations, boolExpr(v.Expression))
		c.messages = append(c.messages, v.Message)
	}
	match := compiler.CompileCondition(conditions, decls, environment.StoredExpressions)
	c.validations = compiler.CompileCondition(validations, decls, environment.StoredExpressions)
	for _, ev := range []plugincel.ConditionEvaluator{match, c.validations} {
		if errs := ev.CompilationErrors(); len(errs) > 0 {
			t.Fatalf("the policy does not compile: %v", errs)
		}
	}
	c.matcher = matchconditions.NewMatcher(match, spec.FailurePolicy, "policy", "validate", policyName)
	return c
}

// review judges a request as the apiserver does. A nil old is a CREATE. It returns
// whether the match condition let the validations run, and the message of each one
// that refused; an evaluation error refuses too, as failurePolicy Fail makes it.
func (c *compiledPolicy) review(t *testing.T, ns, old *corev1.Namespace, subresource string) (judged bool, refusals []string) {
	t.Helper()
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	op := admission.Create
	var oldObj runtime.Object
	var options runtime.Object = &metav1.CreateOptions{}
	if old != nil {
		op, oldObj, options = admission.Update, old, &metav1.UpdateOptions{}
	}
	attrs, err := admission.NewVersionedAttributes(
		admission.NewAttributesRecord(ns, oldObj, namespaceGVK, ns.Name, ns.Name, namespaceGVR,
			subresource, op, options, false, &user.DefaultInfo{Name: "tester"}),
		namespaceGVK, admission.NewObjectInterfacesFromScheme(scheme))
	if err != nil {
		t.Fatalf("versioned attributes: %v", err)
	}
	matched := c.matcher.Match(ctx, attrs, nil, nil)
	if matched.Error != nil {
		t.Fatalf("match condition: %v", matched.Error)
	}
	if !matched.Matches {
		return false, nil
	}
	request := plugincel.CreateAdmissionRequest(attrs.Attributes, metav1.GroupVersionResource(namespaceGVR), metav1.GroupVersionKind(namespaceGVK))
	results, _, err := c.validations.ForInput(ctx, attrs, request, plugincel.OptionalVariableBindings{}, nil, celconfig.RuntimeCELCostBudget)
	if err != nil {
		t.Fatalf("validations: %v", err)
	}
	for i, r := range results {
		switch {
		case r.Error != nil:
			refusals = append(refusals, "error: "+r.Error.Error())
		case r.EvalResult != celtypes.True:
			refusals = append(refusals, c.messages[i])
		}
	}
	return true, refusals
}

// namespace returns a Namespace carrying the annotation, unless lifetime is "-".
func namespace(name, lifetime string) *corev1.Namespace {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: map[string]string{"example.com/other": "x"}}}
	if lifetime != "-" {
		ns.Annotations[ExpireAfterAnnotation] = lifetime
	}
	return ns
}

// TestNamespaceExpiryAdmission judges requests with the policy as it is provisioned.
func TestNamespaceExpiryAdmission(t *testing.T) {
	const (
		notLater  = "not added or changed"
		protected = "never expire"
		badValue  = "must be one unsigned Go duration"
	)
	bare := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
	relabeled := namespace("dev", "2h")
	relabeled.Labels = map[string]string{"team": "a"}

	type request struct {
		name        string
		ns, old     *corev1.Namespace
		subresource string
		refused     string // part of the one refusal; empty when allowed
		unjudged    bool   // the match condition leaves the request out
	}
	tests := []request{
		{name: "create with a lifetime", ns: namespace("dev", "2h")},
		{name: "create at the floor", ns: namespace("dev", "10m")},
		{name: "create at the ceiling", ns: namespace("dev", "720h")},
		{name: "create with a compound lifetime", ns: namespace("dev", "1h30m")},
		{name: "create where a protected prefix is not one", ns: namespace("my-kube-x", "2h")},
		{name: "create unmarked", ns: namespace("dev", "-"), unjudged: true},
		{name: "create with no annotations", ns: bare, unjudged: true},
		{name: "create a protected name unmarked", ns: namespace("k3sm-x", "-"), unjudged: true},
		{name: "remove the key", ns: namespace("dev", "-"), old: namespace("dev", "2h"), unjudged: true},
		{name: "remove every annotation", ns: bare, old: namespace("dev", "2h"), unjudged: true},
		{name: "update unmarked", ns: namespace("dev", "-"), old: bare, unjudged: true},
		{name: "update something else", ns: relabeled, old: namespace("dev", "2h")},
		{name: "update a value from before the policy", ns: namespace("kube-x", "soon"), old: namespace("kube-x", "soon")},
		{name: "finalize unchanged", ns: namespace("dev", "2h"), old: namespace("dev", "2h"), subresource: "finalize"},
	}
	for _, sub := range []string{"", "status", "finalize"} {
		tests = append(tests,
			request{name: "add the key on update/" + sub, ns: namespace("dev", "2h"), old: namespace("dev", "-"), subresource: sub, refused: notLater},
			request{name: "add the key to no annotations/" + sub, ns: namespace("dev", "2h"), old: bare, subresource: sub, refused: notLater},
			request{name: "change the value/" + sub, ns: namespace("dev", "3h"), old: namespace("dev", "2h"), subresource: sub, refused: notLater},
		)
	}
	for _, name := range []string{"default", "kube-system", "kube-public", "kube-node-lease", "kube-x", "k3sm-registry", "k3sm-x"} {
		tests = append(tests, request{name: "protected name " + name, ns: namespace(name, "2h"), refused: protected})
	}
	for _, v := range []string{"", "10", "soon", "-1h", "+1h", " 1h", "1h ", "1h,2h", "1d", "9m59s", "0h", "720h0m1s", "721h"} {
		tests = append(tests, request{name: "lifetime " + v, ns: namespace("dev", v), refused: badValue})
	}
	// Too long for a duration at all: it matches the pattern and fails to convert.
	tests = append(tests, request{name: "lifetime overflow", ns: namespace("dev", "99999999999999h"), refused: "error: "})

	policy := compilePolicy(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			judged, refusals := policy.review(t, tc.ns, tc.old, tc.subresource)
			if judged == tc.unjudged {
				t.Errorf("judged = %v, want %v", judged, !tc.unjudged)
			}
			switch {
			case tc.refused == "" && len(refusals) > 0:
				t.Errorf("refused: %q", refusals)
			case tc.refused != "" && (len(refusals) != 1 || !strings.Contains(refusals[0], tc.refused)):
				t.Errorf("refusals = %q, want one with %q", refusals, tc.refused)
			}
		})
	}
}

// TestPolicyAgreesWithGo checks that the CEL and the Go read names and lifetimes
// alike, so that the controller accepts what admission let in.
func TestPolicyAgreesWithGo(t *testing.T) {
	policy := compilePolicy(t)
	allowed := func(name, lifetime string) bool {
		_, refusals := policy.review(t, namespace(name, lifetime), nil, "")
		return len(refusals) == 0
	}
	for _, name := range []string{"default", "default-x", "x-default", "kube", "kube-", "kube-x", "kubex", "k3sm", "k3sm-x", "my-k3sm-x"} {
		if got, want := allowed(name, "1h"), !Protected(name); got != want {
			t.Errorf("name %q: admission allows it = %v, Go = %v", name, got, want)
		}
	}
	for _, v := range []string{"", "1h", "1.5h", ".5h", "1.h", "1h1h", "600s", "600000ms", "599.9s", "10m", "10m0s", "720h", "720h1ns", "1H", "1h\n", "60 m", "1e3s", "99999999999999h"} {
		_, err := ParseLifetime(v)
		if got, want := allowed("dev", v), err == nil; got != want {
			t.Errorf("lifetime %q: admission allows it = %v, Go = %v (%v)", v, got, want, err)
		}
	}
}

// TestPolicyShape pins what the compiler does not see: which requests reach the
// policy, and that a refusal and an error both refuse.
func TestPolicyShape(t *testing.T) {
	p, b := desiredPolicy(), desiredBinding()
	if p.Spec.FailurePolicy == nil || *p.Spec.FailurePolicy != admissionregistrationv1.Fail {
		t.Errorf("failurePolicy = %v, want Fail", p.Spec.FailurePolicy)
	}
	if len(p.Spec.MatchConstraints.ResourceRules) != 1 {
		t.Fatalf("resource rules = %+v, want one", p.Spec.MatchConstraints.ResourceRules)
	}
	rule := p.Spec.MatchConstraints.ResourceRules[0]
	if want := []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update}; !slices.Equal(rule.Operations, want) {
		t.Errorf("operations = %v, want %v", rule.Operations, want)
	}
	if want := []string{"namespaces", "namespaces/status", "namespaces/finalize"}; !slices.Equal(rule.Resources, want) {
		t.Errorf("resources = %v, want %v", rule.Resources, want)
	}
	if b.Spec.PolicyName != p.Name {
		t.Errorf("the binding names policy %q, want %q", b.Spec.PolicyName, p.Name)
	}
	if want := []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}; !slices.Equal(b.Spec.ValidationActions, want) {
		t.Errorf("validationActions = %v, want %v", b.Spec.ValidationActions, want)
	}
}

// TestProvision checks that missing objects are created, current ones are left
// alone, and a changed one is replaced, which gives it a new creation time, and not
// edited in place.
func TestProvision(t *testing.T) {
	// stored returns the objects at the generations the apiserver would show.
	stored := func(policyGeneration, bindingGeneration int64) (*admissionregistrationv1.ValidatingAdmissionPolicy, *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
		p, b := desiredPolicy(), desiredBinding()
		p.Generation, b.Generation = policyGeneration, bindingGeneration
		return p, b
	}
	currentPolicy, currentBinding := stored(1, 1)
	restoredPolicy, restoredBinding := stored(3, 3)
	ignore := admissionregistrationv1.Ignore
	changedPolicy, changedBinding := stored(1, 1)
	changedPolicy.Spec.FailurePolicy = &ignore
	changedBinding.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Audit}
	const policies, bindings = "validatingadmissionpolicies", "validatingadmissionpolicybindings"

	for _, tc := range []struct {
		name   string
		stored []runtime.Object
		want   []string // the writes
	}{
		{"missing", nil, []string{"create " + policies, "create " + bindings}},
		{"current", []runtime.Object{currentPolicy, currentBinding}, nil},
		{"changed policy", []runtime.Object{changedPolicy, currentBinding}, []string{"delete " + policies, "create " + policies}},
		{"changed binding", []runtime.Object{currentPolicy, changedBinding}, []string{"delete " + bindings, "create " + bindings}},
		{"policy edited and restored", []runtime.Object{restoredPolicy, currentBinding}, []string{"delete " + policies, "create " + policies}},
		{"binding edited and restored", []runtime.Object{currentPolicy, restoredBinding}, []string{"delete " + bindings, "create " + bindings}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewClientset(tc.stored...)
			if err := Provision(context.Background(), cs); err != nil {
				t.Fatal(err)
			}
			var writes []string
			for _, a := range cs.Actions() {
				if a.GetVerb() != "get" {
					writes = append(writes, a.GetVerb()+" "+a.GetResource().Resource)
				}
			}
			if !slices.Equal(writes, tc.want) {
				t.Errorf("writes = %q, want %q", writes, tc.want)
			}
		})
	}
}

// TestNewRequiresAClient pins the one configuration New refuses.
func TestNewRequiresAClient(t *testing.T) {
	if r, err := New(Config{}); err == nil || errors.Unwrap(err) != nil || r != nil {
		t.Fatalf("New without a client = %v, %v, want a plain error", r, err)
	}
}
