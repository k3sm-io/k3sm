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
	"fmt"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"k3sm.io/k3sm/pkg/policy"
)

const (
	policyName  = "k3sm-namespace-expiry"
	bindingName = "k3sm-namespace-expiry-binding"
)

// PolicyName and BindingName are the names of the two objects that Provision creates, a
// ValidatingAdmissionPolicy and its binding.
const (
	PolicyName  = policyName
	BindingName = bindingName
)

// creationMargin is how much later than the policy and its binding a namespace must
// be created to be covered by them. An apiserver enforces a new policy a moment after
// it is stored, and servers' clocks differ a little.
const creationMargin = time.Minute

// markedExpr is the CEL test that the object expression root carries the annotation.
func markedExpr(root string) string {
	return fmt.Sprintf("(has(%[1]s.metadata.annotations) && '%[2]s' in %[1]s.metadata.annotations)", root, ExpireAfterAnnotation)
}

// valueExpr is the CEL for the annotation's value on root, which must carry it.
func valueExpr(root string) string {
	return fmt.Sprintf("%s.metadata.annotations['%s']", root, ExpireAfterAnnotation)
}

// desiredPolicy is the policy that lets only a namespace's creator declare a
// lifetime.
//
// The status and finalize subresources are matched because a write to either can
// carry the object's annotations. The match condition reads the new object alone:
// a request that leaves the namespace without the annotation either never had it or
// removes it, and both are allowed. It also bounds what failurePolicy Fail can
// refuse to the namespaces that opted in.
func desiredPolicy() *admissionregistrationv1.ValidatingAdmissionPolicy {
	fail := admissionregistrationv1.Fail
	invalid := metav1.StatusReasonInvalid
	value := valueExpr("object")
	return &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: policyName, Labels: map[string]string{policy.ManagedLabel: "true"}},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &fail,
			MatchConstraints: &admissionregistrationv1.MatchResources{
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionregistrationv1.RuleWithOperations{
						Operations: []admissionregistrationv1.OperationType{
							admissionregistrationv1.Create,
							admissionregistrationv1.Update,
						},
						Rule: admissionregistrationv1.Rule{
							APIGroups:   []string{""},
							APIVersions: []string{"v1"},
							Resources:   []string{"namespaces", "namespaces/status", "namespaces/finalize"},
						},
					},
				}},
			},
			MatchConditions: []admissionregistrationv1.MatchCondition{{
				Name:       "declares-a-lifetime",
				Expression: markedExpr("object"),
			}},
			Validations: []admissionregistrationv1.Validation{
				{
					Expression: fmt.Sprintf("request.operation != 'UPDATE' || (%s && %s == %s)", markedExpr("oldObject"), valueExpr("oldObject"), value),
					Message:    fmt.Sprintf("k3sm: %s is set when the namespace is created; it can be removed later, but not added or changed", ExpireAfterAnnotation),
					Reason:     &invalid,
				},
				{
					Expression: fmt.Sprintf("request.operation != 'CREATE' || !has(object.metadata.name) || !%s", protectedExpr("object.metadata.name")),
					Message:    fmt.Sprintf("k3sm: a namespace of this name cannot carry %s: default, kube-* and k3sm-* never expire", ExpireAfterAnnotation),
					Reason:     &invalid,
				},
				{
					Expression: fmt.Sprintf("request.operation != 'CREATE' || (%[1]s.matches(r'%[2]s') && duration(%[1]s) >= duration('%[3]s') && duration(%[1]s) <= duration('%[4]s'))",
						value, lifetimePattern, MinLifetime, MaxLifetime),
					Message: fmt.Sprintf("k3sm: %s must be one unsigned Go duration from %s to %s, such as 2h or 1h30m", ExpireAfterAnnotation, MinLifetime, MaxLifetime),
					Reason:  &invalid,
				},
			},
		},
	}
}

// desiredBinding makes desiredPolicy refuse requests, cluster-wide.
func desiredBinding() *admissionregistrationv1.ValidatingAdmissionPolicyBinding {
	return &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: bindingName, Labels: map[string]string{policy.ManagedLabel: "true"}},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        policyName,
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}
}

// Provision creates the policy and its binding where they are missing and leaves
// current ones alone.
//
// One whose spec differs, or was ever edited, is deleted and created again, where
// pkg/policy would edit it. An edit would keep the creation time, and the Reconciler reads that time as
// the moment from which every annotation was checked. The moment without a policy is
// harmless for the same reason: a namespace created in it is older than the new one.
func Provision(ctx context.Context, cs kubernetes.Interface) error {
	admission := cs.AdmissionregistrationV1()
	if err := provision[*admissionregistrationv1.ValidatingAdmissionPolicy](ctx, admission.ValidatingAdmissionPolicies(), desiredPolicy(), PolicyCurrent); err != nil {
		return fmt.Errorf("namespace expiry admission policy: %w", err)
	}
	if err := provision[*admissionregistrationv1.ValidatingAdmissionPolicyBinding](ctx, admission.ValidatingAdmissionPolicyBindings(), desiredBinding(), BindingCurrent); err != nil {
		return fmt.Errorf("namespace expiry admission binding: %w", err)
	}
	return nil
}

// PolicyCurrent reports whether stored is the policy that Provision creates, and was never
// edited. While it is not, no namespace expires.
func PolicyCurrent(stored *admissionregistrationv1.ValidatingAdmissionPolicy) bool {
	return unedited(stored) && policy.ValidatingPolicySpecEqual(stored.Spec, desiredPolicy().Spec)
}

// BindingCurrent is PolicyCurrent for the policy's binding.
func BindingCurrent(stored *admissionregistrationv1.ValidatingAdmissionPolicyBinding) bool {
	return unedited(stored) && policy.ValidatingBindingSpecEqual(stored.Spec, desiredBinding().Spec)
}

// unedited reports whether obj's spec is the one it was created with. The apiserver
// sets generation to 1 at creation and raises it at every change of the spec, so an
// edit that was undone still shows.
func unedited(obj metav1.Object) bool { return obj.GetGeneration() == 1 }

// objectClient is the part of a typed client that provision uses.
type objectClient[T any] interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (T, error)
	Create(ctx context.Context, obj T, opts metav1.CreateOptions) (T, error)
	Delete(ctx context.Context, name string, opts metav1.DeleteOptions) error
}

// provision creates want unless the stored object is current. Another server doing
// the same surfaces as an error, and the caller's next attempt finds its object.
func provision[T metav1.Object](ctx context.Context, c objectClient[T], want T, current func(stored T) bool) error {
	name := want.GetName()
	stored, err := c.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
	case err != nil:
		return fmt.Errorf("get %s: %w", name, err)
	case current(stored):
		return nil
	default:
		uid := stored.GetUID()
		err := c.Delete(ctx, name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("replace %s: %w", name, err)
		}
	}
	if _, err := c.Create(ctx, want, metav1.CreateOptions{}); err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	return nil
}

// guard is what one live read of the policy and its binding found.
type guard struct {
	// problem says why the annotation cannot be trusted; empty when both objects
	// are in place.
	problem string
	// since is the later of the two objects' creation times.
	since time.Time
}

// covers reports whether ns was created under the policy, by creationMargin or more,
// so that its annotation is its creator's.
func (g guard) covers(ns *corev1.Namespace) bool {
	return g.problem == "" && !g.since.IsZero() && ns.CreationTimestamp.Sub(g.since) >= creationMargin
}

// readGuard reads the policy and its binding from the apiserver.
func readGuard(ctx context.Context, cs kubernetes.Interface) (guard, error) {
	admission := cs.AdmissionregistrationV1()
	p, err := admission.ValidatingAdmissionPolicies().Get(ctx, policyName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return guard{problem: "the admission policy " + policyName + " is missing"}, nil
	}
	if err != nil {
		return guard{}, fmt.Errorf("get admission policy: %w", err)
	}
	b, err := admission.ValidatingAdmissionPolicyBindings().Get(ctx, bindingName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return guard{problem: "the admission policy binding " + bindingName + " is missing"}, nil
	}
	if err != nil {
		return guard{}, fmt.Errorf("get admission policy binding: %w", err)
	}
	if !PolicyCurrent(p) {
		return guard{problem: "the admission policy " + policyName + " was changed"}, nil
	}
	if !BindingCurrent(b) {
		return guard{problem: "the admission policy binding " + bindingName + " was changed"}, nil
	}
	g := guard{since: p.CreationTimestamp.Time}
	if b.CreationTimestamp.After(g.since) {
		g.since = b.CreationTimestamp.Time
	}
	return g, nil
}
