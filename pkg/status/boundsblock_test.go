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

package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/policy"
)

// boundsKube is a healthy apiserver that answers a list of admission policies or bindings
// from cs, or with the error that fail has for the path.
type boundsKube struct {
	fakeKube
	cs   kubernetes.Interface
	fail map[string]error
}

func (k boundsKube) RawGet(ctx context.Context, path string) ([]byte, error) {
	if err := k.fail[path]; err != nil {
		return nil, err
	}
	api := k.cs.AdmissionregistrationV1()
	switch path {
	case validatingPoliciesPath:
		list, err := api.ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		list.Kind = "ValidatingAdmissionPolicyList"
		return json.Marshal(list)
	case validatingPolicyBindingsPath:
		list, err := api.ValidatingAdmissionPolicyBindings().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		list.Kind = "ValidatingAdmissionPolicyBindingList"
		return json.Marshal(list)
	case mutatingPoliciesPath:
		list, err := api.MutatingAdmissionPolicies().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		list.Kind = "MutatingAdmissionPolicyList"
		return json.Marshal(list)
	case mutatingPolicyBindingsPath:
		list, err := api.MutatingAdmissionPolicyBindings().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		list.Kind = "MutatingAdmissionPolicyBindingList"
		return json.Marshal(list)
	}
	return k.fakeKube.RawGet(ctx, path)
}

// provisionedBounds is a boundsKube that holds what a server provisions.
func provisionedBounds(t *testing.T) boundsKube {
	t.Helper()
	ctx := context.Background()
	cs := fake.NewClientset()
	if err := errors.Join(
		policy.ProvisionNamespaceBounds(ctx, cs),
		policy.ProvisionNamespaceServicePorts(ctx, cs, []int{10250}),
		policy.ProvisionNamespaceMark(ctx, cs),
		policy.ProvisionNamespaceBoundsStamp(ctx, cs),
	); err != nil {
		t.Fatalf("provision the policies: %v", err)
	}
	return boundsKube{fakeKube: healthyKube(), cs: cs, fail: map[string]error{}}
}

// boundsPolicy returns the policy with the given label.
func boundsPolicy(t *testing.T, label string) policy.BoundsPolicy {
	t.Helper()
	for _, p := range policy.NamespaceBoundsPolicies(nil) {
		if p.Label == label {
			return p
		}
	}
	t.Fatalf("no policy is labelled %q", label)
	return policy.BoundsPolicy{}
}

// dropPolicy and dropBinding delete one object of the policy with the given label.
func dropPolicy(t *testing.T, k boundsKube, label string) {
	t.Helper()
	p, api := boundsPolicy(t, label), k.cs.AdmissionregistrationV1()
	var err error
	if p.Mutating {
		err = api.MutatingAdmissionPolicies().Delete(context.Background(), p.Policy, metav1.DeleteOptions{})
	} else {
		err = api.ValidatingAdmissionPolicies().Delete(context.Background(), p.Policy, metav1.DeleteOptions{})
	}
	if err != nil {
		t.Fatal(err)
	}
}

func dropBinding(t *testing.T, k boundsKube, label string) {
	t.Helper()
	p, api := boundsPolicy(t, label), k.cs.AdmissionregistrationV1()
	var err error
	if p.Mutating {
		err = api.MutatingAdmissionPolicyBindings().Delete(context.Background(), p.Binding, metav1.DeleteOptions{})
	} else {
		err = api.ValidatingAdmissionPolicyBindings().Delete(context.Background(), p.Binding, metav1.DeleteOptions{})
	}
	if err != nil {
		t.Fatal(err)
	}
}

// forbiddenRead is the apiserver's refusal to list a collection, with text in it.
func forbiddenRead(text string) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "admissionregistration.k8s.io"}, "", errors.New(text))
}

// boundsServer is an installed, running server whose apiserver is k. It was installed with
// no arguments, and keeps Services off the port that provisionedBounds provisions.
func boundsServer(t *testing.T, k Kube) Collector {
	t.Helper()
	c := contractServer(t, "launchctl_netd_running.txt", "launchctl_netd_running.txt", k, nil)
	fsys := installedFS(c.Paths)
	fsys.contents = map[string][]byte{c.plistPath(c.Paths.ServerLabel): nil}
	c.FS, c.ServerArgs = fsys, fakeServerArgs
	c.BoundedServicePorts = func([]string) ([]int, error) { return []int{10250}, nil }
	return c
}

// denyServerPlist makes the server's plist one that this account may not read, as it is for
// every account but root.
func denyServerPlist(t *testing.T, c *Collector) {
	t.Helper()
	fsys, ok := c.FS.(fakeFS)
	if !ok {
		t.Fatalf("the file system is a %T, want a fakeFS", c.FS)
	}
	fsys.unreadable = map[string]bool{c.plistPath(c.Paths.ServerLabel): true}
	c.FS = fsys
}

// TestBoundsPoliciesRow holds what the block says, on the text screen and in the JSON,
// when it is there at all, and that its line is not one of the report's rows, which the
// verdict is made from.
func TestBoundsPoliciesRow(t *testing.T) {
	t.Parallel()
	total := len(policy.NamespaceBoundsPolicies(nil))
	refused := forbiddenRead("denied")
	const hint = " · check the server log; the server retries a failed step about once a minute, and provisions a deleted or changed object again at its next start"
	const needsSudo = " · needs sudo: the installed server's arguments are readable by root only; run sudo k3sm status"
	allUnknown := func(policy.BoundsPolicy) (ObjectPresence, ObjectPresence) { return ObjectUnknown, ObjectUnknown }
	servicePortsUnknown := func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
		if p.Label == "Service port rules" {
			return ObjectUnknown, ObjectPresent
		}
		return ObjectPresent, ObjectPresent
	}

	for _, tc := range []struct {
		name string
		edit func(*testing.T, boundsKube)
		// collector replaces boundsServer when it is set.
		collector func(*testing.T, boundsKube) Collector

		state     RowState // the block is absent when empty
		severity  Severity
		condition Enforcement
		detail    string
		// objects is what the JSON says of a policy; both objects are present when nil.
		objects func(policy.BoundsPolicy) (pol, binding ObjectPresence)
		// reason is what the JSON gives for a policy with an unknown object.
		reason string
		// reasonOf replaces reason where it is not the same for every policy.
		reasonOf func(policy.BoundsPolicy) string
	}{
		{
			name: "all present", state: "enforced", severity: SeverityOK, condition: Enforced,
			detail: fmt.Sprintf("%d policies, each with its binding, as this k3sm provisions them", total),
		},
		{
			name:  "one policy missing",
			edit:  func(t *testing.T, k boundsKube) { dropPolicy(t, k, "pod rules") },
			state: "not enforced", severity: SeverityWarn, condition: NotEnforced, detail: fmt.Sprintf("1 of %d policies: pod rules (policy missing)", total) + hint,
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				if p.Label == "pod rules" {
					return ObjectMissing, ObjectPresent
				}
				return ObjectPresent, ObjectPresent
			},
		},
		{
			name:  "the binding of a mutating policy missing",
			edit:  func(t *testing.T, k boundsKube) { dropBinding(t, k, "bounds stamp") },
			state: "not enforced", severity: SeverityWarn, condition: NotEnforced, detail: fmt.Sprintf("1 of %d policies: bounds stamp (binding missing)", total) + hint,
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				if p.Label == "bounds stamp" {
					return ObjectPresent, ObjectMissing
				}
				return ObjectPresent, ObjectPresent
			},
		},
		{
			name: "two missing, one of them whole",
			edit: func(t *testing.T, k boundsKube) {
				dropPolicy(t, k, "Service port rules")
				dropBinding(t, k, "Service port rules")
				dropBinding(t, k, "pod rules")
			},
			state: "not enforced", severity: SeverityWarn, condition: NotEnforced, detail: fmt.Sprintf("2 of %d policies: pod rules (binding missing), Service port rules (policy missing, binding missing)", total) + hint,
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				switch p.Label {
				case "Service port rules":
					return ObjectMissing, ObjectMissing
				case "pod rules":
					return ObjectPresent, ObjectMissing
				}
				return ObjectPresent, ObjectPresent
			},
		},
		{
			name: "every read fails",
			edit: func(_ *testing.T, k boundsKube) {
				for _, path := range []string{validatingPoliciesPath, validatingPolicyBindingsPath, mutatingPoliciesPath, mutatingPolicyBindingsPath} {
					k.fail[path] = refused
				}
			},
			state: StateUnknown, severity: SeverityUnknown, condition: EnforcementUnknown,
			detail:  fmt.Sprintf("%d of %d could not be checked (forbidden)", total, total),
			objects: allUnknown,
			reason:  "forbidden",
		},
		{
			name:  "one read fails",
			edit:  func(_ *testing.T, k boundsKube) { k.fail[mutatingPoliciesPath] = refused },
			state: StateUnknown, severity: SeverityUnknown, condition: EnforcementUnknown,
			detail: fmt.Sprintf("2 of %d could not be checked (forbidden)", total),
			reason: "forbidden",
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				if p.Mutating {
					return ObjectUnknown, ObjectPresent
				}
				return ObjectPresent, ObjectPresent
			},
		},
		{
			name: "one read fails and a policy is missing",
			edit: func(t *testing.T, k boundsKube) {
				dropPolicy(t, k, "pod rules")
				k.fail[mutatingPoliciesPath] = refused
			},
			state: "not enforced", severity: SeverityWarn, condition: NotEnforced,
			detail: fmt.Sprintf("1 of %[1]d policies: pod rules (policy missing) · 2 of %[1]d could not be checked (forbidden)", total) + hint,
			reason: "forbidden",
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				switch {
				case p.Label == "pod rules":
					return ObjectMissing, ObjectPresent
				case p.Mutating:
					return ObjectUnknown, ObjectPresent
				}
				return ObjectPresent, ObjectPresent
			},
		},
		{
			name: "the failed read is of the missing policies' own bindings",
			edit: func(t *testing.T, k boundsKube) {
				dropPolicy(t, k, "signature stamp")
				dropPolicy(t, k, "bounds stamp")
				k.fail[mutatingPolicyBindingsPath] = refused
			},
			state: "not enforced", severity: SeverityWarn, condition: NotEnforced,
			detail: fmt.Sprintf("2 of %[1]d policies: signature stamp (policy missing), bounds stamp (policy missing) · 2 of %[1]d could not be checked (forbidden)", total) + hint,
			reason: "forbidden",
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				if p.Mutating {
					return ObjectMissing, ObjectUnknown
				}
				return ObjectPresent, ObjectPresent
			},
		},
		{
			name: "two reads fail for different reasons",
			edit: func(_ *testing.T, k boundsKube) {
				k.fail[validatingPoliciesPath] = errors.New("unexpected")
				k.fail[validatingPolicyBindingsPath] = errors.New("unexpected")
				k.fail[mutatingPoliciesPath] = refused
			},
			state: StateUnknown, severity: SeverityUnknown, condition: EnforcementUnknown,
			detail: fmt.Sprintf("%d of %d could not be checked (other, forbidden)", total, total),
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				if p.Mutating {
					return ObjectUnknown, ObjectPresent
				}
				return ObjectUnknown, ObjectUnknown
			},
			reasonOf: func(p policy.BoundsPolicy) string {
				if p.Mutating {
					return "forbidden"
				}
				return "other"
			},
		},
		{
			name: "the answer is not a list",
			collector: func(t *testing.T, _ boundsKube) Collector {
				k := healthyKube()
				for _, path := range []string{validatingPoliciesPath, validatingPolicyBindingsPath, mutatingPoliciesPath, mutatingPolicyBindingsPath} {
					k.raw[path] = []byte(`{}`)
				}
				return boundsServer(t, k)
			},
			state: StateUnknown, severity: SeverityUnknown, condition: EnforcementUnknown,
			detail:  fmt.Sprintf("%d of %d could not be checked (other)", total, total),
			objects: allUnknown,
			reason:  "other",
		},
		{
			name: "only root can read the server's arguments",
			collector: func(t *testing.T, k boundsKube) Collector {
				c := boundsServer(t, k)
				denyServerPlist(t, &c)
				return c
			},
			state: StateNeedsAdmin, severity: SeveritySkip, condition: EnforcementUnknown,
			detail:  fmt.Sprintf("1 of %d could not be checked (needsAdmin)", total) + needsSudo,
			objects: servicePortsUnknown,
			reason:  "needsAdmin",
		},
		{
			name: "only root can read the server's arguments, and a policy is missing",
			edit: func(t *testing.T, k boundsKube) { dropPolicy(t, k, "pod rules") },
			collector: func(t *testing.T, k boundsKube) Collector {
				c := boundsServer(t, k)
				denyServerPlist(t, &c)
				return c
			},
			state: "not enforced", severity: SeverityWarn, condition: NotEnforced,
			detail: fmt.Sprintf("1 of %[1]d policies: pod rules (policy missing) · 1 of %[1]d could not be checked (needsAdmin)", total) + needsSudo + hint,
			objects: func(p policy.BoundsPolicy) (ObjectPresence, ObjectPresence) {
				if p.Label == "pod rules" {
					return ObjectMissing, ObjectPresent
				}
				return servicePortsUnknown(p)
			},
			reason: "needsAdmin",
		},
		{
			name:      "the apiserver does not answer",
			collector: func(t *testing.T, _ boundsKube) Collector { return boundsServer(t, downKube()) },
			state:     StateUnknown, severity: SeverityUnknown, condition: EnforcementUnknown,
			detail:  fmt.Sprintf("%d of %d could not be checked (unavailable)", total, total),
			objects: allUnknown,
			reason:  "unavailable",
		},
		{
			name: "a worker",
			collector: func(t *testing.T, k boundsKube) Collector {
				c := contractAgent(t, func(_ *testing.T, _ Paths, fsys fakeFS) fakeFS { return fsys })
				c.Kube, c.KubeErr = k, nil
				return c
			},
		},
		{
			name: "not installed",
			collector: func(t *testing.T, k boundsKube) Collector {
				c := boundsServer(t, k)
				c.FS = fakeFS{}
				return c
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			kube := provisionedBounds(t)
			if tc.edit != nil {
				tc.edit(t, kube)
			}
			collector := boundsServer(t, kube)
			if tc.collector != nil {
				collector = tc.collector(t, kube)
			}
			rep := collector.Collect(context.Background())
			screen := Render(rep, Style{})
			var got map[string]any
			if err := json.Unmarshal([]byte(marshal(t, rep)), &got); err != nil {
				t.Fatal(err)
			}
			block, present := got["namespaceBoundsPolicies"]

			if tc.state == "" {
				if present || strings.Contains(screen, rowBoundsPolicies) {
					t.Errorf("the report has the block:\n%v\n%s", block, screen)
				}
				return
			}
			want := Row{Name: "namespace bounds policies", State: tc.state, Severity: tc.severity, Detail: tc.detail}
			if line := renderRow(want, Style{}); !strings.Contains(screen, line) {
				t.Errorf("the screen does not have the line\n%s\n%s", line, screen)
			}
			var policies []any
			for _, p := range policy.NamespaceBoundsPolicies(nil) {
				pol, binding := ObjectPresent, ObjectPresent
				if tc.objects != nil {
					pol, binding = tc.objects(p)
				}
				want := map[string]any{"label": p.Label, "policy": string(pol), "binding": string(binding)}
				if pol == ObjectUnknown || binding == ObjectUnknown {
					want["reason"] = tc.reason
					if tc.reasonOf != nil {
						want["reason"] = tc.reasonOf(p)
					}
				}
				policies = append(policies, want)
			}
			if wantBlock := map[string]any{"condition": string(tc.condition), "policies": policies}; !reflect.DeepEqual(block, any(wantBlock)) {
				t.Errorf("the JSON block is\n%v\nwant\n%v", block, wantBlock)
			}
			if _, ok := rep.Row(rowBoundsPolicies); ok {
				t.Error("the line is among the report's rows")
			}
		})
	}
}

// TestBoundsPoliciesChangeIsAChange holds that the stream sees a policy go missing, which
// no other part of the report states.
func TestBoundsPoliciesChangeIsAChange(t *testing.T) {
	t.Parallel()
	kube := provisionedBounds(t)
	before, again := boundsServer(t, kube).Collect(context.Background()), boundsServer(t, kube).Collect(context.Background())
	dropPolicy(t, kube, "pod rules")
	after := boundsServer(t, kube).Collect(context.Background())
	if !SameState(before, again) {
		t.Error("two reports of the same state differ")
	}
	if SameState(before, after) {
		t.Error("a report with a policy missing counts as unchanged")
	}
}

// TestBoundsUnreadReason holds the class that each kind of failed read has in the report.
func TestBoundsUnreadReason(t *testing.T) {
	t.Parallel()
	policies := schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "validatingadmissionpolicies"}
	for _, tc := range []struct {
		name string
		err  error
		want UnreadReason
	}{
		{"403", forbiddenRead("denied"), UnreadForbidden},
		{"401", apierrors.NewUnauthorized("Unauthorized"), UnreadForbidden},
		{"a wrapped 403", fmt.Errorf("list: %w", forbiddenRead("denied")), UnreadForbidden},
		{"503", apierrors.NewServiceUnavailable("starting"), UnreadUnavailable},
		{"429", apierrors.NewTooManyRequests("slow down", 1), UnreadUnavailable},
		{"504", apierrors.NewTimeoutError("too slow", 1), UnreadUnavailable},
		{"a server timeout", apierrors.NewServerTimeout(policies, "list", 1), UnreadUnavailable},
		{"no connection", &url.Error{Op: "Get", URL: "https://192.0.2.1:6443/", Err: errors.New("connection refused")}, UnreadUnavailable},
		{"out of time", fmt.Errorf("list: %w", context.DeadlineExceeded), UnreadUnavailable},
		{"cancelled", fmt.Errorf("list: %w", context.Canceled), UnreadUnavailable},
		{"404", apierrors.NewNotFound(policies, ""), UnreadOther},
		{"500", apierrors.NewInternalError(errors.New("broken")), UnreadOther},
		{"another error", errors.New("forbidden"), UnreadOther},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := UnreadReasonOf(tc.err); got != tc.want {
				t.Errorf("UnreadReasonOf(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// TestBoundsErrorTextIsNoChange holds that the text of a failed read is in neither form of
// the report, so that it does not count as a change, and that the class of the failure does.
func TestBoundsErrorTextIsNoChange(t *testing.T) {
	t.Parallel()
	collect := func(err error) Report {
		kube := provisionedBounds(t)
		kube.fail[mutatingPoliciesPath] = err
		return boundsServer(t, kube).Collect(context.Background())
	}
	first, second := collect(forbiddenRead("first-text")), collect(forbiddenRead("second-text"))
	if !SameState(first, second) {
		t.Error("two reports that differ in the text of an error count as a change")
	}
	for _, out := range []string{marshal(t, first), Render(first, Style{})} {
		if strings.Contains(out, "first-text") {
			t.Errorf("the report has the text of the error:\n%s", out)
		}
	}
	if SameState(first, collect(errors.New("first-text"))) {
		t.Error("a read that fails for another reason counts as unchanged")
	}
}

// editPolicy and editBinding change the spec of one object of the validating policy with
// the given label.
func editPolicy(t *testing.T, k boundsKube, label string, edit func(*admissionregistrationv1.ValidatingAdmissionPolicySpec)) {
	t.Helper()
	ctx, policies := context.Background(), k.cs.AdmissionregistrationV1().ValidatingAdmissionPolicies()
	p, err := policies.Get(ctx, boundsPolicy(t, label).Policy, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	edit(&p.Spec)
	if _, err := policies.Update(ctx, p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func editBinding(t *testing.T, k boundsKube, label string, edit func(*admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec)) {
	t.Helper()
	ctx, bindings := context.Background(), k.cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()
	b, err := bindings.Get(ctx, boundsPolicy(t, label).Binding, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	edit(&b.Spec)
	if _, err := bindings.Update(ctx, b, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// TestStatusReportsBoundsNotEnforced holds that a server's report says whether the bounds
// policies are what the server provisions, and names the one that is not and why, and that
// what could not be checked is never reported as enforced.
func TestStatusReportsBoundsNotEnforced(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		kube func(*testing.T, boundsKube)
		// collector changes the server whose report it is.
		collector func(*Collector)

		condition Enforcement
		label     string // the one policy with a problem, or that could not be checked
		objects   PolicyObjects
	}{
		{name: "all present and equal", condition: Enforced},
		{
			name: "equal once the apiserver's defaults are in",
			kube: func(t *testing.T, k boundsKube) {
				editPolicy(t, k, "pod rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicySpec) {
					equivalent := admissionregistrationv1.Equivalent
					s.MatchConstraints.MatchPolicy = &equivalent
					s.MatchConstraints.NamespaceSelector = &metav1.LabelSelector{}
					s.MatchConstraints.ObjectSelector = &metav1.LabelSelector{}
				})
			},
			condition: Enforced,
		},
		{
			name:      "a policy missing",
			kube:      func(t *testing.T, k boundsKube) { dropPolicy(t, k, "pod rules") },
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectMissing, Binding: ObjectPresent},
		},
		{
			name:      "a binding missing",
			kube:      func(t *testing.T, k boundsKube) { dropBinding(t, k, "pod rules") },
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectMissing},
		},
		{
			name: "a rule taken out of a policy",
			kube: func(t *testing.T, k boundsKube) {
				editPolicy(t, k, "pod rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicySpec) {
					s.Validations = s.Validations[1:]
				})
			},
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectAltered, Binding: ObjectPresent},
		},
		{
			name: "the failure policy is not Fail",
			kube: func(t *testing.T, k boundsKube) {
				editPolicy(t, k, "Service rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicySpec) {
					ignore := admissionregistrationv1.Ignore
					s.FailurePolicy = &ignore
				})
			},
			condition: NotEnforced, label: "Service rules",
			objects: PolicyObjects{Policy: ObjectAltered, Binding: ObjectPresent},
		},
		{
			name: "a binding that only warns",
			kube: func(t *testing.T, k boundsKube) {
				editBinding(t, k, "pod rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec) {
					s.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Warn}
				})
			},
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectAltered},
		},
		{
			name: "a mutating policy altered",
			kube: func(t *testing.T, k boundsKube) {
				ctx, policies := context.Background(), k.cs.AdmissionregistrationV1().MutatingAdmissionPolicies()
				p, err := policies.Get(ctx, boundsPolicy(t, "bounds stamp").Policy, metav1.GetOptions{})
				if err != nil {
					t.Fatal(err)
				}
				p.Spec.Mutations = nil
				if _, err := policies.Update(ctx, p, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
			},
			condition: NotEnforced, label: "bounds stamp",
			objects: PolicyObjects{Policy: ObjectAltered, Binding: ObjectPresent},
		},
		{
			name: "a match condition added to a policy",
			kube: func(t *testing.T, k boundsKube) {
				editPolicy(t, k, "pod rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicySpec) {
					s.MatchConditions = append(s.MatchConditions, admissionregistrationv1.MatchCondition{Name: "never", Expression: "false"})
				})
			},
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectAltered, Binding: ObjectPresent},
		},
		{
			name: "a binding that matches fewer objects",
			kube: func(t *testing.T, k boundsKube) {
				editBinding(t, k, "pod rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec) {
					if s.MatchResources == nil {
						s.MatchResources = &admissionregistrationv1.MatchResources{}
					}
					s.MatchResources.ObjectSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"only": "these"}}
				})
			},
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectAltered},
		},
		{
			name: "a binding of another policy",
			kube: func(t *testing.T, k boundsKube) {
				editBinding(t, k, "pod rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec) {
					s.PolicyName = "another"
				})
			},
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectAltered},
		},
		{
			// No binding is provisioned with parameters, so any are an alteration.
			name: "a binding given parameters",
			kube: func(t *testing.T, k boundsKube) {
				editBinding(t, k, "pod rules", func(s *admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec) {
					allow := admissionregistrationv1.AllowAction
					s.ParamRef = &admissionregistrationv1.ParamRef{Name: "absent", Namespace: "default", ParameterNotFoundAction: &allow}
				})
			},
			condition: NotEnforced, label: "pod rules",
			objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectAltered},
		},
		{
			name: "the binding of a mutating policy matches fewer objects",
			kube: func(t *testing.T, k boundsKube) {
				ctx, bindings := context.Background(), k.cs.AdmissionregistrationV1().MutatingAdmissionPolicyBindings()
				b, err := bindings.Get(ctx, boundsPolicy(t, "bounds stamp").Binding, metav1.GetOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if b.Spec.MatchResources == nil {
					b.Spec.MatchResources = &admissionregistrationv1.MatchResources{}
				}
				b.Spec.MatchResources.ObjectSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"only": "these"}}
				if _, err := bindings.Update(ctx, b, metav1.UpdateOptions{}); err != nil {
					t.Fatal(err)
				}
			},
			condition: NotEnforced, label: "bounds stamp",
			objects: PolicyObjects{Policy: ObjectPresent, Binding: ObjectAltered},
		},
		{
			name: "the policy on Service ports holds other ports than the server",
			collector: func(c *Collector) {
				c.BoundedServicePorts = func([]string) ([]int, error) { return []int{10250, 12250}, nil }
			},
			condition: NotEnforced, label: "Service port rules",
			objects: PolicyObjects{Policy: ObjectAltered, Binding: ObjectPresent},
		},
		{
			name:      "the server's arguments cannot be read",
			collector: func(c *Collector) { c.ServerArgs = nil },
			condition: EnforcementUnknown, label: "Service port rules",
			objects: PolicyObjects{Policy: ObjectUnknown, Binding: ObjectPresent, Reason: UnreadOther},
		},
		{
			// The ports of no arguments are the stored ones, so a fall back to those would
			// read as enforced.
			name: "the server's plist does not parse",
			collector: func(c *Collector) {
				c.ServerArgs = func([]byte) ([]string, error) { return nil, errors.New("no argument list") }
			},
			condition: EnforcementUnknown, label: "Service port rules",
			objects: PolicyObjects{Policy: ObjectUnknown, Binding: ObjectPresent, Reason: UnreadOther},
		},
		{
			name: "the server's arguments do not parse",
			collector: func(c *Collector) {
				c.BoundedServicePorts = func([]string) ([]int, error) { return nil, errors.New("no such flag") }
			},
			condition: EnforcementUnknown, label: "Service port rules",
			objects: PolicyObjects{Policy: ObjectUnknown, Binding: ObjectPresent, Reason: UnreadOther},
		},
		{
			name: "the API answers with an error",
			kube: func(_ *testing.T, k boundsKube) {
				for _, path := range []string{validatingPoliciesPath, validatingPolicyBindingsPath, mutatingPoliciesPath, mutatingPolicyBindingsPath} {
					k.fail[path] = forbiddenRead("denied")
				}
			},
			condition: EnforcementUnknown,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			kube := provisionedBounds(t)
			if tc.kube != nil {
				tc.kube(t, kube)
			}
			c := boundsServer(t, kube)
			if tc.collector != nil {
				tc.collector(&c)
			}
			rep := c.Collect(context.Background())
			screen := Render(rep, Style{})
			var got struct {
				Block *NamespaceBoundsPolicies `json:"namespaceBoundsPolicies"`
			}
			if err := json.Unmarshal([]byte(marshal(t, rep)), &got); err != nil {
				t.Fatal(err)
			}
			if got.Block == nil {
				t.Fatal("the report has no block")
			}
			if got.Block.Condition != tc.condition {
				t.Errorf("condition = %q, want %q", got.Block.Condition, tc.condition)
			}
			if tc.label == "" {
				for _, p := range got.Block.Policies {
					if p.Enforcement() != tc.condition {
						t.Errorf("%s = %+v, want every policy %s", p.Label, p.PolicyObjects, tc.condition)
					}
				}
				return
			}
			for _, p := range got.Block.Policies {
				want := PolicyObjects{Policy: ObjectPresent, Binding: ObjectPresent}
				if p.Label == tc.label {
					want = tc.objects
				}
				if p.PolicyObjects != want {
					t.Errorf("%s = %+v, want %+v", p.Label, p.PolicyObjects, want)
				}
			}
			if problem := tc.objects.Problem(); problem != "" && !strings.Contains(screen, tc.label+" ("+problem+")") {
				t.Errorf("the screen does not say %s (%s):\n%s", tc.label, problem, screen)
			}
			const altered = " · altered can also mean that another k3sm version stored the object, that a server with other port flags did, or that the installed arguments changed and the server has not restarted since, not only that someone edited it · check the server log"
			if got, want := strings.Contains(screen, altered), tc.objects.Altered(); got != want {
				t.Errorf("the screen says what altered can mean: %t, want %t\n%s", got, want, screen)
			}
		})
	}
}
