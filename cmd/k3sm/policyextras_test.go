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

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// wantExtraClusterPolicyCount is how many entries extraClusterPolicies has in this
// build, and the two lists name the validating and the mutating policies they provision.
// All are zero but for what the test files of a flag add from an init function, under the
// flag's build tag.
var (
	wantExtraClusterPolicyCount  int
	wantExtraClusterPolicyNames  []string
	wantExtraMutatingPolicyNames []string
)

// TestNamespaceBoundsWiring holds that a build with no flag provisions no extra
// policy, and that a flagged build provisions exactly the ones its flags name.
func TestNamespaceBoundsWiring(t *testing.T) {
	if got := len(extraClusterPolicies); got != wantExtraClusterPolicyCount {
		t.Fatalf("this build has %d extra cluster policy provisioners, want %d", got, wantExtraClusterPolicyCount)
	}
	cs := fake.NewClientset()
	provisionExtraClusterPolicies(context.Background(), cs, slog.New(slog.NewTextHandler(io.Discard, nil)))
	list, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list policies: %v", err)
	}
	var got []string
	for _, p := range list.Items {
		got = append(got, p.Name)
	}
	slices.Sort(got)
	if want := slices.Sorted(slices.Values(wantExtraClusterPolicyNames)); !slices.Equal(got, want) {
		t.Errorf("the extra provisioners laid down %q, want %q", got, want)
	}
	mutating, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list mutating policies: %v", err)
	}
	got = nil
	for _, p := range mutating.Items {
		got = append(got, p.Name)
	}
	slices.Sort(got)
	if want := slices.Sorted(slices.Values(wantExtraMutatingPolicyNames)); !slices.Equal(got, want) {
		t.Errorf("the extra provisioners laid down the mutating policies %q, want %q", got, want)
	}
}

// TestExtraClusterPoliciesLogAndContinue holds that an entry that never succeeds is
// logged at Error once, with its own text, and does not keep the next one from running.
func TestExtraClusterPoliciesLogAndContinue(t *testing.T) {
	saved := extraClusterPolicies
	t.Cleanup(func() { extraClusterPolicies = saved })

	var ran []string
	extraClusterPolicies = []clusterPolicy{
		{"the first control", func(context.Context, kubernetes.Interface) error {
			ran = append(ran, "first")
			return errors.New("the first bound is not enforced")
		}},
		{"the second control", func(context.Context, kubernetes.Interface) error {
			ran = append(ran, "second")
			return nil
		}},
	}
	var failed []clusterPolicy
	var logged bytes.Buffer
	cs := fake.NewClientset()
	synctest.Test(t, func(t *testing.T) {
		failed = provisionExtraClusterPolicies(t.Context(), cs, slog.New(slog.NewTextHandler(&logged, nil)))
	})
	if len(failed) != 1 || failed[0].control != "the first control" {
		t.Errorf("returned %d failed entries, want the first one alone", len(failed))
	}
	if want := []string{"first", "first", "first", "first", "second"}; !slices.Equal(ran, want) {
		t.Errorf("ran %q, want %q", ran, want)
	}
	out := logged.String()
	if strings.Count(out, "level=ERROR") != 1 || !strings.Contains(out, "the first bound is not enforced") {
		t.Errorf("log = %q, want one error that carries the failing entry's text", out)
	}
}

// TestExtraClusterPoliciesRetry holds that a failing entry is run again a bounded number
// of times, with a wait that doubles, and that only a failure that lasts is logged. The
// waits pass on the bubble's clock.
func TestExtraClusterPoliciesRetry(t *testing.T) {
	saved := extraClusterPolicies
	t.Cleanup(func() { extraClusterPolicies = saved })

	for _, tt := range []struct {
		name     string
		failures int           // how many attempts fail before one succeeds
		deadline time.Duration // of the context; none when zero

		attempts int
		waited   time.Duration
		errors   int // lines logged at Error
	}{
		{name: "success at once", attempts: 1},
		{name: "two failures that pass", failures: 2, attempts: 3, waited: 1500 * time.Millisecond},
		{name: "a failure that lasts", failures: 100, attempts: 4, waited: 3500 * time.Millisecond, errors: 1},
		{name: "a context that ends during a wait", failures: 100, deadline: 700 * time.Millisecond, attempts: 2, waited: 700 * time.Millisecond, errors: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if tt.deadline > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tt.deadline)
					defer cancel()
				}
				attempts := 0
				extraClusterPolicies = []clusterPolicy{{"the control", func(context.Context, kubernetes.Interface) error {
					attempts++
					if attempts <= tt.failures {
						return errors.New("the bound is not enforced")
					}
					return nil
				}}}
				var logged bytes.Buffer
				start := time.Now()
				provisionExtraClusterPolicies(ctx, nil, slog.New(slog.NewTextHandler(&logged, nil)))
				if waited := time.Since(start); waited != tt.waited {
					t.Errorf("waited %v, want %v", waited, tt.waited)
				}
				if attempts != tt.attempts {
					t.Errorf("%d attempts, want %d", attempts, tt.attempts)
				}
				out := logged.String()
				if got := strings.Count(out, "level=ERROR"); got != tt.errors || strings.Count(out, "the bound is not enforced") != tt.errors {
					t.Errorf("log = %q, want %d errors that carry the entry's text", out, tt.errors)
				}
			})
		})
	}
}
