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

package updatectl

import (
	"context"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"

	updatesv1alpha1 "k3sm.io/apis/updates/v1alpha1"
)

// TestPlanBuildTiers holds the plan to the build tiers: which target it takes, and
// which installed build it moves with and without spec.allowDowngrade. Each case
// is one cluster of w1 and the server on 0.1.0 and w2 on the build under test,
// planned both ways. A refusal touches no node, resolves nothing and records no
// node entry; one about a node names that node and the way out.
func TestPlanBuildTiers(t *testing.T) {
	const (
		kube  = "v1.34.1"
		sha   = "2eda966a1b2c"
		stamp = "20261015120000-0123456789ab"
	)
	// What a case expects of the plan.
	type verdict int
	const (
		moves      verdict = iota // with and without allowDowngrade
		older                     // refused without it: the target is older
		notOrdered                // refused without it: no order
		badTarget                 // refused either way
	)
	cases := []struct {
		name    string
		kubelet string // w2's kubeletVersion
		target  string
		want    verdict
	}{
		// Canonical against canonical: ordered.
		{"release to a newer release", kube + "+k3sm.0.1.9", "v0.2.0", moves},
		{"release to a newer release by number, not by text", kube + "+k3sm.0.9.0", "v0.10.0", moves},
		{"release to a newer candidate", kube + "+k3sm.0.1.9", "v0.2.0-rc.1", moves},
		{"candidate to its release", kube + "+k3sm.0.2.0-rc.1", "v0.2.0", moves},
		{"candidate to a newer candidate by number", kube + "+k3sm.0.2.0-rc.2", "v0.2.0-rc.10", moves},
		{"release to itself", kube + "+k3sm.0.2.0", "v0.2.0", moves},
		{"candidate to itself", kube + "+k3sm.0.2.0-rc.1", "v0.2.0-rc.1", moves},
		{"release to an older release", kube + "+k3sm.0.3.0", "v0.2.0", older},
		{"release to its candidate", kube + "+k3sm.0.2.0", "v0.2.0-rc.1", older},
		{"candidate to an older candidate", kube + "+k3sm.0.2.0-rc.10", "v0.2.0-rc.2", older},

		// Any other installed build: no order, however low its numbers are.
		{"roll build", kube + "+k3sm.0.1.0-rc.0.57." + sha, "v0.2.0", notOrdered},
		{"roll build of the target", kube + "+k3sm.0.2.0-rc.0.57." + sha, "v0.2.0", notOrdered},
		{"full build", kube + "+k3sm.0.1.0-full.57." + sha, "v0.2.0", notOrdered},
		{"test build", kube + "+k3sm.0.1.0-test.57." + sha, "v0.2.0", notOrdered},
		{"dirty full build", kube + "+k3sm.0.1.0-full.57." + sha + ".dirty", "v0.2.0", notOrdered},
		{"zero candidate", kube + "+k3sm.0.1.0-rc.0", "v0.2.0", notOrdered},
		{"dirty release", kube + "+k3sm.0.1.0.dirty", "v0.2.0", notOrdered},
		{"old development build", kube + "+k3sm.0.1.0-dev." + sha, "v0.2.0", notOrdered},
		{"pseudo-version", kube + "+k3sm.0.1.1-0." + stamp, "v0.2.0", notOrdered},
		{"unstamped build", kube + "+k3sm.dev", "v0.2.0", notOrdered},
		{"another prerelease name", kube + "+k3sm.0.1.0-alpha.1", "v0.2.0", notOrdered},
		{"number over the limit", kube + "+k3sm.0.1.10000000000", "v0.2.0", notOrdered},
		{"version over the length limit", kube + "+k3sm.0.1.0-" + strings.Repeat("a", 200), "v0.2.0", notOrdered},
		{"no k3sm part, lower than the target", "v0.1.0", "v0.2.0", notOrdered},
		{"no k3sm part, higher than the target", kube, "v0.2.0", notOrdered},
		{"no version", "", "v0.2.0", notOrdered},

		// A target that is not canonical, over a release it would outrank.
		{"to a roll build", oldKubelet, "v0.2.0-rc.0.57", badTarget},
		{"to a full build", oldKubelet, "v0.2.0-full.57", badTarget},
		{"to a test build", oldKubelet, "v0.2.0-test.57", badTarget},
		{"to a full build with its commit folded", oldKubelet, "v0.2.0-full.57." + sha, badTarget},
		{"to the full build the node runs", kube + "+k3sm.0.2.0-full.57", "v0.2.0-full.57", badTarget},
		{"to a newer full build", kube + "+k3sm.0.2.0-full.57." + sha, "v0.2.0-full.58." + sha, badTarget},
		{"to a zero candidate", oldKubelet, "v0.2.0-rc.0", badTarget},
		{"to a release with a commit", oldKubelet, "v0.2.0+" + sha, badTarget},
		{"to an old development build", oldKubelet, "v0.2.0-dev." + sha, badTarget},
		{"to a pseudo-version", oldKubelet, "v0.2.1-0." + stamp, badTarget},
		{"to another prerelease name", oldKubelet, "v0.2.0-alpha.1", badTarget},
		{"to a number over the limit", oldKubelet, "v0.2.10000000000", badTarget},
		{"to a tag without its v", oldKubelet, "0.2.0", badTarget},
		{"to a word", oldKubelet, "latest", badTarget},
		{"to nothing", oldKubelet, "", badTarget},
	}
	for _, tc := range cases {
		for _, allow := range []bool{false, true} {
			name := tc.name + ", allowDowngrade unset"
			if allow {
				name = tc.name + ", allowDowngrade set"
			}
			t.Run(name, func(t *testing.T) {
				r := newRig(t, node(serverName, oldKubelet, true), node("w2", tc.kubelet, false), node("w1", oldKubelet, false))
				r.createUpdate(updatesv1alpha1.UpdateName, updatesv1alpha1.UpdateSpec{Version: tc.target, AllowDowngrade: allow})
				if _, err := r.controller().reconcile(context.Background()); err != nil {
					t.Fatal(err)
				}
				u := r.update(updatesv1alpha1.UpdateName)

				if tc.want == moves || (allow && tc.want != badTarget) {
					if len(u.Status.Nodes) != 3 || finished(u) {
						t.Fatalf("phase %q, entries %+v, conditions %+v; want a planned roll", u.Status.Phase, u.Status.Nodes, u.Status.Conditions)
					}
					if got, want := r.log(), []string{"cordon w1", "handover w1"}; !slices.Equal(got, want) {
						t.Fatalf("node actions %v, want %v", got, want)
					}
					return
				}

				failed := meta.FindStatusCondition(u.Status.Conditions, ConditionFailed)
				if u.Status.Phase != updatesv1alpha1.UpdatePhaseFailed || !meta.IsStatusConditionTrue(u.Status.Conditions, ConditionFailed) {
					t.Fatalf("phase %q, Failed %+v; want the plan refused", u.Status.Phase, failed)
				}
				if got := r.log(); len(got) != 0 || r.resolver.calls != 0 || len(u.Status.Nodes) != 0 {
					t.Errorf("a refused plan acted: nodes %v, %d resolves, entries %+v", got, r.resolver.calls, u.Status.Nodes)
				}
				var want []string
				switch tc.want {
				case older:
					want = []string{"node w2 ", "is older", tc.target, "spec.allowDowngrade"}
				case notOrdered:
					want = []string{"node w2 ", "cannot be compared with " + tc.target, "spec.allowDowngrade"}
				default:
					want = []string{"spec.version", `"` + tc.target + `"`, "is not a release tag"}
					if strings.Contains(failed.Message, "allowDowngrade") {
						t.Errorf("refusal %q offers a way out that does not exist", failed.Message)
					}
				}
				for _, s := range want {
					if !strings.Contains(failed.Message, s) {
						t.Errorf("refusal %q does not say %q", failed.Message, s)
					}
				}
			})
		}
	}
}
