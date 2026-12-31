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
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	updatesv1alpha1 "k3sm.io/apis/updates/v1alpha1"
	"k3sm.io/k3sm/pkg/update"
)

// nodePatches is the name of every Node patched so far, whatever the patch held.
func nodePatches(r *rig) []string {
	var names []string
	for _, a := range r.cs.Actions() {
		if p, ok := a.(k8stesting.PatchAction); ok && a.Matches("patch", "nodes") {
			names = append(names, p.GetName())
		}
	}
	return names
}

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
		noVersion                 // refused without it: no k3sm version to order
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
		{"no k3sm part, lower than the target", "v0.1.0", "v0.2.0", noVersion},
		{"no k3sm part, higher than the target", kube, "v0.2.0", noVersion},
		{"no version", "", "v0.2.0", noVersion},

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
				c := r.controller()
				if _, err := c.reconcile(context.Background()); err != nil {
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
				if got := nodePatches(r); len(got) != 0 || c.signer != nil {
					t.Errorf("a refused plan patched %v, signer issued %t", got, c.signer != nil)
				}
				var want []string
				switch tc.want {
				case older:
					want = []string{"node w2 ", "is older", tc.target, "spec.allowDowngrade"}
				case notOrdered:
					want = []string{"node w2 ", "cannot be compared with " + tc.target, "spec.allowDowngrade"}
				case noVersion:
					want = []string{"node w2 ", "reports no k3sm version", "remove it"}
				default:
					want = []string{"spec.version", `"` + tc.target + `"`, "is not a release tag"}
				}
				if (tc.want == badTarget || tc.want == noVersion) && strings.Contains(failed.Message, "allowDowngrade") {
					t.Errorf("refusal %q offers a way out that does not help", failed.Message)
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

// TestPlanNamesEveryRefusingNode: spec.allowDowngrade covers every node, so the
// refusal that offers it names every node that needs it. The list is capped, so
// the longest names and versions still fit a condition message.
func TestPlanNamesEveryRefusingNode(t *testing.T) {
	refusal := func(t *testing.T, nodes ...*corev1.Node) string {
		t.Helper()
		r := newRig(t, append(nodes, node(serverName, oldKubelet, true))...)
		r.createUpdate(updatesv1alpha1.UpdateName, updatesv1alpha1.UpdateSpec{Version: target})
		if _, err := r.controller().reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		c := meta.FindStatusCondition(r.update(updatesv1alpha1.UpdateName).Status.Conditions, ConditionFailed)
		if c == nil || c.Status != metav1.ConditionTrue {
			t.Fatalf("Failed %+v, want the plan refused", c)
		}
		return c.Message
	}

	t.Run("unordered, newer and without a version", func(t *testing.T) {
		msg := refusal(t,
			node("w1", "v1.34.1+k3sm.dev", false),
			node("w2", "v1.34.1+k3sm.0.3.0", false),
			node("w3", "", false),
			node("w4", oldKubelet, false))
		for _, want := range []string{
			`node w1 runs "vdev"`, "node w2 runs v0.3.0 and " + target + " is older", "node w3 reports no k3sm version",
			"spec.allowDowngrade turns this check off for every node",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("refusal %q does not say %q", msg, want)
			}
		}
		if strings.Contains(msg, "node w4") || strings.Contains(msg, "node "+serverName) || strings.Contains(msg, "more") {
			t.Errorf("refusal %q names a node that does not refuse, or a cut list", msg)
		}
	})

	t.Run("the list is capped", func(t *testing.T) {
		var nodes []*corev1.Node
		for i := range maxListed + 3 {
			// The longest a name can be, and a character that quotes to ten bytes.
			name := fmt.Sprintf("w%02d-%s", i, strings.Repeat("n", 249))
			nodes = append(nodes, node(name, "v1.34.1+k3sm."+strings.Repeat("\U0010ffff", 300), false))
		}
		msg := refusal(t, nodes...)
		if got := strings.Count(msg, "cannot be compared with"); got != maxListed {
			t.Errorf("the refusal lists %d nodes, want %d", got, maxListed)
		}
		if !strings.Contains(msg, "; and 3 more; spec.allowDowngrade") {
			t.Errorf("the refusal does not count the rest: %q", msg)
		}
		if len(msg) > 16384 {
			t.Errorf("the refusal is %d bytes; a condition message holds 32768", len(msg))
		}
	})
}

// refusedTarget is a target only an older controller would have planned.
const refusedTarget = "v0.2.0-full.57"

// createPlanned creates the singleton with a plan already in its status: w1, w2
// and the server in the given phases, on their way to version.
func (r *rig) createPlanned(version string, w1, w2, server updatesv1alpha1.UpdateNodePhase) {
	r.t.Helper()
	u := &updatesv1alpha1.Update{
		TypeMeta:   metav1.TypeMeta{APIVersion: updatesv1alpha1.SchemeGroupVersion.String(), Kind: "Update"},
		ObjectMeta: metav1.ObjectMeta{Name: updatesv1alpha1.UpdateName, Generation: 1},
		Spec:       updatesv1alpha1.UpdateSpec{Version: version, AllowDowngrade: true},
		Status: updatesv1alpha1.UpdateStatus{Nodes: []updatesv1alpha1.UpdateNodeStatus{
			{Name: "w1", From: "v0.1.0", To: version, Phase: w1},
			{Name: "w2", From: "v0.1.0", To: version, Phase: w2},
			{Name: serverName, From: "v0.1.0", To: version, Phase: server},
		}},
	}
	obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(u)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.dyn.Resource(updateResource).Create(context.Background(), &unstructured.Unstructured{Object: obj}, metav1.CreateOptions{}); err != nil {
		r.t.Fatal(err)
	}
}

// handedOverAnnotations is what a node handed refusedTarget carries, with the
// phase it reported, none when phase is empty.
func handedOverAnnotations(phase updatesv1alpha1.UpdateNodePhase) map[string]string {
	ann := map[string]string{
		CordonedAnnotation:                      "true",
		HandedOverAnnotation:                    "2026-10-16T11:59:00Z",
		updatesv1alpha1.AnnotationUpdateVersion: refusedTarget,
		update.AnnotationUpdatePayload:          "{}",
		update.AnnotationUpdatePayloadSig:       "sig",
		update.AnnotationUpdateSigner:           "signer",
	}
	if phase != "" {
		ann[updatesv1alpha1.AnnotationUpdatePhase] = string(phase)
	}
	return ann
}

// TestResumedRollRefusesTheTarget: a roll that is already planned, by an older
// controller or by a status written by hand, does not carry a target that is not
// canonical past the check. Nothing is handed over or resolved, whatever the spec
// allows, and w2, where the roll stood, is either released or held and named.
func TestResumedRollRefusesTheTarget(t *testing.T) {
	handedOver := handedOverAnnotations("")
	for _, tc := range []struct {
		name     string
		phase    updatesv1alpha1.UpdateNodePhase // w2's entry
		ann      map[string]string               // w2's annotations
		cordoned bool                            // w2 is unschedulable

		want         updatesv1alpha1.UpdateNodePhase
		wantCordoned bool
		wantLog      []string
		held         bool // w2 keeps its annotations and the refusal names it
	}{
		{name: "not started", phase: updatesv1alpha1.UpdateNodePhasePending, want: updatesv1alpha1.UpdateNodePhasePending},
		{name: "cordoned", phase: updatesv1alpha1.UpdateNodePhaseCordoning, ann: map[string]string{CordonedAnnotation: "true"}, cordoned: true,
			want: updatesv1alpha1.UpdateNodePhaseCancelled, wantLog: []string{"uncordon w2"}},
		{name: "draining", phase: updatesv1alpha1.UpdateNodePhaseDraining, ann: map[string]string{CordonedAnnotation: "true"}, cordoned: true,
			want: updatesv1alpha1.UpdateNodePhaseCancelled, wantLog: []string{"uncordon w2"}},
		{name: "draining under an operator's cordon", phase: updatesv1alpha1.UpdateNodePhaseDraining, cordoned: true,
			want: updatesv1alpha1.UpdateNodePhaseCancelled, wantCordoned: true},
		{name: "handed over", phase: updatesv1alpha1.UpdateNodePhaseInstalling, ann: handedOver, cordoned: true,
			want: updatesv1alpha1.UpdateNodePhaseFailed, wantCordoned: true, held: true},
		{name: "handed over behind a stale entry", phase: updatesv1alpha1.UpdateNodePhaseCordoning, ann: handedOver, cordoned: true,
			want: updatesv1alpha1.UpdateNodePhaseFailed, wantCordoned: true, held: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w2 := node("w2", oldKubelet, false)
			w2.Spec.Unschedulable = tc.cordoned
			w2.Annotations = map[string]string{}
			for k, v := range tc.ann {
				w2.Annotations[k] = v
			}
			r := newRig(t, node(serverName, oldKubelet, true), w2, node("w1", oldKubelet, false))
			r.createPlanned(refusedTarget, updatesv1alpha1.UpdateNodePhaseSkipped, tc.phase, updatesv1alpha1.UpdateNodePhasePending)
			keys := r.updateKeys("w2")
			c := r.controller()
			// The second pass finds the Update finished and must change nothing.
			for range 2 {
				if _, err := c.reconcile(context.Background()); err != nil {
					t.Fatal(err)
				}
			}

			u := r.update(updatesv1alpha1.UpdateName)
			if !finished(u) || !endedAs(u, ReasonFailed) || !meta.IsStatusConditionTrue(u.Status.Conditions, ConditionFailed) {
				t.Fatalf("phase %q, conditions %+v; want Failed", u.Status.Phase, u.Status.Conditions)
			}
			if got := phases(u); got["w2"] != tc.want || got[serverName] != updatesv1alpha1.UpdateNodePhasePending {
				t.Errorf("node phases %v, want w2 %s and the server Pending", got, tc.want)
			}
			if got := r.log(); !slices.Equal(got, tc.wantLog) {
				t.Errorf("node actions %v, want %v", got, tc.wantLog)
			}
			if got := nodePatches(r); len(got) != len(tc.wantLog) {
				t.Errorf("node patches %v, want only %v", got, tc.wantLog)
			}
			if r.resolver.calls != 0 || c.signer != nil {
				t.Errorf("%d resolves, signer issued %t; want neither", r.resolver.calls, c.signer != nil)
			}
			if got := r.node("w2").Spec.Unschedulable; got != tc.wantCordoned {
				t.Errorf("w2 unschedulable = %v, want %v", got, tc.wantCordoned)
			}
			if !tc.held {
				keys = nil
			}
			if got := r.updateKeys("w2"); !slices.Equal(got, keys) {
				t.Errorf("w2 carries %v, want %v", got, keys)
			}
			msg := meta.FindStatusCondition(u.Status.Conditions, ConditionFailed).Message
			if !strings.Contains(msg, `"`+refusedTarget+`" is not a release tag`) {
				t.Errorf("refusal %q does not name the target", msg)
			}
			if named := strings.Contains(msg, "w2") && strings.Contains(msg, "k3sm update abort"); named != tc.held {
				t.Errorf("refusal %q: names w2 and the abort = %v, want %v", msg, named, tc.held)
			}
			// A node whose entry ended says so in an Event, never silently.
			if got := strings.Join(r.drainEvents(), "\n"); (tc.want != tc.phase) != strings.Contains(got, "node w2: "+string(tc.want)) {
				t.Errorf("events:\n%s\nwant w2's %s reported: %v", got, tc.want, tc.want != tc.phase)
			}
		})
	}
}

// TestRefusedRollOnTheTarget: the server restarts into the target in the middle of
// its own entry, and its new controller refuses that target. The install is over,
// so the refusal says the server already runs it, never that it may still install
// it, and lets the server go once it reports Done and is Ready.
func TestRefusedRollOnTheTarget(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reported updatesv1alpha1.UpdateNodePhase
		ready    bool
		released bool
	}{
		{name: "Done and Ready", reported: updatesv1alpha1.UpdateNodePhaseDone, ready: true, released: true},
		{name: "Done and not Ready", reported: updatesv1alpha1.UpdateNodePhaseDone},
		{name: "Ready and not Done yet", reported: updatesv1alpha1.UpdateNodePhaseRestarting, ready: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, refusedServer(tc.reported, tc.ready), node("w1", oldKubelet, false), node("w2", oldKubelet, false))
			r.createPlanned(refusedTarget, updatesv1alpha1.UpdateNodePhaseSkipped, updatesv1alpha1.UpdateNodePhaseSkipped, updatesv1alpha1.UpdateNodePhaseRestarting)
			keys := r.updateKeys(serverName)
			c := r.controller()
			for range 2 {
				r.pass(c)
			}

			u := r.update(updatesv1alpha1.UpdateName)
			if !endedAs(u, ReasonFailed) {
				t.Fatalf("conditions %+v, want the roll Failed", u.Status.Conditions)
			}
			want, wantKeys := updatesv1alpha1.UpdateNodePhaseFailed, keys
			var wantLog []string
			if tc.released {
				want, wantLog = updatesv1alpha1.UpdateNodePhaseDone, []string{"uncordon " + serverName}
				wantKeys = recordKeys()
			}
			e := u.Status.Nodes[2]
			if e.Phase != want || e.FinishedAt == nil || !strings.HasPrefix(e.Message, "already runs "+refusedTarget) {
				t.Errorf("server entry %+v, want %s and already on the target", e, want)
			}
			if got := r.log(); !slices.Equal(got, wantLog) {
				t.Errorf("node actions %v, want %v", got, wantLog)
			}
			if got := r.node(serverName).Spec.Unschedulable; got == tc.released {
				t.Errorf("server unschedulable = %v, want %v", got, !tc.released)
			}
			if got := r.updateKeys(serverName); !slices.Equal(got, wantKeys) {
				t.Errorf("server carries %v, want %v", got, wantKeys)
			}
			msg := meta.FindStatusCondition(u.Status.Conditions, ConditionFailed).Message
			if !strings.Contains(msg, "already runs "+refusedTarget) || !strings.Contains(msg, serverName) || strings.Contains(msg, "may still install") {
				t.Errorf("refusal %q does not say that the server already runs the target", msg)
			}
			if got := strings.Contains(msg, "k3sm update abort"); got == tc.released {
				t.Errorf("refusal %q offers the abort = %v, want %v", msg, got, !tc.released)
			}
		})
	}
}

// TestRefusedRollReleasesAfterItsStatus pins the crash window of a refusal: the
// status is written before a cordon is lifted, so a controller that stops in
// between leaves a finished Update and a cordoned node, and the next one lifts it.
func TestRefusedRollReleasesAfterItsStatus(t *testing.T) {
	cordoned := node("w2", oldKubelet, false)
	cordoned.Spec.Unschedulable = true
	cordoned.Annotations = map[string]string{CordonedAnnotation: "true"}
	for _, tc := range []struct {
		name       string
		server, w2 *corev1.Node
		phases     [2]updatesv1alpha1.UpdateNodePhase // w2's entry, then the server's
		subject    string
		want       updatesv1alpha1.UpdateNodePhase
		wantKeys   []string
	}{
		{name: "cordoned, not handed over", server: node(serverName, oldKubelet, true), w2: cordoned,
			phases:  [2]updatesv1alpha1.UpdateNodePhase{updatesv1alpha1.UpdateNodePhaseCordoning, updatesv1alpha1.UpdateNodePhasePending},
			subject: "w2", want: updatesv1alpha1.UpdateNodePhaseCancelled},
		{name: "a server on the target", server: refusedServer(updatesv1alpha1.UpdateNodePhaseDone, true), w2: node("w2", oldKubelet, false),
			phases:  [2]updatesv1alpha1.UpdateNodePhase{updatesv1alpha1.UpdateNodePhaseSkipped, updatesv1alpha1.UpdateNodePhaseRestarting},
			subject: serverName, want: updatesv1alpha1.UpdateNodePhaseDone, wantKeys: recordKeys()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, tc.server, tc.w2, node("w1", oldKubelet, false))
			r.createPlanned(refusedTarget, updatesv1alpha1.UpdateNodePhaseSkipped, tc.phases[0], tc.phases[1])
			lost := true
			r.cs.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
				if lost {
					lost = false
					return true, nil, errors.New("the controller stopped here")
				}
				return false, nil, nil
			})

			if _, err := r.controller().reconcile(context.Background()); err == nil {
				t.Fatal("reconcile did not reach the node patch")
			}
			u := r.update(updatesv1alpha1.UpdateName)
			if !endedAs(u, ReasonFailed) || phases(u)[tc.subject] != tc.want {
				t.Fatalf("node phases %v, conditions %+v; want the refusal written before the patch", phases(u), u.Status.Conditions)
			}
			if !r.node(tc.subject).Spec.Unschedulable {
				t.Fatalf("%s was uncordoned through a failed patch", tc.subject)
			}

			r.pass(r.controller())
			if r.node(tc.subject).Spec.Unschedulable {
				t.Errorf("%s is still cordoned after the next controller's pass", tc.subject)
			}
			if got := r.updateKeys(tc.subject); !slices.Equal(got, tc.wantKeys) {
				t.Errorf("%s carries %v, want %v", tc.subject, got, tc.wantKeys)
			}
		})
	}
}

// refusedServer is a server handed refusedTarget that already runs it.
func refusedServer(reported updatesv1alpha1.UpdateNodePhase, ready bool) *corev1.Node {
	n := node(serverName, "v1.34.1+k3sm.0.2.0-full.57", true)
	n.Spec.Unschedulable = true
	n.Annotations = handedOverAnnotations(reported)
	if !ready {
		n.Status.Conditions[0].Status = corev1.ConditionFalse
	}
	return n
}

// recordKeys is the record a finished Update leaves on a node it moved, sorted.
func recordKeys() []string {
	keys := []string{updatesv1alpha1.AnnotationUpdateVersion, update.AnnotationUpdatePayload, updatesv1alpha1.AnnotationUpdatePhase}
	slices.Sort(keys)
	return keys
}
