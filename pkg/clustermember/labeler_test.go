//go:build k3sm_flag_cluster_member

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

package clustermember

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"k3sm.io/apis/clusterid"
)

const (
	testID  = "0f8fad5b-d9cb-469f-a165-70867728950e"
	otherID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
)

// labels returns the two labels with the given values; an empty one is left out.
func labels(id, name string) map[string]string {
	out := map[string]string{}
	if id != "" {
		out[clusterid.LabelMemberClusterID] = id
	}
	if name != "" {
		out[clusterid.LabelMemberCluster] = name
	}
	return out
}

func node(name string, l map[string]string) *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: l}}
}

// cluster returns a clientset whose kube-system namespace has the UID uid.
func cluster(uid string, nodes ...*corev1.Node) *fake.Clientset {
	objects := []runtime.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: types.UID(uid)}}}
	for _, n := range nodes {
		objects = append(objects, n)
	}
	return fake.NewClientset(objects...)
}

func newLabeler(t *testing.T, cfg Config) (*Labeler, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	cfg.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l, &logs
}

// nodeLabels returns the labels of the Node called name.
func nodeLabels(t *testing.T, cs *fake.Clientset, name string) map[string]string {
	t.Helper()
	n, err := cs.CoreV1().Nodes().Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return n.Labels
}

// count returns how many requests cs received for verb on resource.
func count(cs *fake.Clientset, verb, resource string) int {
	n := 0
	for _, a := range cs.Actions() {
		if a.Matches(verb, resource) {
			n++
		}
	}
	return n
}

func TestNewRefusesBadConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"no client", Config{}, false},
		{"invalid name", Config{Client: fake.NewClientset(), Name: "Not_A_Label"}, false},
		{"no name", Config{Client: fake.NewClientset()}, true},
		{"valid name", Config{Client: fake.NewClientset(), Name: "studio"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); (err == nil) != tc.ok {
				t.Fatalf("New = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

// TestReconcileLabelsANode holds the labels one pass leaves on a Node, the patch it
// sends for them, and the values it reports as replaced.
func TestReconcileLabelsANode(t *testing.T) {
	for _, tc := range []struct {
		name   string
		member clusterid.MemberName
		have   map[string]string
		// patch is the labels object of the patch, empty for no patch.
		patch string
		want  map[string]string
		warns []string
	}{
		{
			name: "unlabelled", member: "studio",
			patch: `{"k3sm.io/member-cluster":"studio","k3sm.io/member-cluster-id":"` + testID + `"}`,
			want:  labels(testID, "studio"),
		},
		{name: "right already", member: "studio", have: labels(testID, "studio"), want: labels(testID, "studio")},
		{
			name: "another ID", member: "studio", have: labels(otherID, "studio"),
			patch: `{"k3sm.io/member-cluster-id":"` + testID + `"}`,
			want:  labels(testID, "studio"),
			warns: []string{"node=n old=" + otherID + " new=" + testID},
		},
		{
			name: "another name", member: "studio", have: labels(testID, "attic"),
			patch: `{"k3sm.io/member-cluster":"studio"}`,
			want:  labels(testID, "studio"),
			warns: []string{"node=n old=attic new=studio"},
		},
		{
			name: "no name chosen", patch: `{"k3sm.io/member-cluster-id":"` + testID + `"}`,
			want: labels(testID, ""),
		},
		{
			name: "no name chosen, one present", have: labels(testID, "attic"),
			patch: `{"k3sm.io/member-cluster":null}`,
			want:  labels(testID, ""),
			warns: []string{"node=n old=attic new="},
		},
		{name: "no name chosen, right already", have: labels(testID, ""), want: labels(testID, "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			have := maps.Clone(tc.have)
			if have == nil {
				have = map[string]string{}
			}
			have["example.com/rack"] = "4"
			cs := cluster(testID, node("n", have))
			l, logs := newLabeler(t, Config{Client: cs, Name: tc.member})
			if err := l.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}

			want := maps.Clone(tc.want)
			want["example.com/rack"] = "4"
			if got := nodeLabels(t, cs, "n"); !maps.Equal(got, want) {
				t.Errorf("labels = %v, want %v", got, want)
			}
			var patches []string
			for _, a := range cs.Actions() {
				if p, ok := a.(k8stesting.PatchActionImpl); ok {
					patches = append(patches, string(p.GetPatch()))
					if p.PatchOptions.FieldManager != FieldManager {
						t.Errorf("field manager = %q, want %q", p.PatchOptions.FieldManager, FieldManager)
					}
					if p.GetPatchType() != types.MergePatchType {
						t.Errorf("patch type = %s, want %s", p.GetPatchType(), types.MergePatchType)
					}
				}
			}
			wantPatches := ""
			if tc.patch != "" {
				wantPatches = `{"metadata":{"labels":` + tc.patch + `}}`
			}
			if got := strings.Join(patches, "\n"); got != wantPatches {
				t.Errorf("patches = %s, want %s", got, wantPatches)
			}
			if got := strings.Count(logs.String(), "level=WARN"); got != len(tc.warns) {
				t.Errorf("%d warnings, want %d:\n%s", got, len(tc.warns), logs)
			}
			for _, w := range tc.warns {
				if !strings.Contains(logs.String(), w) {
					t.Errorf("no warning holds %q:\n%s", w, logs)
				}
			}
		})
	}
}

// TestRepairWarningsAreBounded holds that a replaced value is one warning per Node until
// a pass finds the Node right, that a repeat is still logged at Debug, and that a Node
// with a new value each time stops being warned about.
func TestRepairWarningsAreBounded(t *testing.T) {
	const thirdID = "16fd2706-8baf-433b-82eb-8c7fada847da"
	type step struct {
		node string
		have map[string]string // what the node writes before the pass; nil for nothing
		// warns and debugs are how many replacements the pass logs at each level.
		warns, debugs int
	}
	var flood []step
	for i := range maxWarnedValues + 3 {
		s := step{node: "a", have: labels(testID, fmt.Sprintf("attic-%d", i)), warns: 1}
		if i >= maxWarnedValues {
			s.warns, s.debugs = 0, 1
		}
		flood = append(flood, s)
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"the same value again", []step{
			{node: "a", have: labels(otherID, "studio"), warns: 1},
			{node: "a", have: labels(otherID, "studio"), debugs: 1},
			{node: "a", have: labels(otherID, "studio"), debugs: 1},
		}},
		{"another value", []step{
			{node: "a", have: labels(otherID, "studio"), warns: 1},
			{node: "a", have: labels(thirdID, "studio"), warns: 1},
			{node: "a", have: labels(otherID, "studio"), debugs: 1},
			{node: "a", have: labels(otherID, "attic"), warns: 1, debugs: 1},
		}},
		{"another Node", []step{
			{node: "a", have: labels(otherID, "studio"), warns: 1},
			{node: "b", have: labels(otherID, "studio"), warns: 1},
		}},
		{"right in between", []step{
			{node: "a", have: labels(otherID, "studio"), warns: 1},
			{node: "a"},
			{node: "a", have: labels(otherID, "studio"), warns: 1},
		}},
		{"a new value each time", flood},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := cluster(testID, node("a", labels(testID, "studio")), node("b", labels(testID, "studio")))
			l, logs := newLabeler(t, Config{Client: cs, Name: "studio"})
			for i, s := range tc.steps {
				if s.have != nil {
					if _, err := cs.CoreV1().Nodes().Update(context.Background(), node(s.node, s.have), metav1.UpdateOptions{}); err != nil {
						t.Fatal(err)
					}
				}
				logs.Reset()
				if err := l.Reconcile(context.Background()); err != nil {
					t.Fatal(err)
				}
				warns, debugs := strings.Count(logs.String(), "level=WARN"), strings.Count(logs.String(), "level=DEBUG")
				if warns != s.warns || debugs != s.debugs {
					t.Errorf("step %d: %d warnings and %d debug lines, want %d and %d:\n%s", i, warns, debugs, s.warns, s.debugs, logs)
				}
				if got, want := nodeLabels(t, cs, s.node), labels(testID, "studio"); !maps.Equal(got, want) {
					t.Errorf("step %d: labels = %v, want %v", i, got, want)
				}
			}
		})
	}
}

// TestReconcileReadsTheIDOnce holds that the ID of the first successful read stands
// for the life of the Labeler, whatever the namespace says later.
func TestReconcileReadsTheIDOnce(t *testing.T) {
	cs := cluster(testID, node("n", nil))
	uid := testID
	cs.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: types.UID(uid)}}, nil
	})
	l, _ := newLabeler(t, Config{Client: cs})
	for range 5 {
		if err := l.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		uid = otherID
	}
	if got := count(cs, "get", "namespaces"); got != 1 {
		t.Errorf("the namespace was read %d times, want 1", got)
	}
	if got := nodeLabels(t, cs, "n")[clusterid.LabelMemberClusterID]; got != testID {
		t.Errorf("the ID label = %q, want %q", got, testID)
	}
}

// TestReconcileGoesOnPastAFailingNode holds that a patch that fails keeps no other Node
// from its labels, is returned unless the Node is gone, and is made again.
func TestReconcileGoesOnPastAFailingNode(t *testing.T) {
	nodes := schema.GroupResource{Resource: "nodes"}
	for _, tc := range []struct {
		name string
		err  error
		ok   bool // the pass returns no error
	}{
		{"a conflict", apierrors.NewConflict(nodes, "b", errors.New("changed")), false},
		{"an error", errors.New("connection refused"), false},
		{"a Node deleted meanwhile", apierrors.NewNotFound(nodes, "b"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := cluster(testID, node("a", nil), node("b", nil), node("c", nil))
			failing := true
			cs.PrependReactor("patch", "nodes", func(a k8stesting.Action) (bool, runtime.Object, error) {
				if failing && a.(k8stesting.PatchAction).GetName() == "b" {
					return true, nil, tc.err
				}
				return false, nil, nil
			})
			l, _ := newLabeler(t, Config{Client: cs, Name: "studio"})
			err := l.Reconcile(context.Background())
			if (err == nil) != tc.ok {
				t.Fatalf("Reconcile = %v, want ok %v", err, tc.ok)
			}
			if err != nil && (!errors.Is(err, tc.err) || !strings.Contains(err.Error(), "node b")) {
				t.Errorf("Reconcile = %v, want the error of node b", err)
			}
			for name, want := range map[string]map[string]string{"a": labels(testID, "studio"), "b": {}, "c": labels(testID, "studio")} {
				if got := nodeLabels(t, cs, name); !maps.Equal(got, want) {
					t.Errorf("node %s: labels = %v, want %v", name, got, want)
				}
			}

			failing = false
			if err := l.Reconcile(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got, want := nodeLabels(t, cs, "b"), labels(testID, "studio"); !maps.Equal(got, want) {
				t.Errorf("after the next pass, node b: labels = %v, want %v", got, want)
			}
		})
	}
}

// stepClock hands each wait to the test, which ends it.
type stepClock struct {
	waits chan time.Duration
	fire  chan time.Time
}

func (c stepClock) After(d time.Duration) <-chan time.Time {
	c.waits <- d
	return c.fire
}

// startRun runs l until the test ends. Each call of the returned func waits for a pass
// to finish and returns the wait that follows it; from the second call on it first ends
// the previous wait.
func startRun(t *testing.T, l *Labeler, clock stepClock) (pass func() time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v, want %v", err, context.Canceled)
		}
	})
	first := true
	return func() time.Duration {
		if !first {
			clock.fire <- time.Time{}
		}
		first = false
		return <-clock.waits
	}
}

// TestRunRetriesTheRead holds that nothing is labelled until the namespace can be read,
// that the read is tried again after RetryInterval, and that one warning is logged for
// the whole streak.
func TestRunRetriesTheRead(t *testing.T) {
	const failures = 4
	cs := cluster(testID, node("n", nil))
	reads := 0
	cs.PrependReactor("get", "namespaces", func(k8stesting.Action) (bool, runtime.Object, error) {
		reads++
		if reads <= failures {
			return true, nil, errors.New("connection refused")
		}
		return false, nil, nil
	})
	clock := stepClock{waits: make(chan time.Duration), fire: make(chan time.Time)}
	l, logs := newLabeler(t, Config{Client: cs, Name: "studio", Clock: clock})
	pass := startRun(t, l, clock)

	for i := range failures {
		if wait := pass(); wait != RetryInterval {
			t.Fatalf("pass %d: waits %s, want %s", i, wait, RetryInterval)
		}
		if got := count(cs, "patch", "nodes"); got != 0 {
			t.Fatalf("pass %d: %d patches before the ID was read", i, got)
		}
	}
	if got := strings.Count(logs.String(), "level=WARN"); got != 1 {
		t.Errorf("%d warnings for one streak, want 1:\n%s", got, logs)
	}
	for range 2 {
		if wait := pass(); wait != Interval {
			t.Fatalf("waits %s after the ID was read, want %s", wait, Interval)
		}
	}
	if got, want := nodeLabels(t, cs, "n"), labels(testID, "studio"); !maps.Equal(got, want) {
		t.Errorf("labels = %v, want %v", got, want)
	}
	if got := count(cs, "patch", "nodes"); got != 1 {
		t.Errorf("%d patches over two passes, want 1", got)
	}
}

// TestRunNeverLabelsWithAnInvalidID holds that a UID that is not a cluster ID labels no
// Node, is logged as one error, and is read again after RetryInterval.
func TestRunNeverLabelsWithAnInvalidID(t *testing.T) {
	for _, tc := range []struct{ name, uid string }{
		{"empty", ""},
		{"the nil UUID", "00000000-0000-0000-0000-000000000000"},
		{"upper case", strings.ToUpper(testID)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := cluster(tc.uid, node("n", nil), node("labelled", labels(otherID, "attic")))
			clock := stepClock{waits: make(chan time.Duration), fire: make(chan time.Time)}
			l, logs := newLabeler(t, Config{Client: cs, Name: "studio", Clock: clock})
			pass := startRun(t, l, clock)
			const passes = 4
			for i := range passes {
				if wait := pass(); wait != RetryInterval {
					t.Fatalf("pass %d: waits %s, want %s", i, wait, RetryInterval)
				}
			}
			if got := count(cs, "patch", "nodes"); got != 0 {
				t.Errorf("%d patches with no valid ID", got)
			}
			if got := count(cs, "get", "namespaces"); got != passes {
				t.Errorf("the namespace was read %d times in %d passes", got, passes)
			}
			if got := strings.Count(logs.String(), "level=ERROR"); got != 1 {
				t.Errorf("%d errors logged, want 1:\n%s", got, logs)
			}
		})
	}
}

// TestRunLogsALastingPassFailureOnce holds that a failure of the same text is one
// warning until a pass succeeds.
func TestRunLogsALastingPassFailureOnce(t *testing.T) {
	cs := cluster(testID, node("n", nil))
	failing := true
	cs.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if failing {
			return true, nil, errors.New("connection refused")
		}
		return false, nil, nil
	})
	clock := stepClock{waits: make(chan time.Duration), fire: make(chan time.Time)}
	l, logs := newLabeler(t, Config{Client: cs, Clock: clock})
	pass := startRun(t, l, clock)
	for _, step := range []struct {
		failing bool
		warns   int
	}{{true, 1}, {true, 1}, {false, 1}, {true, 2}} {
		// The first pass may be running already, so its step changes nothing. Later
		// ones are set while Run waits, before pass ends that wait.
		if failing != step.failing {
			failing = step.failing
		}
		if wait := pass(); wait != Interval {
			t.Fatalf("waits %s, want %s", wait, Interval)
		}
		if got := strings.Count(logs.String(), "level=WARN"); got != step.warns {
			t.Fatalf("%d warnings, want %d:\n%s", got, step.warns, logs)
		}
	}
}

// TestPatchHoldsOnlyTheLabels decodes a patch as an apiserver would.
func TestPatchHoldsOnlyTheLabels(t *testing.T) {
	cs := cluster(testID, node("n", labels(otherID, "attic")))
	l, _ := newLabeler(t, Config{Client: cs})
	if err := l.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, a := range cs.Actions() {
		p, ok := a.(k8stesting.PatchAction)
		if !ok {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(p.GetPatch()))
		dec.DisallowUnknownFields()
		var body struct {
			Metadata struct {
				Labels map[string]*string `json:"labels"`
			} `json:"metadata"`
		}
		if err := dec.Decode(&body); err != nil {
			t.Fatalf("patch %s: %v", p.GetPatch(), err)
		}
		for key := range body.Metadata.Labels {
			if key != clusterid.LabelMemberCluster && key != clusterid.LabelMemberClusterID {
				t.Errorf("the patch writes the label %q", key)
			}
		}
		return
	}
	t.Fatal("no patch")
}
