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
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// lifetime is what world.add declares, and epoch is when a world's clock starts.
const lifetime = 10 * time.Minute

var epoch = time.Date(2026, 11, 16, 9, 0, 0, 0, time.UTC)

// world is a small apiserver behind a fake clientset, with the clock and the
// Reconciler under test. Unlike the clientset's own object tracker it gives every
// write a new resourceVersion and enforces a delete's preconditions.
type world struct {
	t          *testing.T
	now        time.Time
	version    int
	namespaces map[string]*corev1.Namespace
	leases     map[string]*coordinationv1.Lease // by namespace
	policy     *admissionregistrationv1.ValidatingAdmissionPolicy
	binding    *admissionregistrationv1.ValidatingAdmissionPolicyBinding
	events     []*corev1.Event
	// before and fail act on a request, named as "get leases": the one runs ahead
	// of its answer, the other is its answer.
	before map[string]func()
	fail   map[string]error

	cs   *fake.Clientset
	logs bytes.Buffer
	r    *Reconciler
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t:          t,
		now:        epoch,
		namespaces: map[string]*corev1.Namespace{},
		leases:     map[string]*coordinationv1.Lease{},
		policy:     desiredPolicy(),
		binding:    desiredBinding(),
		before:     map[string]func(){},
		fail:       map[string]error{},
		cs:         &fake.Clientset{},
	}
	w.policy.CreationTimestamp = metav1.NewTime(epoch.Add(-3 * time.Hour))
	w.binding.CreationTimestamp = metav1.NewTime(epoch.Add(-2 * time.Hour))
	w.policy.Generation, w.binding.Generation = 1, 1
	w.cs.AddReactor("*", "*", w.react)
	w.restart()
	return w
}

// restart replaces the Reconciler, as a server restart does.
func (w *world) restart() {
	w.t.Helper()
	r, err := New(Config{Client: w.cs, Log: slog.New(slog.NewTextHandler(&w.logs, nil))})
	if err != nil {
		w.t.Fatal(err)
	}
	r.now = func() time.Time { return w.now }
	w.r = r
}

func (w *world) nextVersion() string {
	w.version++
	return strconv.Itoa(w.version)
}

// add creates a namespace that declares lifetime, an hour after the policy.
func (w *world) add(name string) *corev1.Namespace {
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:              name,
		UID:               types.UID("uid-" + name),
		ResourceVersion:   w.nextVersion(),
		CreationTimestamp: metav1.NewTime(epoch.Add(-time.Hour)),
		Annotations:       map[string]string{ExpireAfterAnnotation: lifetime.String()},
	}}
	w.namespaces[name] = ns
	return ns
}

// renew writes the namespace's Lease, with the given renewTime.
func (w *world) renew(namespace string, renewTime time.Time) *coordinationv1.Lease {
	l := w.leases[namespace]
	if l == nil {
		l = &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: LeaseName, Namespace: namespace, UID: types.UID("lease-" + namespace)}}
		w.leases[namespace] = l
	}
	l.ResourceVersion = w.nextVersion()
	at := metav1.NewMicroTime(renewTime)
	l.Spec.RenewTime = &at
	return l
}

func (w *world) react(a k8stesting.Action) (bool, runtime.Object, error) {
	request := a.GetVerb() + " " + a.GetResource().Resource
	if f := w.before[request]; f != nil {
		f()
	}
	if err := w.fail[request]; err != nil {
		return true, nil, err
	}
	gr := schema.GroupResource{Group: a.GetResource().Group, Resource: a.GetResource().Resource}
	switch request {
	case "list namespaces":
		out := &corev1.NamespaceList{}
		for _, ns := range w.namespaces {
			out.Items = append(out.Items, *ns.DeepCopy())
		}
		return true, out, nil
	case "get namespaces":
		name := a.(k8stesting.GetAction).GetName()
		if ns := w.namespaces[name]; ns != nil {
			return true, ns.DeepCopy(), nil
		}
		return true, nil, apierrors.NewNotFound(gr, name)
	case "delete namespaces":
		del := a.(k8stesting.DeleteAction)
		ns := w.namespaces[del.GetName()]
		if ns == nil {
			return true, nil, apierrors.NewNotFound(gr, del.GetName())
		}
		if p := del.GetDeleteOptions().Preconditions; p != nil {
			if (p.UID != nil && *p.UID != ns.UID) || (p.ResourceVersion != nil && *p.ResourceVersion != ns.ResourceVersion) {
				return true, nil, apierrors.NewConflict(gr, ns.Name, errors.New("a precondition failed"))
			}
		}
		at := metav1.NewTime(w.now)
		ns.DeletionTimestamp = &at
		ns.ResourceVersion = w.nextVersion()
		return true, nil, nil
	case "list leases":
		out := &coordinationv1.LeaseList{}
		for _, l := range w.leases {
			out.Items = append(out.Items, *l.DeepCopy())
		}
		return true, out, nil
	case "get leases":
		if l := w.leases[a.GetNamespace()]; l != nil && l.Name == a.(k8stesting.GetAction).GetName() {
			return true, l.DeepCopy(), nil
		}
		return true, nil, apierrors.NewNotFound(gr, LeaseName)
	case "get validatingadmissionpolicies":
		if w.policy != nil {
			return true, w.policy.DeepCopy(), nil
		}
		return true, nil, apierrors.NewNotFound(gr, policyName)
	case "get validatingadmissionpolicybindings":
		if w.binding != nil {
			return true, w.binding.DeepCopy(), nil
		}
		return true, nil, apierrors.NewNotFound(gr, bindingName)
	case "create events":
		ev := a.(k8stesting.CreateAction).GetObject().(*corev1.Event)
		w.events = append(w.events, ev)
		return true, ev, nil
	}
	return true, nil, fmt.Errorf("the test apiserver does not answer %q", request)
}

// pass makes one pass at the current time. A pass that fails is one of the things
// under test, so its error is only logged.
func (w *world) pass() {
	if err := w.r.Reconcile(context.Background()); err != nil {
		w.t.Logf("pass at %s: %v", w.now.Sub(epoch), err)
	}
}

// run lets d go by, with a pass after every interval of it.
func (w *world) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(DefaultInterval)
		w.pass()
	}
}

// deletes returns the options of every delete of a Namespace that was sent.
func (w *world) deletes() []metav1.DeleteOptions {
	var out []metav1.DeleteOptions
	for _, a := range w.cs.Actions() {
		if d, ok := a.(k8stesting.DeleteAction); ok && a.GetResource().Resource == "namespaces" {
			out = append(out, d.GetDeleteOptions())
		}
	}
	return out
}

func (w *world) wantDeletes(want int, when string) {
	w.t.Helper()
	if got := len(w.deletes()); got != want {
		w.t.Fatalf("%s: %d delete calls, want %d", when, got, want)
	}
}

// TestNamespaceDeletedAtLimitNeverWhileRenewed is the feature's gate: a namespace
// goes at its limit and not one pass earlier, in one delete bound to the object that
// was read, and never while its Lease keeps changing.
func TestNamespaceDeletedAtLimitNeverWhileRenewed(t *testing.T) {
	t.Run("at the limit", func(t *testing.T) {
		w := newWorld(t)
		ns := w.add("dev")
		w.renew("dev", epoch)
		uid, version := ns.UID, ns.ResourceVersion

		w.pass()
		w.run(lifetime - DefaultInterval)
		w.wantDeletes(0, "one pass before the limit")
		w.run(DefaultInterval)
		w.wantDeletes(1, "at the limit")
		p := w.deletes()[0].Preconditions
		if p == nil || p.UID == nil || *p.UID != uid || p.ResourceVersion == nil || *p.ResourceVersion != version {
			t.Fatalf("delete preconditions = %+v, want uid %s and resourceVersion %s", p, uid, version)
		}
		w.run(2 * lifetime)
		w.wantDeletes(1, "while the namespace terminates")
	})

	t.Run("not while renewed", func(t *testing.T) {
		w := newWorld(t)
		w.add("dev")
		w.pass()
		for w.now.Before(epoch.Add(10 * lifetime)) {
			w.renew("dev", w.now)
			w.run(lifetime / 2)
		}
		w.wantDeletes(0, "after ten renewed lifetimes")

		// The last renewal was first seen one interval into the last round, so its
		// limit is one interval past the middle of the next lifetime.
		w.run(lifetime / 2)
		w.wantDeletes(0, "one pass before the limit after the last renewal")
		w.run(DefaultInterval)
		w.wantDeletes(1, "at the limit after the last renewal")
	})
}

// TestNamespaceExpiryRefusals holds every reason not to delete against a namespace
// that would otherwise go: the control case runs the same course and is deleted.
func TestNamespaceExpiryRefusals(t *testing.T) {
	ignore := admissionregistrationv1.Ignore
	unavailable := apierrors.NewServiceUnavailable("down")
	almost := lifetime - DefaultInterval

	type refusal struct {
		name string
		// setup changes a world that holds the marked namespace "dev" and its Lease.
		setup func(w *world)
		// course replaces the default one: a pass, then two lifetimes.
		course func(w *world)
		want   int // delete calls at the end
	}
	tests := []refusal{
		{name: "control", want: 1},

		// What the namespace says.
		{name: "unmarked with a stale lease", setup: func(w *world) { w.namespaces["dev"].Annotations = nil }},
		{name: "terminating by timestamp", setup: func(w *world) {
			at := metav1.NewTime(epoch)
			w.namespaces["dev"].DeletionTimestamp = &at
		}},
		{name: "terminating by phase", setup: func(w *world) { w.namespaces["dev"].Status.Phase = corev1.NamespaceTerminating }},

		// Whether admission vouches for the annotation.
		{name: "older than the policy", setup: func(w *world) {
			w.binding.CreationTimestamp = w.policy.CreationTimestamp
			w.namespaces["dev"].CreationTimestamp = metav1.NewTime(w.policy.CreationTimestamp.Add(-time.Second))
		}},
		{name: "older than the binding", setup: func(w *world) {
			w.namespaces["dev"].CreationTimestamp = metav1.NewTime(w.binding.CreationTimestamp.Add(-time.Second))
		}},
		{name: "policy missing", setup: func(w *world) { w.policy = nil }},
		{name: "binding missing", setup: func(w *world) { w.binding = nil }},
		{name: "policy altered", setup: func(w *world) { w.policy.Spec.FailurePolicy = &ignore }},
		{name: "policy validation altered", setup: func(w *world) { w.policy.Spec.Validations[0].Expression = "true" }},
		{name: "binding altered", setup: func(w *world) {
			w.binding.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Warn}
		}},
		{name: "policy edited and restored", setup: func(w *world) { w.policy.Generation = 3 }},
		{name: "binding edited and restored", setup: func(w *world) { w.binding.Generation = 3 }},
		{name: "policy read error", setup: func(w *world) { w.fail["get validatingadmissionpolicies"] = unavailable }},
		{name: "policy removed after the list", setup: func(w *world) {
			w.before["get namespaces"] = func() { w.policy = nil }
		}},

		// What cannot be read.
		{name: "namespace list error", setup: func(w *world) { w.fail["list namespaces"] = unavailable }},
		{name: "lease list error", setup: func(w *world) { w.fail["list leases"] = unavailable }},
		{name: "namespace get error", setup: func(w *world) { w.fail["get namespaces"] = unavailable }},
		{name: "lease get error", setup: func(w *world) { w.fail["get leases"] = unavailable }},

		// What changes between the list and the delete.
		{name: "renewed before the final read", setup: func(w *world) {
			w.before["get leases"] = func() { w.renew("dev", w.now) }
		}},
		{name: "annotation removed before the final read", setup: func(w *world) {
			w.before["get namespaces"] = func() { w.namespaces["dev"].Annotations = nil }
		}},
		{name: "recreated before the final read", setup: func(w *world) {
			w.before["get namespaces"] = func() { w.namespaces["dev"].UID = "another" }
		}, course: func(w *world) { w.pass(); w.run(lifetime) }},
		{name: "long pause before the final read", setup: func(w *world) {
			w.before["get leases"] = func() { w.now = w.now.Add(2*DefaultInterval + time.Second) }
		}, course: func(w *world) { w.pass(); w.run(lifetime) }},

		// What starts the measurement again, each a pass short of the limit.
		{name: "restart inside the window", course: func(w *world) {
			w.pass()
			w.run(almost)
			w.restart()
			w.run(lifetime)
		}},
		{name: "one failed list inside the window", course: func(w *world) {
			w.pass()
			w.run(almost)
			w.fail["list leases"] = unavailable
			w.run(DefaultInterval)
			delete(w.fail, "list leases")
			w.run(lifetime)
		}},
		{name: "a gap of over two intervals", course: func(w *world) {
			w.pass()
			w.run(almost)
			w.now = w.now.Add(DefaultInterval + time.Second)
			w.run(lifetime)
		}},
		{name: "the clock set back", course: func(w *world) {
			w.pass()
			w.run(almost)
			w.now = w.now.Add(-time.Minute)
			w.run(lifetime)
		}},
		{name: "lease deleted inside the window", course: func(w *world) {
			w.pass()
			w.run(almost)
			delete(w.leases, "dev")
			w.run(lifetime)
		}},
		{name: "lease backdated inside the window", course: func(w *world) {
			w.pass()
			w.run(almost)
			w.renew("dev", epoch.Add(-24*time.Hour))
			w.run(lifetime)
		}},

		// What does not hold a namespace.
		{name: "a gap of two intervals still expires", want: 1, course: func(w *world) {
			w.pass()
			w.run(almost)
			w.now = w.now.Add(DefaultInterval)
			w.run(DefaultInterval)
		}},
		{name: "renewTime in the future still expires", want: 1, setup: func(w *world) { w.renew("dev", epoch.Add(1000*time.Hour)) }},
		{name: "an absent lease still expires", want: 1, setup: func(w *world) { delete(w.leases, "dev") }},
		{name: "another lease does not renew", want: 1, course: func(w *world) {
			delete(w.leases, "dev")
			w.pass()
			for range 2 * int(lifetime/DefaultInterval) {
				w.renew("dev", w.now).Name = "other"
				w.run(DefaultInterval)
			}
		}},

		{name: "a conflict starts a new window", want: 2, setup: func(w *world) {
			w.before["delete namespaces"] = func() { w.namespaces["dev"].ResourceVersion = w.nextVersion() }
		}, course: func(w *world) {
			w.pass()
			w.run(lifetime)
			w.wantDeletes(1, "at the limit")
			if w.namespaces["dev"].DeletionTimestamp != nil {
				w.t.Error("the namespace was deleted although it changed after it was read")
			}
			delete(w.before, "delete namespaces")
			w.run(lifetime)
			w.wantDeletes(1, "one pass before the new limit")
			w.run(DefaultInterval)
		}},
		{name: "writes fail and the renewer resumes later", want: 4, setup: func(w *world) {
			w.fail["delete namespaces"] = unavailable
		}, course: func(w *world) {
			w.pass()
			w.run(lifetime)
			w.wantDeletes(1, "at the first limit")
			for failed := 2; failed <= 3; failed++ {
				w.run(lifetime)
				w.wantDeletes(failed-1, "one pass before the next limit")
				w.run(DefaultInterval)
				w.wantDeletes(failed, "at the next limit")
			}
			delete(w.fail, "delete namespaces")
			w.run(almost)
			w.wantDeletes(3, "while the renewer is still to notice that writes work")
			w.renew("dev", w.now)
			w.run(lifetime)
			w.wantDeletes(3, "one pass before a full window after the renewal")
			w.run(DefaultInterval)
		}},
	}
	// The margin counts from the later of the policy and its binding, either one.
	for _, m := range []struct {
		after time.Duration
		want  int
	}{{0, 0}, {59 * time.Second, 0}, {60 * time.Second, 1}} {
		tests = append(tests,
			refusal{name: fmt.Sprintf("created %s after the binding", m.after), want: m.want, setup: func(w *world) {
				w.namespaces["dev"].CreationTimestamp = metav1.NewTime(w.binding.CreationTimestamp.Add(m.after))
			}},
			refusal{name: fmt.Sprintf("created %s after the policy", m.after), want: m.want, setup: func(w *world) {
				w.policy.CreationTimestamp = metav1.NewTime(w.binding.CreationTimestamp.Add(time.Minute))
				w.namespaces["dev"].CreationTimestamp = metav1.NewTime(w.policy.CreationTimestamp.Add(m.after))
			}},
		)
	}
	for _, name := range []string{"default", "kube-system", "kube-public", "kube-node-lease", "kube-x", "k3sm-registry", "k3sm-x"} {
		tests = append(tests, refusal{name: "protected name " + name, setup: func(w *world) {
			delete(w.namespaces, "dev")
			w.add(name)
		}})
	}
	for _, v := range []string{"", "soon", "10", "-10m", " 10m", "9m59s", "720h0m1s"} {
		tests = append(tests, refusal{name: "lifetime " + strconv.Quote(v), setup: func(w *world) {
			w.namespaces["dev"].Annotations[ExpireAfterAnnotation] = v
		}, course: func(w *world) { w.pass(); w.run(2 * lifetime) }})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.add("dev")
			w.renew("dev", epoch)
			if tc.setup != nil {
				tc.setup(w)
			}
			if tc.course != nil {
				tc.course(w)
			} else {
				w.pass()
				w.run(2 * lifetime)
			}
			w.wantDeletes(tc.want, "at the end")
		})
	}
}

// TestInterrupted pins the bounds of a pause. The times have no monotonic reading, so
// it covers the wall clock's half, the one that shows that a Mac slept.
func TestInterrupted(t *testing.T) {
	r := &Reconciler{interval: DefaultInterval}
	for _, tc := range []struct {
		name string
		gap  time.Duration
		want bool
	}{
		{"none", 0, false},
		{"one interval", DefaultInterval, false},
		{"two intervals", 2 * DefaultInterval, false},
		{"over two intervals", 2*DefaultInterval + 1, true},
		{"backward", -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := r.interrupted(epoch, epoch.Add(tc.gap)); got != tc.want {
				t.Errorf("interrupted = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestExpiryIsRecorded checks the audit trail of a delete: a log line before it, one
// with its result, and an Event on the Namespace, with the holder cut and quoted and
// nothing else of the objects in them.
func TestExpiryIsRecorded(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fail       error
		wantResult string
		wantReason string
	}{
		{"deleted", nil, "namespace expiry: deleted", "NamespaceExpired"},
		{"refused", apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "dev", errors.New("no")), "namespace expiry: delete failed", "NamespaceExpiryFailed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.add("dev").Annotations["example.com/secret"] = "hunter2"
			holder := "a\nb" + strings.Repeat("z", 500)
			w.renew("dev", epoch).Spec.HolderIdentity = &holder
			if tc.fail != nil {
				w.fail["delete namespaces"] = tc.fail
			}
			w.pass()
			w.run(lifetime + 3*DefaultInterval)

			logs := w.logs.String()
			before := strings.Index(logs, "deleting a namespace whose lifetime lapsed")
			result := strings.Index(logs, tc.wantResult)
			if before < 0 || result < before {
				t.Errorf("want a line before the delete and then %q in the log:\n%s", tc.wantResult, logs)
			}
			if len(w.events) != 1 {
				t.Fatalf("%d events, want 1", len(w.events))
			}
			ev := w.events[0]
			if ev.Reason != tc.wantReason || ev.InvolvedObject.Kind != "Namespace" || ev.InvolvedObject.Name != "dev" || ev.InvolvedObject.UID != "uid-dev" || ev.Namespace != metav1.NamespaceDefault {
				t.Errorf("event = %+v, want %s about Namespace dev", ev, tc.wantReason)
			}
			for _, want := range []string{"uid-dev", LeaseName, stamp(epoch), stamp(epoch.Add(lifetime)), lifetime.String(), `"a\nbzzz`} {
				if !strings.Contains(ev.Message, want) {
					t.Errorf("the event lacks %q: %s", want, ev.Message)
				}
			}
			for text, what := range map[string]string{logs: "log", ev.Message: "event"} {
				if strings.Contains(text, "hunter2") || strings.Contains(text, strings.Repeat("z", 65)) {
					t.Errorf("the %s holds another annotation or an uncut holder: %s", what, text)
				}
			}
		})
	}
}

// TestUnusableNamespacesAreLoggedOnce checks that a marked namespace that cannot
// expire is explained in the log, once.
func TestUnusableNamespacesAreLoggedOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(w *world)
		want  string
	}{
		{"malformed lifetime", func(w *world) { w.namespaces["dev"].Annotations[ExpireAfterAnnotation] = "soon" }, "is not an unsigned Go duration"},
		{"older than the policy", func(w *world) { w.namespaces["dev"].CreationTimestamp = metav1.NewTime(epoch.Add(-24 * time.Hour)) }, "it was not created at least 1m0s after the admission policy"},
		{"no policy", func(w *world) { w.policy = nil }, "no namespace will be deleted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.add("dev")
			tc.setup(w)
			w.pass()
			w.run(5 * DefaultInterval)
			if got := strings.Count(w.logs.String(), tc.want); got != 1 {
				t.Errorf("%q logged %d times, want 1:\n%s", tc.want, got, w.logs.String())
			}
		})
	}
}
