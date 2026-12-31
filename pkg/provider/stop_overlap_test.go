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

package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/record"
	"k8s.io/utils/clock"
	testclock "k8s.io/utils/clock/testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/k3sm/pkg/provider/podlogs"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// firstStopHeldRuntime forgets the pod as its first stop begins, as runtimed does, and
// holds that call until release. Every later DeletePod returns success at once, even while
// the first is still stopping the pod. runtimed's does not: it waits for the teardown
// already running and returns that one's result. The fake is laxer on purpose, so that a
// delete that waits for the first stop is one the provider itself made wait.
type firstStopHeldRuntime struct {
	*fakeRuntimeServer
	first   atomic.Bool
	entered chan struct{}
	hold    chan struct{}
	release func()
	// cut, when set, makes the held stop end with its context too, as runtimed's grace
	// does, and answer success all the same. It is closed when that happens.
	cut chan struct{}
	// heldCtx is the held stop's context, set before entered is closed.
	heldCtx context.Context
}

func newFirstStopHeldRuntime(f *fakeRuntimeServer) *firstStopHeldRuntime {
	hold := make(chan struct{})
	return &firstStopHeldRuntime{
		fakeRuntimeServer: f,
		entered:           make(chan struct{}),
		hold:              hold,
		release:           sync.OnceFunc(func() { close(hold) }),
	}
}

func (f *firstStopHeldRuntime) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	resp, err := f.fakeRuntimeServer.DeletePod(ctx, req)
	if f.first.CompareAndSwap(false, true) {
		f.heldCtx = ctx
		close(f.entered)
		var ended <-chan struct{}
		if f.cut != nil {
			ended = ctx.Done()
		}
		select {
		case <-f.hold:
		case <-ended:
			close(f.cut)
		}
	}
	return resp, err
}

// timerClock is a fake clock that announces every timer made on it. A delete makes one to
// bound its wait for a node-side stop (awaitNodeStop), once it has marked the track
// deleting and seen the stop in flight, so the announcement places the delete in that wait.
type timerClock struct {
	*testclock.FakeClock
	timers chan time.Duration
}

func newTimerClock() *timerClock {
	return &timerClock{FakeClock: testclock.NewFakeClock(time.Now()), timers: make(chan time.Duration, 64)}
}

func (c *timerClock) NewTimer(d time.Duration) clock.Timer {
	timer := c.FakeClock.NewTimer(d)
	c.timers <- d
	return timer
}

// awaitStopWait waits for the delete that answers on done to begin a timed wait for the
// node's stop, and returns how long that wait may last. A delete that returns instead
// fails the test; go test's timeout guards one that does neither.
func (c *timerClock) awaitStopWait(t *testing.T, done <-chan error) time.Duration {
	t.Helper()
	select {
	case d := <-c.timers:
		return d
	case err := <-done:
		t.Fatalf("DeletePod returned %v with the node's stop still in flight", err)
		return 0
	}
}

// stopOverlap is a provider over a firstStopHeldRuntime, with pod in the apiserver under
// a 60 s active deadline and not yet created on the node.
type stopOverlap struct {
	r   *runtimedRuntime
	f   *firstStopHeldRuntime
	clk *timerClock
	cs  *fake.Clientset
	pod *corev1.Pod
}

func newStopOverlap(t *testing.T, pod *corev1.Pod) *stopOverlap {
	t.Helper()
	deadline := int64(60)
	pod.Spec.ActiveDeadlineSeconds = &deadline
	f := newFirstStopHeldRuntime(newFakeRuntimeServer())
	r := newRuntimedWith(f, RuntimedConfig{
		NodeName: "n",
		NodeIP:   testNodeIP,
		Root:     t.TempDir(), PodLogsDir: t.TempDir(),
		Recorder: record.NewFakeRecorder(64),
		Network:  NewPodNetAdapter(newFakeIPAM(t, "100.64.0.0/24"), testNodeIP, nil),
	}, nil, nil)
	clk := newTimerClock()
	r.clk = clk
	cs := fake.NewClientset()
	r.client = cs
	if _, err := cs.CoreV1().Pods(pod.Namespace).Create(context.Background(), pod.DeepCopy(), metav1.CreateOptions{}); err != nil {
		t.Fatalf("apiserver create: %v", err)
	}
	// Last in, first out: a held stop is released before shutdown waits for it.
	t.Cleanup(r.shutdown)
	t.Cleanup(f.release)
	return &stopOverlap{r: r, f: f, clk: clk, cs: cs, pod: pod}
}

// passDeadline runs the tick that finds the pod past its deadline, and waits for the
// stop it starts to reach the runtime.
func (x *stopOverlap) passDeadline(t *testing.T) {
	t.Helper()
	x.clk.Step(20 * time.Minute)
	x.r.resync(context.Background())
	awaitClosed(t, x.f.entered, "the deadline stop to reach the runtime")
}

// startHeldCreate runs the pod's first create and returns once it is inside the runtime's
// CreatePod, as one still pulling its image is. land lets that call answer.
func (x *stopOverlap) startHeldCreate(t *testing.T) (created <-chan error, land func()) {
	t.Helper()
	land = x.f.holdCreate()
	t.Cleanup(land)
	done := make(chan error, 1)
	go func() { done <- x.r.CreatePod(context.Background(), x.pod.DeepCopy()) }()
	waitRestart(t, "the create to reach the runtime", func() bool { return x.f.createCount() == 1 })
	return done, land
}

// assertDeadlineFailed requires the pod to read Failed/DeadlineExceeded and to hold its
// address, which its DeletePod frees.
func (x *stopOverlap) assertDeadlineFailed(t *testing.T) {
	t.Helper()
	st, err := x.r.GetPodStatus(context.Background(), x.pod.Namespace, x.pod.Name)
	if err != nil {
		t.Fatalf("GetPodStatus: %v", err)
	}
	if st.Phase != corev1.PodFailed || st.Reason != reasonDeadlineExceeded {
		t.Errorf("status = %s/%s, want Failed/%s", st.Phase, st.Reason, reasonDeadlineExceeded)
	}
	if !addressHeld(x.r, string(x.pod.UID)) {
		t.Error("the failed pod's address was released before its DeletePod")
	}
}

// TestFirstCreateLandingBehindADeadlineStopIsDeleted: a first create still in the runtime
// when the deadline stop runs is not reached by it, as the runtime does not know the pod
// yet. The guest it then builds is deleted. Fails when the create is adopted, which leaves
// a guest running, probed and never evictable, under a Failed pod.
func TestFirstCreateLandingBehindADeadlineStopIsDeleted(t *testing.T) {
	for _, tc := range []struct {
		name     string
		inFlight bool // the create lands before the stop has returned
	}{
		{name: "after the stop succeeded"},
		{name: "while the stop is in flight", inFlight: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newStopOverlap(t, probePullPod("late-first-create"))
			id := string(x.pod.UID)
			created, land := x.startHeldCreate(t)
			x.passDeadline(t)
			if !tc.inFlight {
				x.f.release()
				waitDeadlineStops(x.r)
			}

			land()
			if err := awaitErr(t, created, "the create"); err != nil {
				t.Fatalf("CreatePod = %v, want nil: the pod is terminal, not failed to create", err)
			}
			waitRestart(t, "the compensating delete", func() bool { return len(x.f.deleteRecords()) == 2 })
			if x.f.hasCreated(id) {
				t.Error("the runtime still holds the guest the late create built")
			}
			if x.r.proberFor(id) != nil {
				t.Error("the late create started a prober for a pod being failed")
			}
			x.f.release()
			waitDeadlineStops(x.r)
			x.assertDeadlineFailed(t)
		})
	}
}

// nthDelete waits for the fake's n-th DeletePod and returns its grace and the deadline of its
// context, zero for none.
func (f *fakeRuntimeServer) nthDelete(t *testing.T, n int) (int64, time.Time) {
	t.Helper()
	waitRestart(t, fmt.Sprintf("runtime stop %d", n), func() bool { return f.deleteCount() >= n })
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.graces) != n {
		t.Fatalf("runtime stop graces = %v, want %d stops", f.graces, n)
	}
	return f.graces[n-1], f.stopEnds[n-1]
}

// assertStopBound requires end, the deadline of a stop's context, to be bound after a moment
// between since and now. A bound of 0 requires no deadline.
func assertStopBound(t *testing.T, end time.Time, bound time.Duration, since time.Time) {
	t.Helper()
	now := time.Now()
	switch {
	case bound == 0:
		if !end.IsZero() {
			t.Errorf("the stop's context ends in %v, want no bound", end.Sub(now))
		}
	case end.IsZero():
		t.Errorf("the stop's context has no deadline, want one %v after it began", bound)
	case end.Before(since.Add(bound)) || end.After(now.Add(bound)):
		t.Errorf("the stop's context ends %v after the test began the stop, want %v", end.Sub(since), bound)
	}
}

// TestCompensatingDeleteGrace: the delete of a guest whose create landed behind a node-side
// stop, a deadline's or an eviction's, is the only stop that reaches it, so it has a capped
// grace and a bound. Behind a delete it has the pod's own grace and no bound. Fails when a
// pod chooses how long it runs past its deadline because its create was slow, or when the
// cap reaches a delete.
func TestCompensatingDeleteGrace(t *testing.T) {
	ctx := context.Background()
	deadlineStop := func(t *testing.T, x *stopOverlap) {
		x.passDeadline(t)
		waitDeadlineStops(x.r)
	}
	ordinaryDelete := func(t *testing.T, x *stopOverlap) {
		if err := x.r.DeletePod(ctx, x.pod.DeepCopy()); err != nil {
			t.Fatalf("DeletePod: %v", err)
		}
	}
	eviction := func(t *testing.T, x *stopOverlap) {
		if err := x.r.evictPod(ctx, x.pod, evictionNotice{signal: signalCompressor, message: "evicted for the test"}); err != nil {
			t.Fatalf("evictPod: %v", err)
		}
	}
	for _, tc := range []struct {
		name      string
		podGrace  int64
		stop      func(*testing.T, *stopOverlap)
		want      int64
		wantBound time.Duration // 0: none
	}{
		{"behind a deadline stop, a larger pod grace is capped", 3600, deadlineStop, 30, 30*time.Second + deadlineStopSlack},
		{"behind a deadline stop, a smaller pod grace is kept", 7, deadlineStop, 7, 7*time.Second + deadlineStopSlack},
		{"behind an ordinary delete", 3600, ordinaryDelete, 3600, 0},
		{"behind an eviction", 3600, eviction, 30, 30*time.Second + deadlineStopSlack},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := pullPod("late-create-grace")
			pod.Spec.TerminationGracePeriodSeconds = &tc.podGrace
			x := newStopOverlap(t, pod)
			x.f.release() // no stop is held
			created, land := x.startHeldCreate(t)
			tc.stop(t, x)
			if n := x.f.deleteCount(); n != 1 {
				t.Fatalf("runtime stops before the create landed = %d, want 1", n)
			}

			since := time.Now()
			land()
			if err := awaitErr(t, created, "the create"); err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			grace, end := x.f.nthDelete(t, 2)
			if grace != tc.want {
				t.Errorf("compensating delete's grace = %d, want %d", grace, tc.want)
			}
			assertStopBound(t, end, tc.wantBound, since)
		})
	}

	t.Run("a parked pod's retry behind a deadline stop", func(t *testing.T) {
		pod := pullPod("late-retry-grace")
		deadline, podGrace := int64(60), int64(3600)
		pod.Spec.ActiveDeadlineSeconds, pod.Spec.TerminationGracePeriodSeconds = &deadline, &podGrace
		r, f, clk, release := parkedWithHeldRetry(t, pod)
		defer release()
		tr := r.trackByID(string(pod.UID))
		if tr == nil {
			t.Fatal("pod not tracked after CreatePod")
		}
		r.mu.Lock()
		tr.startTime = metav1.NewTime(clk.Now().Add(-20 * time.Minute))
		r.mu.Unlock()
		r.resync(ctx)
		waitDeadlineStops(r)
		stops := f.deleteCount()

		since := time.Now()
		release()
		grace, end := f.nthDelete(t, stops+1)
		if grace != 30 {
			t.Errorf("compensating delete's grace = %d, want 30", grace)
		}
		assertStopBound(t, end, 30*time.Second+deadlineStopSlack, since)
	})
}

// create runs the pod's create to completion and gives it a log tree.
func (x *stopOverlap) create(t *testing.T) *podTrack {
	t.Helper()
	if err := x.r.CreatePod(context.Background(), x.pod.DeepCopy()); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
	if err := os.MkdirAll(x.logs(), 0o755); err != nil {
		t.Fatal(err)
	}
	tr := x.r.trackByID(string(x.pod.UID))
	if tr == nil {
		t.Fatal("pod not tracked after CreatePod")
	}
	return tr
}

func (x *stopOverlap) logs() string {
	return podlogs.BuildPodLogsDirectory(x.r.logGC.PodLogsDir, x.pod.Namespace, x.pod.Name, string(x.pod.UID))
}

// assertHolds requires the pod to hold everything its teardown releases (want true), or
// none of it: its address, its log tree, its track and its apiserver object.
func (x *stopOverlap) assertHolds(t *testing.T, want bool, when string) {
	t.Helper()
	id := string(x.pod.UID)
	if got := addressHeld(x.r, id); got != want {
		t.Errorf("address held %s = %v, want %v", when, got, want)
	}
	if _, err := os.Stat(x.logs()); (err == nil) != want {
		t.Errorf("log tree %s: %v, want present %v", when, err, want)
	}
	if got := x.r.trackByID(id) != nil; got != want {
		t.Errorf("tracked %s = %v, want %v", when, got, want)
	}
	_, err := x.cs.CoreV1().Pods(x.pod.Namespace).Get(context.Background(), x.pod.Name, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("apiserver get %s: %v", when, err)
	}
	if (err == nil) != want {
		t.Errorf("Pod object %s: %v, want present %v", when, err, want)
	}
}

// TestDeleteWaitsForANodeSideStop: a delete that arrives while a deadline or eviction
// stop is still ending the pod's processes releases nothing until that stop returns. The
// runtime makes a second stop wait for the first; this fake answers it with success at once,
// so the wait seen here is the provider's own (awaitNodeStop). Fails when the delete takes
// that answer for proof that the processes are gone.
func TestDeleteWaitsForANodeSideStop(t *testing.T) {
	deadlineStop := func(t *testing.T, x *stopOverlap) { x.passDeadline(t) }
	evictionStop := func(t *testing.T, x *stopOverlap) {
		evicted := make(chan struct{})
		go func() {
			defer close(evicted)
			if err := x.r.evictPod(context.Background(), x.pod, evictionNotice{signal: signalCompressor, message: "evicted for the test"}); err != nil {
				t.Errorf("evictPod: %v", err)
			}
		}()
		t.Cleanup(func() {
			x.f.release()
			awaitClosed(t, evicted, "the eviction to return")
		})
		awaitClosed(t, x.f.entered, "the eviction stop to reach the runtime")
	}
	for _, tc := range []struct {
		name string
		stop func(*testing.T, *stopOverlap)
	}{
		{"behind a deadline stop", deadlineStop},
		{"behind an eviction stop", evictionStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newStopOverlap(t, pullPod("teardown-behind-stop"))
			x.create(t)
			tc.stop(t, x)

			done := make(chan error, 1)
			go func() { done <- x.r.DeletePod(context.Background(), x.pod) }()
			x.clk.awaitStopWait(t, done)
			x.assertHolds(t, true, "while the stop is in flight")

			x.f.release()
			if err := awaitErr(t, done, "the delete"); err != nil {
				t.Fatalf("DeletePod after the stop: %v", err)
			}
			waitDeadlineStops(x.r)
			x.assertHolds(t, false, "after the stop")
		})
	}
}

// TestDeleteGivesUpOnANodeSideStopWithItsContext: a delete whose context ends while it
// waits returns an error, which Virtual Kubelet retries, and releases nothing; the retry
// finishes the teardown once the stop is over.
func TestDeleteGivesUpOnANodeSideStopWithItsContext(t *testing.T) {
	x := newStopOverlap(t, pullPod("delete-gives-up"))
	x.create(t)
	x.passDeadline(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- x.r.DeletePod(ctx, x.pod) }()
	x.clk.awaitStopWait(t, done)
	cancel()
	if err := awaitErr(t, done, "the delete"); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeletePod = %v, want %v", err, context.Canceled)
	}
	x.assertHolds(t, true, "after the delete gave up")

	x.f.release()
	waitDeadlineStops(x.r)
	if err := x.r.DeletePod(context.Background(), x.pod); err != nil {
		t.Fatalf("the retried DeletePod: %v", err)
	}
	x.assertHolds(t, false, "after the retry")
}

// TestDeleteBehindAFailedNodeSideStopUsesThePodsGrace: when the stop a delete waited for
// fails, the pod is still running, so the delete stops it itself with the pod's own grace,
// not the floor it sends for a pod already stopped.
func TestDeleteBehindAFailedNodeSideStopUsesThePodsGrace(t *testing.T) {
	x := newStopOverlap(t, pullPod("delete-behind-failed-stop"))
	x.create(t)
	x.f.pushDeleteErr(status.Error(codes.Unavailable, "runtime unavailable"))
	x.passDeadline(t)

	done := make(chan error, 1)
	go func() { done <- x.r.DeletePod(context.Background(), x.pod) }()
	x.clk.awaitStopWait(t, done)
	x.f.release()
	if err := awaitErr(t, done, "the delete"); err != nil {
		t.Fatalf("DeletePod: %v", err)
	}
	x.f.mu.Lock()
	graces := append([]int64(nil), x.f.graces...)
	x.f.mu.Unlock()
	if want := floorGrace(graceSeconds(x.pod)); len(graces) != 2 || graces[1] != want {
		t.Errorf("stop graces = %v, want the failed stop and then one of %d s", graces, want)
	}
	x.assertHolds(t, false, "after the delete")
}

// TestFailedCreateBehindADeadlineStopKeepsFailed: a create the runtime does not carry out,
// whatever it answers, reports nothing once the deadline has failed the pod. Fails when
// CreatePod returns an error, on which Virtual Kubelet writes Pending over Failed, when the
// track that carries Failed is dropped, so its next sync creates the pod again, or when the
// pod is parked.
func TestFailedCreateBehindADeadlineStopKeepsFailed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(f *fakeRuntimeServer)
	}{
		{"a pod-level refusal", func(f *fakeRuntimeServer) { f.pushCreate(podLevelRefusal()) }},
		{"an image refusal", func(f *fakeRuntimeServer) { f.pushCreate(imageRefusal()) }},
		{"an RPC error", func(f *fakeRuntimeServer) { f.pushCreateErr(errors.New("the pod's directory is being removed")) }},
		{"a parkable RPC refusal", func(f *fakeRuntimeServer) {
			f.pushCreateErr(fmt.Errorf("create pod x: %w", runtimed.ErrPodGroupStillAlive))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			x := newStopOverlap(t, pullPod("failed-create-behind-stop"))
			x.f.release()
			tc.answer(x.f.fakeRuntimeServer)
			created, land := x.startHeldCreate(t)
			x.passDeadline(t)
			waitDeadlineStops(x.r)
			tr := x.r.trackByID(string(x.pod.UID))

			land()
			if err := awaitErr(t, created, "the create"); err != nil {
				t.Errorf("CreatePod = %v, want nil: Virtual Kubelet writes Pending on an error", err)
			}
			if got := x.r.trackByID(string(x.pod.UID)); got == nil || got != tr {
				t.Fatalf("track = %p, want %p kept: it carries the Failed status", got, tr)
			}
			if tr.parkedFailure() != nil {
				t.Error("a pod already Failed was parked for a retry")
			}
			if err := syncUnchangedPod(ctx, x.r, x.pod); err != nil {
				t.Errorf("the next sync: %v", err)
			}
			if n := x.f.createCount(); n != 1 {
				t.Errorf("CreatePod RPCs = %d, want 1: the failed pod was created again", n)
			}
			x.assertDeadlineFailed(t)
			live, err := x.cs.CoreV1().Pods(x.pod.Namespace).Get(ctx, x.pod.Name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("apiserver get: %v", err)
			}
			if live.Status.Phase != corev1.PodFailed || live.Status.Reason != reasonDeadlineExceeded {
				t.Errorf("apiserver status = %s/%s, want Failed/%s", live.Status.Phase, live.Status.Reason, reasonDeadlineExceeded)
			}
		})
	}
}

// TestRejectedCreateLeavesATerminalTrack: neither place that forgets a refused create
// drops a track the deadline has failed, frees what the pod holds, or publishes another
// status for it.
func TestRejectedCreateLeavesATerminalTrack(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reject func(x *stopOverlap, tr *podTrack)
	}{
		{"a refused create", func(x *stopOverlap, tr *podTrack) { x.r.untrackRejectedCreate(x.pod, tr) }},
		{"a claim worker's failed create", func(x *stopOverlap, tr *podTrack) {
			x.r.reportHeldCreateFailure(x.pod, tr, errors.New("no address"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newStopOverlap(t, pullPod("rejected-after-stop"))
			x.f.release()
			tr := x.create(t)
			x.passDeadline(t)
			waitDeadlineStops(x.r)
			var published atomic.Int32
			x.r.mu.Lock()
			x.r.notify = func(p *corev1.Pod) {
				if p.Status.Phase != corev1.PodFailed || p.Status.Reason != reasonDeadlineExceeded {
					published.Add(1)
				}
			}
			x.r.mu.Unlock()

			tc.reject(x, tr)
			if n := published.Load(); n != 0 {
				t.Errorf("statuses published over Failed/%s = %d, want 0", reasonDeadlineExceeded, n)
			}
			x.assertHolds(t, true, "after the refusal")
			x.assertDeadlineFailed(t)
		})
	}
}

// TestOrphanReaperSkipsAPodTheNodeIsStopping: the reaper, one loop for every orphan of the
// node, returns from a pod whose deadline stop is still in flight with nothing released,
// and a later tick reaps it. Fails when it waits for the stop, or tears the pod down.
func TestOrphanReaperSkipsAPodTheNodeIsStopping(t *testing.T) {
	x := newStopOverlap(t, pullPod("orphan-being-stopped"))
	tr := x.create(t)
	x.passDeadline(t)

	reaped := make(chan struct{})
	go func() {
		defer close(reaped)
		x.r.reapOrphan(context.Background(), x.pod, tr)
	}()
	awaitClosed(t, reaped, "the reaper to skip a pod being stopped")
	x.assertHolds(t, true, "after the skipped reap")
	if n := x.f.deleteCount(); n != 1 {
		t.Errorf("runtime stops = %d, want 1, the deadline's", n)
	}

	x.f.release()
	waitDeadlineStops(x.r)
	x.r.reapOrphan(context.Background(), x.pod, tr)
	x.assertHolds(t, false, "after the next tick's reap")
}

// TestGraceDurationDoesNotWrap: a grace too long for a time.Duration is clamped, with room
// for the slack a stop's bound adds, and every shorter one is exact.
func TestGraceDurationDoesNotWrap(t *testing.T) {
	const firstToWrap = int64(math.MaxInt64/time.Second) + 1
	clamped := time.Duration(maxGraceSeconds) * time.Second
	for _, tc := range []struct {
		name    string
		seconds int64
		want    time.Duration
	}{
		{"the default", defaultGraceSeconds, 30 * time.Second},
		{"the longest exact grace", maxGraceSeconds, clamped},
		{"one second longer", maxGraceSeconds + 1, clamped},
		{"the first grace that would wrap", firstToWrap, clamped},
		{"the largest the API accepts", math.MaxInt64, clamped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := graceDuration(tc.seconds)
			if got != tc.want {
				t.Errorf("graceDuration(%d) = %v, want %v", tc.seconds, got, tc.want)
			}
			if got+deadlineStopSlack < got {
				t.Errorf("graceDuration(%d) plus the slack wraps", tc.seconds)
			}
		})
	}
}

// TestDeadlineStopGraceIsCapped: a deadline stop sends the runtime the pod's own grace, but
// never more than 30 s, and its context ends deadlineStopSlack later. A delete's grace and
// an eviction's immediate kill are not touched by that cap. Fails when a pod chooses how
// long it runs past its deadline, or when the cap reaches another stop.
func TestDeadlineStopGraceIsCapped(t *testing.T) {
	ctx := context.Background()
	deadlineStop := func(t *testing.T, x *stopOverlap) {
		x.passDeadline(t)
		waitDeadlineStops(x.r)
	}
	ordinaryDelete := func(t *testing.T, x *stopOverlap) {
		if err := x.r.DeletePod(ctx, x.pod); err != nil {
			t.Fatalf("DeletePod: %v", err)
		}
	}
	eviction := func(t *testing.T, x *stopOverlap) {
		if err := x.r.evictPod(ctx, x.pod, evictionNotice{signal: signalCompressor, message: "evicted for the test"}); err != nil {
			t.Fatalf("evictPod: %v", err)
		}
	}
	for _, tc := range []struct {
		name     string
		podGrace *int64
		stop     func(*testing.T, *stopOverlap)
		want     int64
	}{
		{"a deadline stop with a larger pod grace uses the cap", ptr(int64(3600)), deadlineStop, 30},
		{"a deadline stop with the largest grace the API accepts uses the cap", ptr(int64(math.MaxInt64)), deadlineStop, 30},
		{"a deadline stop one second over the cap uses the cap", ptr(int64(31)), deadlineStop, 30},
		{"a deadline stop with a smaller pod grace uses the pod's", ptr(int64(7)), deadlineStop, 7},
		{"a deadline stop with grace 0 uses the floor", ptr(int64(0)), deadlineStop, 2},
		{"a deadline stop with no pod grace uses the default", nil, deadlineStop, 30},
		{"an ordinary delete is not capped", ptr(int64(3600)), ordinaryDelete, 3600},
		{"an eviction is not capped", ptr(int64(3600)), eviction, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := pullPod("stop-grace-cap")
			pod.Spec.TerminationGracePeriodSeconds = tc.podGrace
			x := newStopOverlap(t, pod)
			x.f.release() // no stop is held
			x.create(t)

			tc.stop(t, x)

			x.f.mu.Lock()
			graces := append([]int64(nil), x.f.graces...)
			x.f.mu.Unlock()
			if len(graces) != 1 || graces[0] != tc.want {
				t.Errorf("runtime stop graces = %v, want [%d]", graces, tc.want)
			}
		})
	}

	t.Run("the stop's bound follows the cap", func(t *testing.T) {
		pod := pullPod("stop-bound-cap")
		pod.Spec.TerminationGracePeriodSeconds = ptr(int64(3600))
		if got, want := deadlineStopBound(pod), 30*time.Second+deadlineStopSlack; got != want {
			t.Errorf("deadlineStopBound = %v, want %v", got, want)
		}

		// The stop itself has that bound: its context is what ends it.
		x := newStopOverlap(t, pod)
		x.f.release()
		x.create(t)
		since := time.Now()
		x.passDeadline(t)
		waitDeadlineStops(x.r)
		_, end := x.f.nthDelete(t, 1)
		assertStopBound(t, end, 30*time.Second+deadlineStopSlack, since)
	})
}

// TestDeleteCutsADeadlineStopToItsOwnGrace: a delete with a shorter grace than the deadline
// stop in flight, or of a pod the apiserver no longer holds, ends that stop when its own
// grace is over, and one with the pod's grace leaves it alone. Fails when the delete waits
// out the pod's grace, or cuts a stop the delete leaves time for.
func TestDeleteCutsADeadlineStopToItsOwnGrace(t *testing.T) {
	const wraps = int64(math.MaxInt64/time.Second) + 1
	seconds := func(s int64) *int64 { return &s }
	for _, tc := range []struct {
		name     string
		podGrace int64
		// deleteGrace is the grace the apiserver stamped on the delete; nil is a pod it
		// no longer holds.
		deleteGrace *int64
		cutAfter    time.Duration // 0: the stop is not cut
	}{
		{"a shorter grace", 3600, seconds(5), 5 * time.Second},
		{"a grace under the floor", 3600, seconds(1), 2 * time.Second},
		{"a forced delete", 3600, nil, 2 * time.Second},
		{"the pod's own grace", 3600, seconds(3600), 0},
		{"a grace too long for a duration", wraps, seconds(wraps), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := pullPod("delete-cuts-stop")
			pod.Spec.TerminationGracePeriodSeconds = &tc.podGrace
			x := newStopOverlap(t, pod)
			x.f.cut = make(chan struct{})
			x.create(t)
			x.passDeadline(t)

			deleted := x.pod.DeepCopy()
			if tc.deleteGrace != nil {
				now := metav1.NewTime(x.clk.Now())
				deleted.DeletionTimestamp, deleted.DeletionGracePeriodSeconds = &now, tc.deleteGrace
			}
			done := make(chan error, 1)
			go func() { done <- x.r.DeletePod(context.Background(), deleted) }()
			before, wait := tc.cutAfter-time.Second, tc.cutAfter
			if tc.cutAfter == 0 {
				before, wait = time.Minute, graceDuration(*tc.deleteGrace)
			}
			if got := x.clk.awaitStopWait(t, done); got != wait {
				t.Fatalf("the delete waits %v before it cuts the stop, want %v", got, wait)
			}
			x.clk.Step(before)
			// Step fires every timer that is due before it returns, and a cut ends the
			// stop's context at once, so neither check needs to wait.
			if !x.clk.HasWaiters() {
				t.Fatalf("the delete's wait was over within %v", before)
			}
			if err := x.f.heldCtx.Err(); err != nil {
				t.Fatalf("the stop was cut within %v of the delete: %v", before, err)
			}
			x.assertHolds(t, true, "while the stop is in flight")

			if tc.cutAfter == 0 {
				x.f.release()
			} else {
				x.clk.Step(time.Second)
				awaitClosed(t, x.f.cut, "the delete to cut the stop")
			}
			if err := awaitErr(t, done, "the delete"); err != nil {
				t.Fatalf("DeletePod: %v", err)
			}
			waitDeadlineStops(x.r)
			if tc.cutAfter == 0 {
				select {
				case <-x.f.cut:
					t.Error("the stop was cut, though the delete left it time")
				default:
				}
			}
			x.assertHolds(t, false, "after the delete")
		})
	}
}

// TestDeleteGivesUpOnAStopThatOutlastsItsCut: a stop that does not end even when it is cut
// holds a delete for deadlineStopSlack more, and no longer. The delete then fails with
// nothing released. Fails when the wait has no end of its own.
func TestDeleteGivesUpOnAStopThatOutlastsItsCut(t *testing.T) {
	x := newStopOverlap(t, pullPod("delete-outlasted"))
	x.create(t)
	x.passDeadline(t)

	done := make(chan error, 1)
	go func() { done <- x.r.DeletePod(context.Background(), x.pod) }()
	x.clk.awaitStopWait(t, done) // its grace
	x.clk.Step(graceDuration(deleteStopGrace(x.pod)))
	x.clk.awaitStopWait(t, done) // the slack
	x.clk.Step(deadlineStopSlack)
	if err := awaitErr(t, done, "the delete"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DeletePod = %v, want %v", err, context.DeadlineExceeded)
	}
	x.assertHolds(t, true, "after the delete gave up")
}

// gatedStopRuntime holds an eviction's stop (grace 0) and any other apart, each until its
// own gate is closed. Both forget the pod as they begin.
type gatedStopRuntime struct {
	*firstStopHeldRuntime
	deleteEntered, deleteGate     chan struct{}
	evictionEntered, evictionGate chan struct{}
}

func (g *gatedStopRuntime) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	resp, err := g.fakeRuntimeServer.DeletePod(ctx, req)
	entered, gate := g.deleteEntered, g.deleteGate
	if req.GetGracePeriodSeconds() == 0 {
		entered, gate = g.evictionEntered, g.evictionGate
	}
	close(entered)
	<-gate
	return resp, err
}

// TestDeleteWaitsForAnEvictionThatOvertakesIt: an eviction that begins once the delete is
// already in its own runtime stop is waited for before anything is released, though that
// stop has succeeded. Fails when teardownPod releases on its own stop's answer.
func TestDeleteWaitsForAnEvictionThatOvertakesIt(t *testing.T) {
	x := newStopOverlap(t, pullPod("eviction-overtakes"))
	g := &gatedStopRuntime{
		firstStopHeldRuntime: x.f,
		deleteEntered:        make(chan struct{}), deleteGate: make(chan struct{}),
		evictionEntered: make(chan struct{}), evictionGate: make(chan struct{}),
	}
	x.r.rt = g
	releaseDelete := sync.OnceFunc(func() { close(g.deleteGate) })
	releaseEviction := sync.OnceFunc(func() { close(g.evictionGate) })
	defer releaseEviction()
	defer releaseDelete()
	x.create(t)

	done := make(chan error, 1)
	go func() { done <- x.r.DeletePod(context.Background(), x.pod) }()
	awaitClosed(t, g.deleteEntered, "the delete to reach the runtime")
	evicted := make(chan error, 1)
	go func() {
		evicted <- x.r.evictPod(context.Background(), x.pod, evictionNotice{signal: signalCompressor, message: "evicted for the test"})
	}()
	awaitClosed(t, g.evictionEntered, "the eviction to reach the runtime")

	releaseDelete()
	x.clk.awaitStopWait(t, done)
	x.assertHolds(t, true, "while the eviction's stop is in flight")

	releaseEviction()
	if err := awaitErr(t, evicted, "the eviction"); err != nil {
		t.Errorf("evictPod: %v", err)
	}
	if err := awaitErr(t, done, "the delete"); err != nil {
		t.Fatalf("DeletePod: %v", err)
	}
	x.assertHolds(t, false, "after both stops")
}

// lockedLog is a log buffer a test reads while the provider's goroutines write it.
type lockedLog struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// line returns the first line logged that contains want, or "".
func (l *lockedLog) line(want string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(s, want) {
			return s
		}
	}
	return ""
}

// TestLateCreateLogsWhatItLandedBehind: the log of a compensated create names the stop that
// caused it, not a delete that never happened.
func TestLateCreateLogsWhatItLandedBehind(t *testing.T) {
	stopped := func(mark func(*podTrack, *corev1.PodStatus) bool, finish bool) func(*podTrack) {
		return func(tr *podTrack) {
			mark(tr, &corev1.PodStatus{Phase: corev1.PodPending})
			if finish {
				tr.finishStopping(&corev1.PodStatus{Phase: corev1.PodFailed})
			}
		}
	}
	for _, tc := range []struct {
		name    string
		arrange func(*podTrack) // nil: the delete is on a replacement of the track
		want    string
	}{
		{"a delete", (*podTrack).markDeleting, causePodDeleted},
		{"a delete on another track", nil, causePodDeleted},
		{"a deadline stop in flight", stopped((*podTrack).markStopping, false), causeDeadlineStop},
		{"a deadline stop that succeeded", stopped((*podTrack).markStopping, true), causeDeadlineStop},
		{"an eviction in flight", stopped((*podTrack).markEvictionStopping, false), causeEvictionStop},
		{"an eviction that succeeded", stopped((*podTrack).markEvictionStopping, true), causeEvictionStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newStopOverlap(t, pullPod("late-create-cause"))
			x.f.release()
			logs := &lockedLog{}
			x.r.log = slog.New(slog.NewTextHandler(logs, nil))
			tr := &podTrack{pod: x.pod}
			id := string(x.pod.UID)
			if tc.arrange != nil {
				tc.arrange(tr)
			} else {
				live := &podTrack{pod: x.pod}
				live.markDeleting()
				x.r.mu.Lock()
				x.r.track[id] = live
				x.r.mu.Unlock()
			}

			x.r.compensateLateCreate(x.pod, x.r.createBehindDelete(id, tr))
			waitRestart(t, "the compensating delete", func() bool { return x.f.deleteCount() == 1 })
			line := logs.line("create landed behind")
			if !strings.Contains(line, `cause="`+tc.want+`"`) {
				t.Errorf("log = %q, want cause %q", line, tc.want)
			}
		})
	}
}

// TestFailedCreateBehindAStopIsLoggedAtWarn: CreatePod answers nil for such a create, so the
// log is the only record of the runtime's error.
func TestFailedCreateBehindAStopIsLoggedAtWarn(t *testing.T) {
	x := newStopOverlap(t, pullPod("failed-create-logged"))
	x.f.release()
	logs := &lockedLog{}
	x.r.log = slog.New(slog.NewTextHandler(logs, nil))
	x.f.pushCreateErr(errors.New("the disk is full"))
	created, land := x.startHeldCreate(t)
	x.passDeadline(t)
	waitDeadlineStops(x.r)
	land()
	if err := awaitErr(t, created, "the create"); err != nil {
		t.Fatalf("CreatePod = %v, want nil", err)
	}
	if line := logs.line("the disk is full"); !strings.Contains(line, "level=WARN") {
		t.Errorf("log of the create's error = %q, want level=WARN", line)
	}
}
