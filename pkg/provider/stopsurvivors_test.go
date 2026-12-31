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
	"strings"
	"sync"
	"testing"
	"time"

	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/record"
	testclock "k8s.io/utils/clock/testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// stopReplyRuntime answers the first DeletePod with first and every later one with
// success, as a runtime that has forgotten the pod does. The pod is forgotten by the
// first call too, unless that call fails with keep set.
type stopReplyRuntime struct {
	*fakeRuntimeServer
	first    *runtimev1.DeletePodResponse
	firstErr error
	keep     bool
	// during, when set, runs inside the first call, once the pod is forgotten and before
	// the reply: where runtimed publishes its DELETED event. Set before the call.
	during func()
	// secondAnswered, when set, is closed as the second call answers.
	secondAnswered chan struct{}

	mu    sync.Mutex
	calls int
}

func (s *stopReplyRuntime) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	s.mu.Lock()
	s.calls++
	first, second := s.calls == 1, s.calls == 2
	s.mu.Unlock()
	if first && s.keep {
		return s.first, s.firstErr
	}
	resp, err := s.fakeRuntimeServer.DeletePod(ctx, req)
	if first {
		if s.during != nil {
			s.during()
		}
		return s.first, s.firstErr
	}
	if second && s.secondAnswered != nil {
		close(s.secondAnswered)
	}
	return resp, err
}

func (s *stopReplyRuntime) stopCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// survivorDetail is what a runtime could say of survivors. None of it may be published.
const survivorDetail = "pid 4242 of uid 47011 under /node/private/pods: operation not permitted"

// survivorsReply is runtimed's reply to a stop that left something running.
func survivorsReply() *runtimev1.DeletePodResponse {
	return &runtimev1.DeletePodResponse{
		Error:         &rpcstatus.Status{Code: int32(codes.Internal), Message: survivorDetail},
		FailureReason: runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS,
	}
}

// deletedEvent is what runtimed publishes as a stop of pod id ends, before it answers.
func deletedEvent(id string) *runtimev1.PodStatusEvent {
	return &runtimev1.PodStatusEvent{
		Type: runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_DELETED,
		Status: &runtimev1.PodStatus{
			PodId: id,
			Phase: runtimev1.PodPhase_POD_PHASE_SUCCEEDED,
			ContainerStatuses: []*runtimev1.ContainerStatus{{
				Name:  "c0",
				State: &runtimev1.ContainerState{Terminated: &runtimev1.ContainerStateTerminated{ExitCode: 143, Reason: "Error"}},
			}},
		},
	}
}

// hasRunningContainer is Virtual Kubelet's running: a pod being deleted whose status fails
// it is removed from the apiserver at once.
func hasRunningContainer(st corev1.PodStatus) bool {
	for _, cs := range st.ContainerStatuses {
		if cs.State.Terminated == nil && cs.State.Waiting == nil {
			return true
		}
	}
	return false
}

// stopReplyFixture is one pod running on a provider over a stopReplyRuntime, with an
// address and an apiserver object.
type stopReplyFixture struct {
	r   *runtimedRuntime
	rt  *stopReplyRuntime
	tr  *podTrack
	pod *corev1.Pod
	rec *record.FakeRecorder
	cs  *fake.Clientset
}

// assertKept requires the pod to hold what its teardown releases (want true), or none of
// it: its address, its track and its apiserver object.
func (x *stopReplyFixture) assertKept(t *testing.T, want bool) {
	t.Helper()
	id := string(x.pod.UID)
	if got := addressHeld(x.r, id); got != want {
		t.Errorf("address held = %v, want %v", got, want)
	}
	if got := x.r.trackByID(id) != nil; got != want {
		t.Errorf("tracked = %v, want %v", got, want)
	}
	_, err := x.cs.CoreV1().Pods(x.pod.Namespace).Get(context.Background(), x.pod.Name, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("apiserver get: %v", err)
	}
	if got := err == nil; got != want {
		t.Errorf("Pod object present = %v, want %v", got, want)
	}
}

// assertSurvivorStatus requires the pod to read Running with the fixed sentence.
func (x *stopReplyFixture) assertSurvivorStatus(t *testing.T) {
	t.Helper()
	st, err := x.r.GetPodStatus(context.Background(), x.pod.Namespace, x.pod.Name)
	if err != nil {
		t.Fatalf("GetPodStatus: %v", err)
	}
	if st.Phase != corev1.PodRunning || st.Message != msgStopSurvivorsOnNode {
		t.Errorf("status = %s %q, want Running %q", st.Phase, st.Message, msgStopSurvivorsOnNode)
	}
	if !hasRunningContainer(*st) {
		t.Errorf("container statuses = %+v, want one running", st.ContainerStatuses)
	}
}

func newStopReplyFixture(t *testing.T, rt *stopReplyRuntime) *stopReplyFixture {
	t.Helper()
	x := &stopReplyFixture{rt: rt, rec: record.NewFakeRecorder(64), pod: pullPod("stopped")}
	deadline := int64(60)
	x.pod.Spec.ActiveDeadlineSeconds = &deadline
	x.r = newRuntimedWith(rt, RuntimedConfig{
		NodeName: "n",
		NodeIP:   testNodeIP,
		Root:     t.TempDir(), PodLogsDir: t.TempDir(),
		Recorder: x.rec,
		Network:  NewPodNetAdapter(newFakeIPAM(t, "100.64.0.0/24"), testNodeIP, nil),
	}, nil, nil)
	x.cs = fake.NewClientset()
	x.r.client = x.cs
	if _, err := x.cs.CoreV1().Pods(x.pod.Namespace).Create(context.Background(), x.pod.DeepCopy(), metav1.CreateOptions{}); err != nil {
		t.Fatalf("apiserver create: %v", err)
	}
	clk := testclock.NewFakeClock(time.Unix(10000, 0))
	x.r.clk = clk
	t.Cleanup(x.r.shutdown)
	// CreatePod publishes the created status from a goroutine of its own. Wait for it:
	// one still being built as a test stops the pod can take on the restart the stop's
	// exits schedule, and be published as a second stopped status.
	created := make(chan struct{})
	publishedOnce := sync.OnceFunc(func() { close(created) })
	x.r.mu.Lock()
	x.r.notify = func(*corev1.Pod) { publishedOnce() }
	x.r.mu.Unlock()
	if err := x.r.CreatePod(context.Background(), x.pod.DeepCopy()); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
	awaitClosed(t, created, "the created status to be published")
	x.r.mu.Lock()
	x.r.notify = nil
	x.r.mu.Unlock()
	if x.tr = x.r.trackByID(string(x.pod.UID)); x.tr == nil {
		t.Fatal("pod not tracked after CreatePod")
	}
	// Past the deadline on the fake clock, whatever the create stamped.
	x.r.mu.Lock()
	x.tr.startTime = metav1.NewTime(clk.Now().Add(-20 * time.Minute))
	x.r.mu.Unlock()
	return x
}

// TestStopReplyWithSurvivorsIsNotTreatedAsStopped: the runtime answers a stop that left
// something of the pod running with a nil gRPC error and an error in the reply, and has
// forgotten the pod by then, so that a second stop succeeds. Every place that stops a pod
// reads the first reply, asks for no second one, and reports the pod with a fixed
// sentence.
//
// Fails-before: the reply was dropped, so each site took it for a stop.
func TestStopReplyWithSurvivorsIsNotTreatedAsStopped(t *testing.T) {
	ctx := context.Background()
	refused := func(reason runtimev1.FailureReason, code codes.Code) *runtimev1.DeletePodResponse {
		return &runtimev1.DeletePodResponse{
			Error:         &rpcstatus.Status{Code: int32(code), Message: survivorDetail},
			FailureReason: reason,
		}
	}

	type outcome int
	const (
		stopped   outcome = iota // the stop succeeded
		survivors                // something may still run: not stopped, and not retried
		failed                   // the stop failed: retried
	)
	replies := []struct {
		name string
		resp *runtimev1.DeletePodResponse
		err  error
		want outcome
	}{
		{name: "survivors", resp: survivorsReply(), want: survivors},
		{name: "internal, from an older runtime", resp: refused(runtimev1.FailureReason_FAILURE_REASON_INTERNAL, codes.Internal), want: survivors},
		{name: "no error", resp: &runtimev1.DeletePodResponse{}, want: stopped},
		{name: "another error in the reply", resp: refused(runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, codes.Unavailable), want: failed},
		{name: "gRPC error", err: status.Error(codes.Unavailable, survivorDetail), want: failed},
	}

	sites := []struct {
		name string
		// stop runs the site once and returns the error it hands its caller, if any.
		stop func(x *stopReplyFixture) error
		// done reports that the site took the pod for stopped.
		done func(x *stopReplyFixture) bool
		// published says the returned error reaches the pod's owner.
		published bool
	}{
		{
			name: "delete",
			stop: func(x *stopReplyFixture) error {
				pod := x.pod.DeepCopy()
				pod.Status.Phase = corev1.PodRunning // as the apiserver holds it
				return x.r.DeletePod(ctx, pod)
			},
			done:      func(x *stopReplyFixture) bool { return x.r.trackByID(string(x.pod.UID)) == nil },
			published: true,
		},
		{
			name: "eviction",
			stop: func(x *stopReplyFixture) error {
				return x.r.evictPod(ctx, x.pod.DeepCopy(), evictionNotice{signal: signalCompressor, message: "evicted for the test"})
			},
			done: func(x *stopReplyFixture) bool { return x.tr.evictedStatus() != nil },
		},
		{
			name: "active deadline",
			stop: func(x *stopReplyFixture) error {
				x.r.enforceActiveDeadlines(ctx)
				waitDeadlineStops(x.r)
				return nil
			},
			done: func(x *stopReplyFixture) bool { return x.tr.evictedStatus() != nil },
		},
	}

	assertPrivate := func(t *testing.T, texts ...string) {
		t.Helper()
		for _, text := range texts {
			for _, private := range []string{"/node/private", "47011", "4242", "not permitted"} {
				if strings.Contains(text, private) {
					t.Errorf("published %q, which carries %q", text, private)
				}
			}
		}
	}

	for _, site := range sites {
		for _, reply := range replies {
			t.Run(site.name+"/"+reply.name, func(t *testing.T) {
				x := newStopReplyFixture(t, &stopReplyRuntime{
					fakeRuntimeServer: newFakeRuntimeServer(),
					first:             reply.resp, firstErr: reply.err, keep: reply.want == failed,
				})
				id := string(x.pod.UID)
				err := site.stop(x)
				if n := x.rt.stopCalls(); n != 1 {
					t.Fatalf("runtime stops = %d, want 1", n)
				}
				if got, want := site.done(x), reply.want == stopped; got != want {
					t.Fatalf("taken for stopped = %v, want %v", got, want)
				}
				if reply.want == stopped {
					if err != nil {
						t.Errorf("the stop returned %v, want nil", err)
					}
					return
				}
				if site.published {
					want := msgDeleteFailedOnNode
					if reply.want == survivors {
						want = msgStopSurvivorsOnNode
					}
					if err == nil || !strings.HasSuffix(err.Error(), want) {
						t.Fatalf("the stop returned %v, want the sentence %q", err, want)
					}
					assertPrivate(t, err.Error())
				}

				if reply.want == failed {
					// Unchanged: the next attempt asks the runtime again and succeeds.
					if err := site.stop(x); err != nil {
						t.Errorf("the second stop returned %v, want nil", err)
					}
					if n := x.rt.stopCalls(); n != 2 {
						t.Errorf("runtime stops after the retry = %d, want 2", n)
					}
					if !site.done(x) {
						t.Error("the retry did not stop the pod")
					}
					assertPrivate(t, recordedEvents(x.rec.Events)...)
					return
				}

				// Every site leaves it at the first reply, whichever one read it.
				for _, again := range sites {
					err := again.stop(x)
					if again.published && (err == nil || !strings.HasSuffix(err.Error(), msgStopSurvivorsOnNode)) {
						t.Errorf("a later %s returned %v, want the sentence %q", again.name, err, msgStopSurvivorsOnNode)
					}
				}
				if n := x.rt.stopCalls(); n != 1 {
					t.Errorf("runtime stops after the retries = %d, want still 1", n)
				}
				x.r.reapOrphan(ctx, x.pod.DeepCopy(), x.tr)
				if n := x.rt.stopCalls(); n != 1 {
					t.Errorf("runtime stops after the orphan reaper = %d, want still 1", n)
				}
				if cands := x.r.evictionCandidates(ctx); len(cands) != 0 {
					t.Errorf("eviction candidates = %d, want none: another stop frees nothing", len(cands))
				}
				if x.r.trackByID(id) != x.tr {
					t.Error("the pod's track is not the one it had")
				}
				x.assertKept(t, true)
				// The runtime's late account of the stop says the pod succeeded.
				var emitted []corev1.PodStatus
				x.r.mu.Lock()
				x.r.notify = func(p *corev1.Pod) { emitted = append(emitted, p.Status) }
				x.r.mu.Unlock()
				x.r.handleEvent(deletedEvent(id))
				if len(emitted) != 0 {
					t.Errorf("a late DELETED event published %+v, want nothing", emitted)
				}
				x.assertSurvivorStatus(t)
				events := recordedEvents(x.rec.Events)
				if n := countEvents(events, "Warning "+reasonPodStopIncomplete+" "+msgStopSurvivorsOnNode); n != 1 {
					t.Errorf("%s Events = %d, want 1 in %q", reasonPodStopIncomplete, n, events)
				}
				assertPrivate(t, events...)
			})
		}
	}

	// The delete of what a late create built has no caller to answer: its loop ends.
	for _, tc := range []struct {
		name  string
		reply int // index in replies
		// joined says another late create joined the loop during the first delete, which
		// is owed a delete of its own.
		joined    bool
		wantCalls int
		wantHeld  bool
	}{
		{name: "survivors", reply: 0, wantCalls: 1, wantHeld: true},
		{name: "survivors, with a second late create", reply: 0, joined: true, wantCalls: 2, wantHeld: true},
		{name: "internal, from an older runtime", reply: 1, wantCalls: 1, wantHeld: true},
		{name: "no error", reply: 2, wantCalls: 1},
		// The provider is shut down first, which ends the back-off of a failed delete.
		{name: "gRPC error", reply: 4, wantCalls: 1},
	} {
		t.Run("late create/"+tc.name, func(t *testing.T) {
			reply := replies[tc.reply]
			x := newStopReplyFixture(t, &stopReplyRuntime{
				fakeRuntimeServer: newFakeRuntimeServer(),
				first:             reply.resp, firstErr: reply.err, keep: reply.want == failed,
			})
			if reply.want == failed {
				x.r.shutdown()
			}
			id := string(x.pod.UID)
			x.r.mu.Lock()
			x.r.compensating[id] = true
			if tc.joined {
				x.r.compensateAgain = map[string]bool{id: true}
			}
			x.r.mu.Unlock()
			x.r.runCompensatingDelete(x.pod.DeepCopy(), id, causePodDeleted)
			if n := x.rt.stopCalls(); n != tc.wantCalls {
				t.Errorf("runtime stops = %d, want %d", n, tc.wantCalls)
			}
			if n := compensatingCount(x.r); n != 0 {
				t.Errorf("compensating deletes = %d, want the loop over", n)
			}
			if got := errors.Is(x.r.stopSurvivorsLeft(id), errStopSurvivors); got != tc.wantHeld {
				t.Errorf("survivors recorded = %v, want %v", got, tc.wantHeld)
			}
			x.r.mu.Lock()
			held := x.r.inFlightLocked(id)
			x.r.mu.Unlock()
			if held != tc.wantHeld {
				t.Errorf("the pod's address is held = %v, want %v", held, tc.wantHeld)
			}
			events := recordedEvents(x.rec.Events)
			wantEvents := 0
			if tc.wantHeld {
				wantEvents = 1
				// The pod carries no status here, as one created late does not.
				x.assertKept(t, true)
				x.assertSurvivorStatus(t)
			}
			if n := countEvents(events, reasonPodStopIncomplete); n != wantEvents {
				t.Errorf("%s Events = %d, want %d in %q", reasonPodStopIncomplete, n, wantEvents, events)
			}
			assertPrivate(t, events...)
		})
	}
}

// TestStopPublishesNoStoppedStatusBeforeTheReply: runtimed forgets the pod and publishes
// its DELETED event, phase Succeeded, before its DeletePod answers. Virtual Kubelet removes
// a pod being deleted from the apiserver once its status has no running container, so
// neither that event nor a resync inside the call may publish one. A clean reply then
// publishes what was held; any other never does.
//
// Fails-before: the event was published as it came, and the resync reported every
// container Waiting.
func TestStopPublishesNoStoppedStatusBeforeTheReply(t *testing.T) {
	ctx := context.Background()
	for _, site := range []struct {
		name string
		stop func(x *stopReplyFixture)
	}{
		// The pod carries no status, so what is read during the call was taken before it.
		{"delete", func(x *stopReplyFixture) { _ = x.r.DeletePod(ctx, x.pod.DeepCopy()) }},
		{"orphan reaper", func(x *stopReplyFixture) { x.r.reapOrphan(ctx, x.pod.DeepCopy(), x.tr) }},
	} {
		for _, reply := range []struct {
			name      string
			resp      *runtimev1.DeletePodResponse
			err       error
			stopped   bool
			survivors bool
		}{
			{name: "survivors", resp: survivorsReply(), survivors: true},
			{name: "no error", resp: &runtimev1.DeletePodResponse{}, stopped: true},
			{name: "gRPC error", err: status.Error(codes.Unavailable, survivorDetail)},
		} {
			t.Run(site.name+"/"+reply.name, func(t *testing.T) {
				rt := &stopReplyRuntime{fakeRuntimeServer: newFakeRuntimeServer(), first: reply.resp, firstErr: reply.err}
				x := newStopReplyFixture(t, rt)
				id := string(x.pod.UID)
				var (
					mu        sync.Mutex
					published []corev1.PodStatus
				)
				x.r.mu.Lock()
				x.r.notify = func(p *corev1.Pod) {
					mu.Lock()
					defer mu.Unlock()
					published = append(published, *p.Status.DeepCopy())
				}
				x.r.mu.Unlock()
				stoppedOnes := func() (stopped []corev1.PodStatus, all int) {
					mu.Lock()
					defer mu.Unlock()
					for _, st := range published {
						if !hasRunningContainer(st) {
							stopped = append(stopped, st)
						}
					}
					return stopped, len(published)
				}
				rt.during = func() {
					exited := deletedEvent(id)
					exited.Type = runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_MODIFIED
					exited.Status.Phase = runtimev1.PodPhase_POD_PHASE_RUNNING
					x.r.handleEvent(exited)
					x.r.handleEvent(deletedEvent(id))
					_, before := stoppedOnes()
					x.r.resync(ctx)
					stopped, after := stoppedOnes()
					if len(stopped) != 0 {
						t.Errorf("published as stopped before the reply: %+v", stopped)
					}
					if after <= before {
						t.Error("the resync published nothing, so it proves nothing")
					}
					x.assertKept(t, true)
				}

				site.stop(x)
				if n := rt.stopCalls(); n != 1 {
					t.Fatalf("runtime stops = %d, want 1", n)
				}
				if reply.survivors {
					x.r.handleEvent(deletedEvent(id))
					x.r.resync(ctx)
					x.assertSurvivorStatus(t)
				}
				if reply.err != nil {
					// The stop may have happened: the pod keeps its last status, though
					// the runtime no longer knows it.
					_, before := stoppedOnes()
					x.r.resync(ctx)
					if _, after := stoppedOnes(); after <= before {
						t.Error("the resync after the failed stop published nothing, so it proves nothing")
					}
				}
				stopped, _ := stoppedOnes()
				if !reply.stopped {
					if len(stopped) != 0 {
						t.Errorf("published as stopped: %+v, want nothing", stopped)
					}
					x.assertKept(t, true)
					return
				}
				// The DELETED event alone: it replaced the one held before it.
				if len(stopped) != 1 {
					t.Errorf("published as stopped = %+v, want the held event once", stopped)
				}
				x.assertKept(t, false)
			})
		}
	}
}

// TestEvictionOverlappingADeleteWithSurvivors: an eviction's stop that comes behind a
// delete's is answered with success, as the runtime has forgotten the pod, while the
// delete's own reply tells of survivors. The eviction waits for that reply and records no
// Failed status over it.
func TestEvictionOverlappingADeleteWithSurvivors(t *testing.T) {
	ctx := context.Background()
	rt := &stopReplyRuntime{
		fakeRuntimeServer: newFakeRuntimeServer(),
		first:             survivorsReply(),
		secondAnswered:    make(chan struct{}),
	}
	x := newStopReplyFixture(t, rt)
	evicted := make(chan error, 1)
	rt.during = func() {
		go func() {
			evicted <- x.r.evictPod(ctx, x.pod.DeepCopy(), evictionNotice{signal: signalCompressor, message: "evicted for the test"})
		}()
		awaitClosed(t, rt.secondAnswered, "the eviction's stop to be answered")
	}

	if err := x.r.DeletePod(ctx, x.pod.DeepCopy()); err == nil || !strings.HasSuffix(err.Error(), msgStopSurvivorsOnNode) {
		t.Errorf("DeletePod = %v, want the sentence %q", err, msgStopSurvivorsOnNode)
	}
	if err := awaitErr(t, evicted, "the eviction"); !errors.Is(err, errStopSurvivors) {
		t.Errorf("evictPod = %v, want %v", err, errStopSurvivors)
	}
	if st := x.tr.evictedStatus(); st != nil {
		t.Errorf("the eviction recorded %s/%s over the survivors", st.Phase, st.Reason)
	}
	x.assertKept(t, true)
	x.assertSurvivorStatus(t)
	if n := countEvents(recordedEvents(x.rec.Events), reasonPodStopIncomplete); n != 1 {
		t.Errorf("%s Events = %d, want 1", reasonPodStopIncomplete, n)
	}
}

// TestOrphanWithNoStatusShowsTheSurvivorSentence: with no status of the pod to be had, from
// the runtime or from the pod itself, a stop that left survivors still says so.
func TestOrphanWithNoStatusShowsTheSurvivorSentence(t *testing.T) {
	rt := &stopReplyRuntime{fakeRuntimeServer: newFakeRuntimeServer(), first: survivorsReply()}
	x := newStopReplyFixture(t, rt)
	rt.fakeRuntimeServer.mu.Lock()
	rt.fakeRuntimeServer.statusFIFO = append(rt.fakeRuntimeServer.statusFIFO, status.Error(codes.Unavailable, survivorDetail))
	rt.fakeRuntimeServer.mu.Unlock()

	x.r.reapOrphan(context.Background(), x.pod.DeepCopy(), x.tr)
	x.assertKept(t, true)
	x.assertSurvivorStatus(t)
}

// TestStopSurvivorsOfAnExitedPodKeepItInTheAPI: every container had exited when the stop
// was asked for, as after a preStop hook that ends them, and the stop left survivors.
// Virtual Kubelet removes a pod being deleted whose status has no running container, so
// the kept status reports one running and not ready.
//
// Fails-before: the kept status reported every container exited.
func TestStopSurvivorsOfAnExitedPodKeepItInTheAPI(t *testing.T) {
	rt := &stopReplyRuntime{fakeRuntimeServer: newFakeRuntimeServer(), first: survivorsReply()}
	x := newStopReplyFixture(t, rt)
	if _, err := rt.StopContainer(context.Background(), &runtimev1.StopContainerRequest{PodId: string(x.pod.UID), Container: "c0"}); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	if err := x.r.DeletePod(context.Background(), x.pod.DeepCopy()); err == nil || !strings.HasSuffix(err.Error(), msgStopSurvivorsOnNode) {
		t.Fatalf("DeletePod = %v, want the sentence %q", err, msgStopSurvivorsOnNode)
	}
	x.assertKept(t, true)
	x.assertSurvivorStatus(t)
	st, err := x.r.GetPodStatus(context.Background(), x.pod.Namespace, x.pod.Name)
	if err != nil {
		t.Fatalf("GetPodStatus: %v", err)
	}
	for _, cs := range st.ContainerStatuses {
		if cs.Ready {
			t.Errorf("container %s is ready, want not ready", cs.Name)
		}
	}
}

// TestKeepSurvivorStatusReportsOneContainerRunning pins which container a kept status
// reports running when none is.
func TestKeepSurvivorStatusReportsOneContainerRunning(t *testing.T) {
	exited := func(name string) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: name, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0}}}
	}
	running := func(name string) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: name, Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}
	}
	waiting := func(name string) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: name, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}}
	}
	for _, tc := range []struct {
		name   string
		policy corev1.RestartPolicy
		// kept is taken before the stop, reported is what the apiserver holds.
		kept, reported []corev1.ContainerStatus
		want           string // the container that reads running, "" for none
		wantReady      bool
	}{
		{name: "one still running", policy: corev1.RestartPolicyAlways, kept: []corev1.ContainerStatus{exited("a"), running("b")}, want: "b", wantReady: true},
		{name: "all in back-off", policy: corev1.RestartPolicyAlways, kept: []corev1.ContainerStatus{waiting("a"), waiting("b")}, want: "a"},
		{name: "no container statuses", policy: corev1.RestartPolicyAlways, want: "a"},
		{name: "exited since the last report", policy: corev1.RestartPolicyNever, kept: []corev1.ContainerStatus{exited("a"), exited("b")}, reported: []corev1.ContainerStatus{exited("a"), running("b")}, want: "b"},
		{name: "reported exited, and restarted by policy", policy: corev1.RestartPolicyAlways, kept: []corev1.ContainerStatus{exited("a"), exited("b")}, reported: []corev1.ContainerStatus{exited("a"), exited("b")}, want: "a"},
		// The apiserver refuses to take these exits back.
		{name: "all reported exited for good", policy: corev1.RestartPolicyNever, kept: []corev1.ContainerStatus{exited("a"), exited("b")}, reported: []corev1.ContainerStatus{exited("a"), exited("b")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := &corev1.Pod{
				Spec: corev1.PodSpec{
					RestartPolicy: tc.policy,
					Containers:    []corev1.Container{{Name: "a"}, {Name: "b"}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: tc.reported},
			}
			tr := &podTrack{stoppingLive: &corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: tc.kept}}
			tr.keepSurvivorStatus(pod)
			st := tr.stoppingStatus()
			if st.Message != msgStopSurvivorsOnNode {
				t.Errorf("message = %q, want %q", st.Message, msgStopSurvivorsOnNode)
			}
			got, ready := "", false
			for _, cs := range st.ContainerStatuses {
				if cs.State.Running != nil {
					got += cs.Name
					ready = ready || cs.Ready
				}
			}
			if got != tc.want || ready != tc.wantReady {
				t.Errorf("running = %q ready %v, want %q ready %v", got, ready, tc.want, tc.wantReady)
			}
		})
	}
}

// overtakenStopRuntime answers the first DeletePod with success only once firstGate is
// closed, and the second with survivors once secondGate is: the first was delayed on its
// way, so the second did the whole teardown. Both forget the pod.
type overtakenStopRuntime struct {
	*fakeRuntimeServer
	firstEntered, firstGate   chan struct{}
	secondEntered, secondGate chan struct{}

	mu    sync.Mutex
	calls int
}

func (o *overtakenStopRuntime) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	o.mu.Lock()
	o.calls++
	n := o.calls
	o.mu.Unlock()
	switch n {
	case 1:
		close(o.firstEntered)
		<-o.firstGate
		return o.fakeRuntimeServer.DeletePod(ctx, req)
	case 2:
		_, _ = o.fakeRuntimeServer.DeletePod(ctx, req)
		close(o.secondEntered)
		<-o.secondGate
		return survivorsReply(), nil
	}
	return o.fakeRuntimeServer.DeletePod(ctx, req)
}

// TestDeleteOvertakenByAStopWithSurvivors is the reverse order of the overlap: the delete's
// call begins first, but reaches the runtime behind the orphan reaper's whole teardown and
// is answered with success before the reaper hears of the survivors. The delete waits for
// that reply, though its call began later, and releases nothing.
//
// Fails-before: the delete waited only for calls that began before its own, so it released
// the pod's address and removed its object.
func TestDeleteOvertakenByAStopWithSurvivors(t *testing.T) {
	ctx := context.Background()
	rt := &stopReplyRuntime{fakeRuntimeServer: newFakeRuntimeServer()}
	x := newStopReplyFixture(t, rt)
	id := string(x.pod.UID)
	o := &overtakenStopRuntime{
		fakeRuntimeServer: rt.fakeRuntimeServer,
		firstEntered:      make(chan struct{}), firstGate: make(chan struct{}),
		secondEntered: make(chan struct{}), secondGate: make(chan struct{}),
	}
	x.r.rt = o
	releaseFirst := sync.OnceFunc(func() { close(o.firstGate) })
	releaseSecond := sync.OnceFunc(func() { close(o.secondGate) })
	defer releaseSecond()
	defer releaseFirst()

	deleted := make(chan error, 1)
	go func() { deleted <- x.r.DeletePod(ctx, x.pod.DeepCopy()) }()
	awaitClosed(t, o.firstEntered, "the delete to reach the runtime")
	reaped := make(chan struct{})
	go func() {
		defer close(reaped)
		x.r.reapOrphan(ctx, x.pod.DeepCopy(), x.tr)
	}()
	awaitClosed(t, o.secondEntered, "the reaper to reach the runtime")

	releaseFirst()
	waitRestart(t, "the delete's stop to be answered", func() bool {
		x.r.mu.Lock()
		defer x.r.mu.Unlock()
		stops := x.r.stopCalls[id]
		return stops != nil && len(stops.calls) == 1
	})
	x.assertKept(t, true)

	releaseSecond()
	if err := awaitErr(t, deleted, "the delete"); err == nil || !strings.HasSuffix(err.Error(), msgStopSurvivorsOnNode) {
		t.Errorf("DeletePod = %v, want the sentence %q", err, msgStopSurvivorsOnNode)
	}
	awaitClosed(t, reaped, "the reaper")
	x.assertKept(t, true)
	x.assertSurvivorStatus(t)
	if n := countEvents(recordedEvents(x.rec.Events), reasonPodStopIncomplete); n != 1 {
		t.Errorf("%s Events = %d, want 1", reasonPodStopIncomplete, n)
	}
}

// TestLiveStatusOutlastsOverlappingStops: the status taken before the stops of a pod stays
// until the last of them ends, and past that when one of them may have happened.
func TestLiveStatusOutlastsOverlappingStops(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first, last bool // what each release asks to keep
		want        bool
	}{
		{name: "neither keeps it"},
		{name: "the first keeps it", first: true, want: true},
		{name: "the last keeps it", last: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			x := newStopReplyFixture(t, &stopReplyRuntime{fakeRuntimeServer: newFakeRuntimeServer()})
			x.r.holdLiveStatus(ctx, x.pod, x.tr)
			x.r.holdLiveStatus(ctx, x.pod, x.tr)
			x.tr.releaseLiveStatus(tc.first)
			if x.tr.stoppingStatus() == nil {
				t.Error("the status went with a stop still in flight")
			}
			x.tr.releaseLiveStatus(tc.last)
			if got := x.tr.stoppingStatus() != nil; got != tc.want {
				t.Errorf("status kept after both stops = %v, want %v", got, tc.want)
			}
		})
	}
}
