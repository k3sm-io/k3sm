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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

	mu    sync.Mutex
	calls int
}

func (s *stopReplyRuntime) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	s.mu.Lock()
	s.calls++
	first := s.calls == 1
	s.mu.Unlock()
	if first && s.keep {
		return s.first, s.firstErr
	}
	resp, err := s.fakeRuntimeServer.DeletePod(ctx, req)
	if first {
		return s.first, s.firstErr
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

// stopReplyFixture is one pod running on a provider over a stopReplyRuntime.
type stopReplyFixture struct {
	r   *runtimedRuntime
	rt  *stopReplyRuntime
	tr  *podTrack
	pod *corev1.Pod
	rec *record.FakeRecorder
}

func newStopReplyFixture(t *testing.T, rt *stopReplyRuntime) *stopReplyFixture {
	t.Helper()
	x := &stopReplyFixture{rt: rt, rec: record.NewFakeRecorder(64), pod: pullPod("stopped")}
	deadline := int64(60)
	x.pod.Spec.ActiveDeadlineSeconds = &deadline
	x.r = newRuntimedWith(rt, RuntimedConfig{
		NodeName: "n",
		NodeIP:   "192.168.1.10",
		Root:     t.TempDir(), PodLogsDir: t.TempDir(),
		Recorder: x.rec,
	}, nil, nil)
	clk := testclock.NewFakeClock(time.Unix(10000, 0))
	x.r.clk = clk
	t.Cleanup(x.r.shutdown)
	if err := x.r.CreatePod(context.Background(), x.pod.DeepCopy()); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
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
		{name: "survivors", resp: refused(runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS, codes.Internal), want: survivors},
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
					t.Error("the pod's track is gone, want it kept")
				}
				// The runtime's late account of the stop says the pod succeeded.
				var emitted []corev1.PodStatus
				x.r.mu.Lock()
				x.r.notify = func(p *corev1.Pod) { emitted = append(emitted, p.Status) }
				x.r.mu.Unlock()
				x.r.handleEvent(&runtimev1.PodStatusEvent{
					Type:   runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_DELETED,
					Status: &runtimev1.PodStatus{PodId: id, Phase: runtimev1.PodPhase_POD_PHASE_SUCCEEDED},
				})
				if len(emitted) != 0 {
					t.Errorf("a late DELETED event published %+v, want nothing", emitted)
				}
				st, err := x.r.GetPodStatus(ctx, x.pod.Namespace, x.pod.Name)
				if err != nil {
					t.Fatalf("GetPodStatus: %v", err)
				}
				if st.Phase != corev1.PodRunning || st.Message != msgStopSurvivorsOnNode {
					t.Errorf("status = %s %q, want Running %q", st.Phase, st.Message, msgStopSurvivorsOnNode)
				}
				assertPrivate(t, recordedEvents(x.rec.Events)...)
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
			assertPrivate(t, recordedEvents(x.rec.Events)...)
		})
	}
}
