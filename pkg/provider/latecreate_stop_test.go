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
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// TestEvictionCompensatingDeleteIsBounded: the delete of a guest whose create landed behind
// an eviction is the only stop that reaches it, and nothing enforces the pod's memory while
// it runs, so its grace is capped and it has a bound. A user's own delete keeps the pod's
// whole grace and has none. Fails when an evicted pod chooses how long it runs on because
// its create was slow, or when the cap reaches a user's delete.
func TestEvictionCompensatingDeleteIsBounded(t *testing.T) {
	ctx := context.Background()
	notice := evictionNotice{signal: signalCompressor, message: "evicted for the test"}
	evicted := func(t *testing.T, x *stopOverlap) {
		x.f.release() // the stop is not held
		if err := x.r.evictPod(ctx, x.pod, notice); err != nil {
			t.Fatalf("evictPod: %v", err)
		}
	}
	evicting := func(t *testing.T, x *stopOverlap) {
		done := make(chan error, 1)
		go func() { done <- x.r.evictPod(ctx, x.pod, notice) }()
		t.Cleanup(func() {
			x.f.release()
			if err := awaitErr(t, done, "the eviction"); err != nil {
				t.Errorf("evictPod: %v", err)
			}
		})
		awaitClosed(t, x.f.entered, "the eviction to reach the runtime")
	}
	deleted := func(t *testing.T, x *stopOverlap) {
		x.f.release()
		if err := x.r.DeletePod(ctx, x.pod.DeepCopy()); err != nil {
			t.Fatalf("DeletePod: %v", err)
		}
	}
	for _, tc := range []struct {
		name      string
		podGrace  int64
		stop      func(*testing.T, *stopOverlap)
		cause     string
		want      int64
		wantBound time.Duration // 0: none
	}{
		{"after an eviction, a larger pod grace is capped", 3600, evicted, causeEvictionStop, 30, 30*time.Second + deadlineStopSlack},
		{"after an eviction, the largest grace the API accepts is capped", math.MaxInt64, evicted, causeEvictionStop, 30, 30*time.Second + deadlineStopSlack},
		{"after an eviction, a smaller pod grace is kept", 7, evicted, causeEvictionStop, 7, 7*time.Second + deadlineStopSlack},
		{"after an eviction, a pod grace of 0 is the floor, not the immediate kill", 0, evicted, causeEvictionStop, 2, 2*time.Second + deadlineStopSlack},
		{"while the eviction is in flight", 3600, evicting, causeEvictionStop, 30, 30*time.Second + deadlineStopSlack},
		{"a user's own delete keeps its full grace", 3600, deleted, causePodDeleted, 3600, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pod := pullPod("late-create-evicted")
			pod.Spec.TerminationGracePeriodSeconds = &tc.podGrace
			x := newStopOverlap(t, pod)
			created, land := x.startHeldCreate(t)
			tc.stop(t, x)
			if n := x.f.deleteCount(); n != 1 {
				t.Fatalf("runtime stops before the create landed = %d, want 1", n)
			}

			land()
			if err := awaitErr(t, created, "the create"); err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			grace, end := x.f.nthDelete(t, 2)
			if grace != tc.want {
				t.Errorf("compensating delete's grace = %d, want %d", grace, tc.want)
			}
			if bounded := !end.IsZero(); bounded != (tc.wantBound != 0) {
				t.Errorf("compensating delete is bounded = %v, want %v", bounded, tc.wantBound != 0)
			}
			if _, bound := lateCreateStop(pod, tc.cause); bound != tc.wantBound {
				t.Errorf("compensating delete's bound = %v, want %v", bound, tc.wantBound)
			}
		})
	}

	t.Run("a parked pod's retry behind an eviction", func(t *testing.T) {
		pod := pullPod("late-retry-evicted")
		pod.Spec.TerminationGracePeriodSeconds = ptr(int64(3600))
		r, f, _, release := parkedWithHeldRetry(t, pod)
		defer release()
		if err := r.evictPod(ctx, pod, notice); err != nil {
			t.Fatalf("evictPod: %v", err)
		}
		release()
		grace, end := f.nthDelete(t, 2)
		if grace != 30 {
			t.Errorf("compensating delete's grace = %d, want 30", grace)
		}
		if end.IsZero() {
			t.Error("the compensating delete has no bound")
		}
	})
}

// TestLateCreateCauseIsReadOnce: the cause that makes a create late is the one its delete
// is sent with, even when that stop fails right after the decision. Fails when the cause is
// read again, which finds no stop and sends the pod's uncapped grace.
func TestLateCreateCauseIsReadOnce(t *testing.T) {
	live := &corev1.PodStatus{Phase: corev1.PodPending}
	for _, tc := range []struct {
		name string
		mark func(*podTrack, *corev1.PodStatus) bool
		want string
	}{
		{"a deadline stop", (*podTrack).markStopping, causeDeadlineStop},
		{"an eviction", (*podTrack).markEvictionStopping, causeEvictionStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _, _ := newPullProvider(t)
			pod := pullPod("cause-once")
			id := string(pod.UID)
			tr := &podTrack{pod: pod}
			r.mu.Lock()
			r.track[id] = tr
			r.mu.Unlock()

			tc.mark(tr, live)
			first := r.createBehindDelete(id, tr)
			reason, parked := r.commitParkedCreate(tr, id)
			tr.clearStopping() // the stop fails
			if first != tc.want {
				t.Errorf("a first create's cause = %q, want %q", first, tc.want)
			}
			if reason != commitDeleted || parked != tc.want {
				t.Errorf("a parked retry's commit = %d, %q, want %d, %q", reason, parked, commitDeleted, tc.want)
			}
			if got := r.createBehindDelete(id, tr); got != "" {
				t.Errorf("cause after the stop failed = %q, want none: the pod is live again", got)
			}
		})
	}
}

// TestFailedEvictionOfAForgottenPodIsRetried: the runtime forgets a pod as its stop begins,
// so a pod whose eviction then failed is unknown to it. The next round evicts it again.
// Fails when the round skips it, which leaves it reading Running with no stop to come.
func TestFailedEvictionOfAForgottenPodIsRetried(t *testing.T) {
	ctx := context.Background()
	r, f, _ := newRestartFake(t)
	h := newEvictionHarnessOn(t, r, f)
	h.add(evPod("hog", nil, "", ""), "2Gi")
	f.pushDeleteErr(status.Error(codes.Unavailable, "runtime unavailable"))

	h.step(compressorAt(85))
	f.forget("uid-hog")
	if n := evictionsTotal(h.m, signalCompressor); n != 0 {
		t.Fatalf("evictions_total after the failed stop = %d, want 0", n)
	}

	h.step(compressorAt(85))
	if n := f.deleteCount(); n != 2 {
		t.Fatalf("runtime stops = %d, want 2, the failed one and its retry", n)
	}
	st, err := r.GetPodStatus(ctx, "default", "hog")
	if err != nil {
		t.Fatalf("GetPodStatus: %v", err)
	}
	if st.Phase != corev1.PodFailed || st.Reason != reasonEvicted {
		t.Errorf("status after the retry = %s/%s, want Failed/%s", st.Phase, st.Reason, reasonEvicted)
	}
	if n := evictionsTotal(h.m, signalCompressor); n != 1 {
		t.Errorf("evictions_total after the retry = %d, want 1", n)
	}
}

// TestStopOwed pins which pods the runtime does not know are still evicted: one with
// something running when its stop failed, and no pod that holds nothing.
func TestStopOwed(t *testing.T) {
	running := &corev1.PodStatus{Phase: corev1.PodRunning}
	pending := &corev1.PodStatus{Phase: corev1.PodPending}
	initializing := &corev1.PodStatus{Phase: corev1.PodPending, InitContainerStatuses: []corev1.ContainerStatus{
		{Name: "init", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}}
	fail := func(tr *podTrack) { tr.clearStopping() }
	for _, tc := range []struct {
		name string
		live *corev1.PodStatus // nil: no stop began
		end  func(*podTrack)   // nil: the stop is in flight
		want bool
	}{
		{name: "no stop"},
		{name: "a failed stop of a running pod", live: running, end: fail, want: true},
		{name: "a failed stop of a pod running an init container", live: initializing, end: fail, want: true},
		{name: "a failed stop of a parked pod", live: pending, end: fail},
		{name: "a stop in flight", live: running},
		{name: "a stop that succeeded", live: running, end: func(tr *podTrack) {
			tr.finishStopping(&corev1.PodStatus{Phase: corev1.PodFailed, Reason: reasonEvicted})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &podTrack{pod: pullPod("stop-owed")}
			if tc.live != nil {
				tr.markEvictionStopping(tc.live)
			}
			if tc.end != nil {
				tc.end(tr)
			}
			if got := tr.stopOwed(); got != tc.want {
				t.Errorf("stopOwed = %v, want %v", got, tc.want)
			}
		})
	}
}

// oneCreateRuntime refuses a create of a pod while another create of it is in the runtime,
// as runtimed does.
type oneCreateRuntime struct {
	*fakeRuntimeServer
	inFlight sync.Mutex
}

func (o *oneCreateRuntime) CreatePod(ctx context.Context, req *runtimev1.CreatePodRequest) (*runtimev1.CreatePodResponse, error) {
	if !o.inFlight.TryLock() {
		return nil, fmt.Errorf("create pod %s: %w", req.GetPod().GetPodId(), runtimed.ErrPodCreateInFlight)
	}
	defer o.inFlight.Unlock()
	return o.fakeRuntimeServer.CreatePod(ctx, req)
}

// TestRecreateBesideACreateInFlightLeavesThePodToIt: a re-create the runtime refuses because
// the pod's earlier create is in flight changes nothing: that create still finds its track
// and decides what becomes of the pod. Fails when the re-create drops the track, which has a
// parked pod's guest deleted as it lands, or keeps its own, which outlives a create that
// failed and is never created again.
func TestRecreateBesideACreateInFlightLeavesThePodToIt(t *testing.T) {
	ctx := context.Background()
	errCreate := errors.New("the disk is full")
	for _, tc := range []struct {
		name      string
		parked    bool  // the create in flight is a parked pod's retry
		createErr error // what the create in flight answers
	}{
		{name: "a first create that lands"},
		{name: "a first create that fails", createErr: errCreate},
		{name: "a parked pod's retry that lands", parked: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, f, clk, _ := newPullProvider(t)
			r.rt = &oneCreateRuntime{fakeRuntimeServer: f}
			pod := pullPod("create-in-flight")
			id := string(pod.UID)
			creates := 1
			if tc.parked {
				f.pushCreate(createRefusal(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
					`container c0: pull image "`+pullImage+`": unexpected status 500 Internal Server Error`))
				if err := r.CreatePod(ctx, pod); err != nil {
					t.Fatalf("CreatePod = %v, want the pod parked", err)
				}
				creates++
			}
			land := f.holdCreate()
			t.Cleanup(land)
			created := make(chan error, 1)
			if tc.parked {
				waitRestart(t, "the pull back-off timer to arm", clk.HasWaiters)
				clk.Step(11 * time.Second)
				created <- nil // the retry answers to no caller
			} else {
				go func() { created <- r.CreatePod(ctx, pod.DeepCopy()) }()
			}
			waitRestart(t, "the create to reach the runtime", func() bool { return f.createCount() == creates })
			tr := r.trackByID(id)
			if tr == nil {
				t.Fatal("the pod is not tracked while its create is in flight")
			}
			if tc.createErr != nil {
				f.pushCreateErr(tc.createErr)
			}

			if err := r.CreatePod(ctx, pod.DeepCopy()); err != nil {
				t.Errorf("the re-create = %v, want nil: the create in flight has the pod", err)
			}
			if got := r.trackByID(id); got != tr {
				t.Fatalf("track after the re-create = %p, want %p, the create in flight's", got, tr)
			}

			land()
			if err := awaitErr(t, created, "the create in flight"); !errors.Is(err, tc.createErr) {
				t.Fatalf("the create in flight = %v, want %v", err, tc.createErr)
			}
			if tc.createErr != nil {
				if r.trackByID(id) != nil {
					t.Error("the failed create left a track, so Virtual Kubelet will not create the pod again")
				}
				return
			}
			waitRestart(t, "the guest to be adopted", func() bool { return f.hasCreated(id) && tr.parkedFailure() == nil })
			if got := r.trackByID(id); got != tr {
				t.Errorf("track after the create landed = %p, want %p", got, tr)
			}
			if n := f.deleteCount(); n != 0 {
				t.Errorf("runtime stops = %d, want 0: the guest is the pod's", n)
			}
		})
	}
}

// TestCreateErrorNamesNoHostPath: Virtual Kubelet publishes a create error's text in the
// pod's status, so a path of this node in the runtime's error goes to the log only.
func TestCreateErrorNamesNoHostPath(t *testing.T) {
	const path = "/var/lib/k3sm/vm/reap.json"
	cause := fmt.Errorf("read the reap store %s: permission denied", path)
	r, f, _, _ := newPullProvider(t)
	logs := &lockedLog{}
	r.log = slog.New(slog.NewTextHandler(logs, nil))
	f.pushCreateErr(cause)

	err := r.CreatePod(context.Background(), pullPod("path-in-error"))
	if !errors.Is(err, cause) {
		t.Fatalf("CreatePod = %v, want the runtime's error in its chain", err)
	}
	if strings.Contains(err.Error(), path) {
		t.Errorf("CreatePod's error %q names a path of the node", err)
	}
	if logs.line(path) == "" {
		t.Error("the runtime's error is not in the node's log")
	}
}
