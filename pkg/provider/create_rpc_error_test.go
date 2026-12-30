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
	"os"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"

	"k3sm.io/k3sm/pkg/provider/podlogs"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// pushCreateErr queues err as the next CreatePod's RPC error.
func (f *fakeRuntimeServer) pushCreateErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createErrs = append(f.createErrs, err)
}

// syncUnchangedPod is what Virtual Kubelet does with a pod whose spec has not changed
// (createOrUpdatePod, node/pod.go): it creates the pod only when GetPod finds none,
// and otherwise calls nothing, as the specs are equal.
func syncUnchangedPod(ctx context.Context, r *runtimedRuntime, pod *corev1.Pod) error {
	if got, _ := NewVKProvider(r, "n").GetPod(ctx, pod.Namespace, pod.Name); got != nil {
		return nil
	}
	return r.CreatePod(ctx, pod.DeepCopy())
}

// TestCreateRPCErrorIsRetried: a create the runtime answers with an RPC error that is
// not a parkable refusal (parkableCreateRefusals) is attempted again by Virtual
// Kubelet's retry, and the pod keeps its /32 and log tree meanwhile, as an earlier
// instance of it may still use both. Fails when the error leaves the track behind (the
// retry finds the pod and creates nothing), or when it releases what the pod holds.
func TestCreateRPCErrorIsRetried(t *testing.T) {
	errRemoving := errors.New("the pod's directory is being removed")
	tests := []struct {
		name string
		// createdBefore creates the pod once first, so the failing call is a
		// re-create; runtimeLost then has the runtime forget it.
		createdBefore bool
		runtimeLost   bool
		statusErr     error   // the answer to the re-create's question to the runtime
		errs          []error // what the failing creates return, in order
		wantKept      bool    // the track stays, and no retry creates
	}{
		{name: "a plain error", errs: []error{errRemoving}},
		{name: "a gRPC status error", errs: []error{status.Error(codes.FailedPrecondition, "directory being removed")}},
		{name: "several errors in a row", errs: []error{errRemoving, errRemoving, errRemoving}},
		{name: "a re-create of a pod the runtime lost", createdBefore: true, runtimeLost: true, errs: []error{errRemoving}},
		{name: "a re-create of a pod the runtime holds", createdBefore: true, errs: []error{errRemoving}, wantKept: true},
		{
			name: "a re-create the runtime cannot be asked about", createdBefore: true, runtimeLost: true,
			statusErr: errors.New("runtime unavailable"), errs: []error{errRemoving}, wantKept: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			x := newTerminalUpdateFixture(t, compressorAt(10))
			p := probeNetwork(x)
			id := string(x.pod.UID)
			calls := 0
			if tc.createdBefore {
				if err := x.r.CreatePod(ctx, x.pod.DeepCopy()); err != nil {
					t.Fatalf("the first create: %v", err)
				}
				calls++
			}
			if tc.runtimeLost {
				x.f.forget(id)
			}
			if tc.statusErr != nil {
				x.f.pushStatusErr(tc.statusErr)
			}
			for _, want := range tc.errs {
				x.f.pushCreateErr(want)
			}

			// The first failing create is called directly: a re-create is not what
			// Virtual Kubelet's GetPod check would send.
			if err := x.r.CreatePod(ctx, x.pod.DeepCopy()); !errors.Is(err, tc.errs[0]) {
				t.Fatalf("CreatePod = %v, want %v", err, tc.errs[0])
			}
			calls++
			address, held := x.ipam.allocations()[id]
			if !held {
				t.Fatal("the failed create released the pod's /32")
			}
			logs := podlogs.BuildPodLogsDirectory(x.r.logGC.PodLogsDir, x.pod.Namespace, x.pod.Name, id)
			if _, err := os.Stat(logs); err != nil {
				t.Errorf("the pod's log tree after the failed create: %v", err)
			}
			if kept := x.r.trackByID(id) != nil; kept != tc.wantKept {
				t.Fatalf("track kept = %v, want %v", kept, tc.wantKept)
			}

			if tc.wantKept {
				if err := syncUnchangedPod(ctx, x.r, x.pod); err != nil {
					t.Fatalf("the sync after the failed re-create: %v", err)
				}
			} else {
				for _, want := range tc.errs[1:] {
					if err := syncUnchangedPod(ctx, x.r, x.pod); !errors.Is(err, want) {
						t.Fatalf("a retry the runtime refuses = %v, want %v", err, want)
					}
					calls++
				}
				if err := syncUnchangedPod(ctx, x.r, x.pod); err != nil {
					t.Fatalf("the retry once the runtime stops refusing: %v", err)
				}
				calls++
				if !x.f.hasCreated(id) || x.r.trackByID(id) == nil {
					t.Errorf("after the retry: guest %v, track %v, want both", x.f.hasCreated(id), x.r.trackByID(id) != nil)
				}
			}
			if n := x.f.createCount(); n != calls {
				t.Errorf("CreatePod RPCs = %d, want %d", n, calls)
			}
			if got := x.ipam.allocations()[id]; got != address {
				t.Errorf("the pod's /32 went from %s to %s", address, got)
			}
			if _, n := p.counts(); n != 0 {
				t.Errorf("address releases = %d, want 0", n)
			}
			assertAddressKept(t, x.r, id, "by a create the runtime answered with an error")
		})
	}
}

// TestCreateRPCErrorBesideUpdateIsRetried: a held pod's claim worker creates off
// Virtual Kubelet's queue, so its create can fail with an update of the pod in flight.
// The update fails too, which has Virtual Kubelet sync again, and that sync creates.
// Fails when the update is answered nil, as nothing would then sync the pod again.
func TestCreateRPCErrorBesideUpdateIsRetried(t *testing.T) {
	ctx := context.Background()
	x := newTerminalUpdateFixture(t, compressorAt(10))
	id := string(x.pod.UID)
	errRemoving := errors.New("the pod's directory is being removed")
	x.f.pushCreateErr(errRemoving)
	release := x.f.holdCreate()
	defer release()

	created := make(chan error, 1)
	go func() { created <- x.r.CreatePod(ctx, x.pod.DeepCopy()) }()
	waitRestart(t, "the create's RPC to be entered", func() bool { return x.f.createCount() == 1 })
	o := overlapUpdates(t, x.r, true)
	updated := startUpdate(ctx, x.r, x.pod.DeepCopy())
	awaitClosed(t, o.checked, "the update to pass its check")

	release()
	if err := awaitErr(t, created, "the create"); !errors.Is(err, errRemoving) {
		t.Fatalf("CreatePod = %v, want %v", err, errRemoving)
	}
	o.resume()
	if err := awaitErr(t, updated, "the update"); err == nil {
		t.Error("UpdatePod = nil for a pod the runtime does not hold, want an error to sync again on")
	}
	assertAddressKept(t, x.r, id, "by the failed create beside an update")

	if err := syncUnchangedPod(ctx, x.r, x.pod); err != nil {
		t.Fatalf("the sync after the update: %v", err)
	}
	if !x.f.hasCreated(id) || x.r.trackByID(id) == nil {
		t.Errorf("after the sync: guest %v, track %v, want both", x.f.hasCreated(id), x.r.trackByID(id) != nil)
	}
}

// TestCreateRPCErrorThenParkableRefusal: an RPC error untracks the pod, and when the
// retry it makes room for is refused beside an earlier run's live processes, that create
// is parked. Fails when either answer takes the other's path: an error that parks is not
// retried by Virtual Kubelet, and a refusal that untracks spends its bounded retries.
func TestCreateRPCErrorThenParkableRefusal(t *testing.T) {
	ctx := context.Background()
	x := newTerminalUpdateFixture(t, compressorAt(10))
	id := string(x.pod.UID)
	errRemoving := errors.New("the pod's directory is being removed")
	x.f.pushCreateErr(errRemoving)
	x.f.pushCreateErr(fmt.Errorf("create pod x: %w", runtimed.ErrPodGroupStillAlive))

	if err := syncUnchangedPod(ctx, x.r, x.pod); !errors.Is(err, errRemoving) {
		t.Fatalf("the first create = %v, want %v", err, errRemoving)
	}
	if x.r.trackByID(id) != nil {
		t.Fatal("the pod is still tracked after an error that does not park it")
	}
	address := x.ipam.allocations()[id]

	if err := syncUnchangedPod(ctx, x.r, x.pod); err != nil {
		t.Fatalf("the retry refused beside live processes = %v, want nil: the pod is parked", err)
	}
	tr := x.r.trackByID(id)
	if tr == nil {
		t.Fatal("the refused retry left no track")
	}
	if _, blocked := tr.parkedState(); !blocked {
		t.Error("the refused retry is not parked as blocked")
	}
	if err := syncUnchangedPod(ctx, x.r, x.pod); err != nil {
		t.Fatalf("a sync of the parked pod: %v", err)
	}
	if n := x.f.createCount(); n != 2 {
		t.Errorf("CreatePod RPCs = %d, want 2: a parked pod is not Virtual Kubelet's to retry", n)
	}
	if got := x.ipam.allocations()[id]; got != address {
		t.Errorf("the pod's /32 went from %s to %s", address, got)
	}
	assertAddressKept(t, x.r, id, "by the error or the park")
}

// TestUntrackFailedCreateLeavesTracksItDoesNotOwn pins which tracks survive a failed
// create: a replacement, one a delete will forget, and one that carries, or is about to
// carry, the pod's terminal status. Fails when the check drops one of those conditions.
func TestUntrackFailedCreateLeavesTracksItDoesNotOwn(t *testing.T) {
	tests := []struct {
		name string
		// arrange runs with r.mu held, before the create's track tr is untracked.
		arrange  func(r *runtimedRuntime, id string, tr *podTrack)
		wantKept bool
	}{
		{name: "the create's own live track", arrange: func(*runtimedRuntime, string, *podTrack) {}},
		{name: "a replacement", wantKept: true, arrange: func(r *runtimedRuntime, id string, tr *podTrack) {
			r.track[id] = &podTrack{pod: tr.pod}
		}},
		{name: "a delete begun", wantKept: true, arrange: func(_ *runtimedRuntime, _ string, tr *podTrack) {
			tr.markDeleting()
		}},
		{name: "a delete owed", wantKept: true, arrange: func(r *runtimedRuntime, id string, tr *podTrack) {
			r.oweDeleteLocked(id, tr)
		}},
		{name: "a node-side stop in flight", wantKept: true, arrange: func(_ *runtimedRuntime, _ string, tr *podTrack) {
			tr.markStopping(&corev1.PodStatus{Phase: corev1.PodPending})
		}},
		{name: "a terminal status recorded", wantKept: true, arrange: func(_ *runtimedRuntime, _ string, tr *podTrack) {
			tr.markStopping(&corev1.PodStatus{Phase: corev1.PodPending})
			tr.finishStopping(&corev1.PodStatus{Phase: corev1.PodFailed, Reason: reasonDeadlineExceeded})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _, _ := newPullProvider(t)
			pod := pullPod("failed-create")
			id := string(pod.UID)
			tr := &podTrack{pod: pod}
			r.mu.Lock()
			r.track[id] = tr
			tc.arrange(r, id, tr)
			installed := r.track[id]
			r.mu.Unlock()

			r.untrackFailedCreate(id, tr)
			got := r.trackByID(id)
			if tc.wantKept && got != installed {
				t.Errorf("track after the failed create = %p, want %p kept", got, installed)
			}
			if !tc.wantKept && got != nil {
				t.Error("the failed create's track is still installed")
			}
		})
	}
}
