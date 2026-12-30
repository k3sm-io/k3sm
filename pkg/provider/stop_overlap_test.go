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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/record"
	testclock "k8s.io/utils/clock/testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// firstStopHeldRuntime answers DeletePod as runtimed does: it forgets the pod as the
// first stop begins and holds only that call, until release. Every later DeletePod finds
// an unknown pod and returns success at once, while the first is still stopping it.
type firstStopHeldRuntime struct {
	*fakeRuntimeServer
	first   atomic.Bool
	entered chan struct{}
	hold    chan struct{}
	release func()
}

func (f *firstStopHeldRuntime) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	resp, err := f.fakeRuntimeServer.DeletePod(ctx, req)
	if f.first.CompareAndSwap(false, true) {
		close(f.entered)
		<-f.hold
	}
	return resp, err
}

// stopOverlap is a provider over a firstStopHeldRuntime, with pod in the apiserver under
// a 60 s active deadline and not yet created on the node.
type stopOverlap struct {
	r   *runtimedRuntime
	f   *firstStopHeldRuntime
	clk *testclock.FakeClock
	cs  *fake.Clientset
	pod *corev1.Pod
}

func newStopOverlap(t *testing.T, pod *corev1.Pod) *stopOverlap {
	t.Helper()
	deadline := int64(60)
	pod.Spec.ActiveDeadlineSeconds = &deadline
	f := &firstStopHeldRuntime{
		fakeRuntimeServer: newFakeRuntimeServer(),
		entered:           make(chan struct{}),
		hold:              make(chan struct{}),
	}
	f.release = sync.OnceFunc(func() { close(f.hold) })
	r := newRuntimedWith(f, RuntimedConfig{
		NodeName: "n",
		NodeIP:   testNodeIP,
		Root:     t.TempDir(), PodLogsDir: t.TempDir(),
		Recorder: record.NewFakeRecorder(64),
		Network:  NewPodNetAdapter(newFakeIPAM(t, "100.64.0.0/24"), testNodeIP, nil),
	}, nil, nil)
	clk := testclock.NewFakeClock(time.Now())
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
