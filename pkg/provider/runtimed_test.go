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
	"slices"
	"sync"
	"testing"
	"time"

	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	runtimev1 "k3sm.io/apis/runtime/v1"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// fakeRuntimeServer is an in-memory runtimev1.RuntimeServer for provider tests:
// it records created pods and renders a Running status, with no real Seatbelt,
// image pull, or process spawn. It lets the runtimedRuntime translation +
// watch/backstop wiring be tested at the seam without privilege (the standards'
// "fake at seams" rule); the real confinement is an e2e concern.
type fakeRuntimeServer struct {
	runtimev1.UnimplementedRuntimeServer

	mu           sync.Mutex
	created      map[string]*runtimev1.PodBox
	started      time.Time
	footprint    map[string]uint64 // pod id -> working-set bytes (metrics)
	lastGrace    int64             // grace_period_seconds of the last DeletePod
	graces       []int64           // grace_period_seconds of every DeletePod, in order
	stopEnds     []time.Time       // context deadline of every DeletePod, in order; zero for none
	gotSA        string            // ServiceAccount bound on the last CreatePod ctx
	restartCalls int               // RestartContainer RPC invocations
	lastRestart  restartRecord     // args of the last RestartContainer RPC
	restartErr   error             // when set, RestartContainer fails (the retry path)
	// restartResp, when set, is the response every RestartContainer answers: a
	// typed refusal (a vm guest without the verb, a pod being stopped).
	restartResp *runtimev1.RestartContainerResponse

	// The StopContainer seam of the terminal postStart kill: a call tally, the
	// last call's arguments, a transport error (stopErr, e.g. an old runtimed's
	// Unimplemented) and an embedded refusal (stopResp, e.g. a vm pod's
	// UNSUPPORTED). A successful stop re-renders that container Terminated
	// (exit 137, reason Error) so the provider's observed-exit path runs.
	stopCalls int
	lastStop  stopRecord
	stopErr   error
	stopResp  *runtimev1.StopContainerResponse
	stopped   map[string]map[string]bool // pod id -> container name -> stopped

	// The StartContainer seam of the pull-retry path (see pullfailure_test.go):
	// a FIFO of queued outcomes, a call tally, and an optional hold channel that
	// parks the handler so a test can observe the provider inside its attempt
	// window. An exhausted FIFO answers success.
	startCalls int
	lastStart  startRecord
	startFIFO  []startOutcome
	startHold  chan struct{}
	// startCancels counts the held StartContainer calls released by their
	// CONTEXT rather than by the test — the observable that separates a tracked,
	// pod-scoped retry from a bare goroutine on context.Background.
	startCancels int

	// The CreatePod/DeletePod seams of the parked-create path: a FIFO of
	// refusals the fake answers before its default success (the vm shape, where
	// a container-class image failure fails the whole create), call tallies, and
	// an optional hold on DeletePod so the delete ORDER — cancel the pull
	// workers BEFORE the RPC — is observable.
	createCalls int
	createFIFO  []*runtimev1.CreatePodResponse
	// createErrs are errors the next CreatePod calls return as the RPC's own, before
	// anything is created and ahead of createFIFO.
	createErrs []error
	// createHold parks every subsequent CreatePod inside the RPC, AFTER the call
	// is recorded, so a test can act while the provider is mid-create. Unlike the
	// StartContainer hold it deliberately IGNORES the caller's context: a create
	// the runtime has already accepted is not un-done by the client cancelling
	// its context, and that gap is exactly the window the parked-retry fence
	// guards.
	createHold  chan struct{}
	deleteCalls int
	// deleteIDs is every pod id DeletePod has been called with, in order — the
	// observable for a COMPENSATING delete issued after a create landed late.
	deleteIDs  []string
	deleteHold chan struct{}
	// deleteFIFO queues DeletePod outcomes ahead of the fake's default success: a
	// non-nil entry is returned as the RPC's transport error AND leaves the pod
	// created, which is the shape a compensating delete must survive — a delete
	// that failed did not delete anything.
	deleteFIFO []error
	// updateCalls counts UpdatePod RPCs, so "the provider never called the
	// runtime at all" is assertable (a parked pod has nothing to update in
	// place, because the runtime holds nothing for it).
	updateCalls int
	// statusFIFO queues GetPodStatus transport failures ahead of the fake's
	// default (a status derived from f.created): a non-nil entry is returned as
	// the RPC's error, the shape runtimeHoldsPod's fail-toward-keeping branch
	// exists for — a queried pod that answers with no verdict at all.
	statusFIFO []error
	// conditions are the pod conditions statusLocked attaches to a pod's
	// status, keyed by pod id: the channel runtimed publishes node-owned
	// verdicts on (k3sm.io/shim-inactive).
	conditions map[string][]*runtimev1.PodCondition

	// strict, when set, makes every call that names a pod id the fake never
	// created fail the test (t.Errorf, safe from any goroutine): the "never
	// touches a pod k3sm did not start" observable of the eviction gate. known is
	// every pod id CreatePod ever accepted, so a pod deleted since is still known.
	strict *testing.T
	known  map[string]bool
}

// checkKnownLocked fails the test in strict mode when id names no pod the fake
// ever created. Caller holds f.mu.
func (f *fakeRuntimeServer) checkKnownLocked(verb, id string) {
	if f.strict != nil && !f.known[id] {
		f.strict.Errorf("fake runtime: %s for unknown pod id %q (strict mode)", verb, id)
	}
}

// setConditions makes every subsequent status for pod id carry conds.
func (f *fakeRuntimeServer) setConditions(id string, conds ...*runtimev1.PodCondition) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conditions == nil {
		f.conditions = map[string][]*runtimev1.PodCondition{}
	}
	f.conditions[id] = conds
}

// setRestartErr makes every subsequent RestartContainer RPC fail with err (nil
// restores success), so the re-exec-failure retry loop is testable.
func (f *fakeRuntimeServer) setRestartErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restartErr = err
}

// setRestartResp makes every subsequent RestartContainer RPC answer resp (nil
// restores success), so a typed refusal reaches the restart worker.
func (f *fakeRuntimeServer) setRestartResp(resp *runtimev1.RestartContainerResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restartResp = resp
}

// restartRecord captures the arguments of a RestartContainer RPC so the probe
// runner's wiring to the runtime action is observable at the seam.
type restartRecord struct {
	podID     string
	container string
	reason    string
}

// stopRecord captures the arguments of a StopContainer RPC.
type stopRecord struct {
	podID     string
	container string
	grace     int64
	reason    string
}

// setStopErr makes every subsequent StopContainer RPC fail at the transport with
// err (nil restores success).
func (f *fakeRuntimeServer) setStopErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopErr = err
}

// setStopResp makes every subsequent StopContainer RPC answer resp (an embedded
// refusal) instead of stopping (nil restores success).
func (f *fakeRuntimeServer) setStopResp(resp *runtimev1.StopContainerResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopResp = resp
}

// stopState snapshots the fake's StopContainer bookkeeping under its lock.
func (f *fakeRuntimeServer) stopState() (int, stopRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopCalls, f.lastStop
}

// StopContainer records the terminal per-container kill and, on success, marks
// the container stopped so every later status renders it Terminated.
func (f *fakeRuntimeServer) StopContainer(_ context.Context, req *runtimev1.StopContainerRequest) (*runtimev1.StopContainerResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkKnownLocked("StopContainer", req.GetPodId())
	f.stopCalls++
	f.lastStop = stopRecord{podID: req.GetPodId(), container: req.GetContainer(), grace: req.GetGracePeriodSeconds(), reason: req.GetReason()}
	if f.stopErr != nil {
		return nil, f.stopErr
	}
	if f.stopResp != nil {
		return f.stopResp, nil
	}
	if f.stopped == nil {
		f.stopped = map[string]map[string]bool{}
	}
	if f.stopped[req.GetPodId()] == nil {
		f.stopped[req.GetPodId()] = map[string]bool{}
	}
	f.stopped[req.GetPodId()][req.GetContainer()] = true
	st := f.statusLocked(req.GetPodId())
	return &runtimev1.StopContainerResponse{Status: st.GetContainerStatuses()[0]}, nil
}

func newFakeRuntimeServer() *fakeRuntimeServer {
	return &fakeRuntimeServer{created: map[string]*runtimev1.PodBox{}, footprint: map[string]uint64{}, started: time.Unix(5000, 0)}
}

// ListPodStats serves the typed kubectl-top metrics path: it renders a
// PodStats per created pod that has a recorded footprint, attributing the
// working-set to both the pod and each of its containers. A pod with no footprint
// (the unlimited-pod / no-sampler case) is omitted, mirroring runtimed.
func (f *fakeRuntimeServer) ListPodStats(_ context.Context, req *runtimev1.ListPodStatsRequest) (*runtimev1.ListPodStatsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ts := timestamppb.New(time.Unix(6000, 0))
	resp := &runtimev1.ListPodStatsResponse{}
	for id, box := range f.created {
		if req.GetPodId() != "" && req.GetPodId() != id {
			continue
		}
		ws, ok := f.footprint[id]
		if !ok {
			continue
		}
		ps := &runtimev1.PodStats{
			PodId:     id,
			Namespace: box.GetNamespace(),
			Name:      box.GetName(),
			Timestamp: ts,
			Memory:    &runtimev1.MemoryStats{Timestamp: ts, WorkingSetBytes: ws},
		}
		for _, c := range box.GetContainers() {
			ps.Containers = append(ps.Containers, &runtimev1.ContainerStats{
				Name:      c.GetName(),
				Timestamp: ts,
				Memory:    &runtimev1.MemoryStats{Timestamp: ts, WorkingSetBytes: ws},
			})
		}
		resp.PodStats = append(resp.PodStats, ps)
	}
	return resp, nil
}

// GetRuntimeInfo answers the probe the way runtimed does, by name, so the fake
// keeps the shared runtime/v1 contract. It reports no conditions, no GPU facts
// and healthy=false: the node then advertises nothing and reads the runtime as
// unhealthy, the same verdicts a failed probe gives, so a test that never asked
// about capabilities sees the behavior it always had. A test that needs
// capabilities embeds this fake and overrides the method.
func (f *fakeRuntimeServer) GetRuntimeInfo(context.Context, *runtimev1.GetRuntimeInfoRequest) (*runtimev1.GetRuntimeInfoResponse, error) {
	return &runtimev1.GetRuntimeInfoResponse{RuntimeName: runtimed.RuntimeName}, nil
}

// RestartContainer records the in-place container restart the provider's probe
// runner drives on a committed liveness failure, returning a
// successful response with the restarted container's status.
func (f *fakeRuntimeServer) RestartContainer(_ context.Context, req *runtimev1.RestartContainerRequest) (*runtimev1.RestartContainerResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkKnownLocked("RestartContainer", req.GetPodId())
	f.restartCalls++
	f.lastRestart = restartRecord{podID: req.GetPodId(), container: req.GetContainer(), reason: req.GetReason()}
	if f.restartErr != nil {
		return nil, f.restartErr
	}
	if f.restartResp != nil {
		return f.restartResp, nil
	}
	return &runtimev1.RestartContainerResponse{Status: &runtimev1.ContainerStatus{Name: req.GetContainer()}}, nil
}

func (f *fakeRuntimeServer) CreatePod(ctx context.Context, req *runtimev1.CreatePodRequest) (*runtimev1.CreatePodResponse, error) {
	f.mu.Lock()
	f.createCalls++
	// Record the ServiceAccount the provider bound to the ctx so the
	// per-pod SA-token binding is observable at the runtime seam. An unbound ctx
	// records "" — the fail-closed shape, not a silent "default".
	if id, ok := podIdentityFromContext(ctx); ok {
		f.gotSA = id.serviceAccount
	} else {
		f.gotSA = ""
	}
	hold := f.createHold
	f.mu.Unlock()
	// Held OUTSIDE the lock and AFTER the call is recorded, so a test can observe
	// the provider inside the RPC; the caller's context is ignored on purpose
	// (see the createHold field doc).
	if hold != nil {
		<-hold
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	box := req.GetPod()
	if len(f.createErrs) > 0 {
		var err error
		err, f.createErrs = f.createErrs[0], f.createErrs[1:]
		return nil, err
	}
	// A queued refusal leaves the pod UNcreated, which is the vm reality the
	// parked-create path exists for: the guest was never built, so a later
	// GetPodStatus answers NotFound and the provider must synthesize.
	if len(f.createFIFO) > 0 {
		var resp *runtimev1.CreatePodResponse
		resp, f.createFIFO = f.createFIFO[0], f.createFIFO[1:]
		return resp, nil
	}
	f.created[box.GetPodId()] = box
	if f.known == nil {
		f.known = map[string]bool{}
	}
	f.known[box.GetPodId()] = true
	return &runtimev1.CreatePodResponse{Status: f.statusLocked(box.GetPodId())}, nil
}

// UpdatePod counts the RPC and refuses it: the fake serves no in-place update,
// so a test can tell "the provider called the runtime and the call failed" apart
// from "the provider never called the runtime at all".
func (f *fakeRuntimeServer) UpdatePod(_ context.Context, _ *runtimev1.UpdatePodRequest) (*runtimev1.UpdatePodResponse, error) {
	f.mu.Lock()
	f.updateCalls++
	f.mu.Unlock()
	return nil, errors.New("fake runtime serves no UpdatePod")
}

func (f *fakeRuntimeServer) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	f.mu.Lock()
	f.checkKnownLocked("DeletePod", req.GetPodId())
	f.deleteCalls++
	f.deleteIDs = append(f.deleteIDs, req.GetPodId())
	f.lastGrace = req.GetGracePeriodSeconds()
	f.graces = append(f.graces, req.GetGracePeriodSeconds())
	end, _ := ctx.Deadline()
	f.stopEnds = append(f.stopEnds, end)
	var qerr error
	if len(f.deleteFIFO) > 0 {
		qerr, f.deleteFIFO = f.deleteFIFO[0], f.deleteFIFO[1:]
	}
	if qerr == nil {
		delete(f.created, req.GetPodId())
	}
	hold := f.deleteHold
	f.mu.Unlock()
	// Held OUTSIDE the lock: a test parks the provider inside this RPC to assert
	// what it had already done before issuing it.
	if hold != nil {
		<-hold
	}
	if qerr != nil {
		return nil, qerr
	}
	return &runtimev1.DeletePodResponse{}, nil
}

func (f *fakeRuntimeServer) GetPodStatus(_ context.Context, req *runtimev1.GetPodStatusRequest) (*runtimev1.GetPodStatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.statusFIFO) > 0 {
		var err error
		err, f.statusFIFO = f.statusFIFO[0], f.statusFIFO[1:]
		return nil, err
	}
	if _, ok := f.created[req.GetPodId()]; !ok {
		return &runtimev1.GetPodStatusResponse{
			Error: &rpcstatus.Status{Code: int32(codes.NotFound), Message: "not found"},
		}, nil
	}
	return &runtimev1.GetPodStatusResponse{Status: f.statusLocked(req.GetPodId())}, nil
}

// WatchPodStatus emits the current snapshot for every tracked pod, then blocks
// until the stream context ends (the fake never pushes further transitions).
func (f *fakeRuntimeServer) WatchPodStatus(_ *runtimev1.WatchPodStatusRequest, stream grpc.ServerStreamingServer[runtimev1.PodStatusEvent]) error {
	f.mu.Lock()
	var evs []*runtimev1.PodStatusEvent
	for id := range f.created {
		evs = append(evs, &runtimev1.PodStatusEvent{
			Type:   runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_ADDED,
			Status: f.statusLocked(id),
		})
	}
	f.mu.Unlock()
	for _, ev := range evs {
		if err := stream.Send(ev); err != nil {
			return err
		}
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

// statusLocked renders a Running status whose StartTime regenerates each call
// (mimicking runtimed's lossy renderer) so the provider's STABLE-StartTime
// handling is actually exercised.
func (f *fakeRuntimeServer) statusLocked(id string) *runtimev1.PodStatus {
	if f.stopped[id]["c0"] {
		// The one container was stopped: runtimed renders it Terminated with the
		// reaped SIGKILL and its generic reason, and the pod's mains-only phase
		// Failed.
		return &runtimev1.PodStatus{
			PodId:     id,
			Phase:     runtimev1.PodPhase_POD_PHASE_FAILED,
			PodIp:     "10.0.0.5",
			StartTime: timestamppb.New(time.Now()),
			ContainerStatuses: []*runtimev1.ContainerStatus{{
				Name:  "c0",
				Image: "web",
				State: &runtimev1.ContainerState{
					Terminated: &runtimev1.ContainerStateTerminated{
						ExitCode:   137,
						Reason:     "Error",
						StartedAt:  timestamppb.New(f.started),
						FinishedAt: timestamppb.New(f.started.Add(time.Second)),
					},
				},
			}},
			Conditions: f.conditions[id],
		}
	}
	return &runtimev1.PodStatus{
		PodId: id,
		Phase: runtimev1.PodPhase_POD_PHASE_RUNNING,
		PodIp: "10.0.0.5",
		// Deliberately "now" each call — the provider must NOT surface this.
		StartTime: timestamppb.New(time.Now()),
		ContainerStatuses: []*runtimev1.ContainerStatus{{
			Name:  "c0",
			Image: "web",
			Ready: true,
			State: &runtimev1.ContainerState{
				Running: &runtimev1.ContainerStateRunning{StartedAt: timestamppb.New(f.started)},
			},
		}},
		Conditions: f.conditions[id],
	}
}

func newRuntimedFake(t *testing.T) (*runtimedRuntime, *fakeRuntimeServer) {
	t.Helper()
	f := newFakeRuntimeServer()
	r := newRuntimedWith(f, RuntimedConfig{NodeName: "n", NodeIP: "192.168.1.10", Root: t.TempDir(), PodLogsDir: t.TempDir()}, nil, nil)
	return r, f
}

// TestRuntimedDeniesHelperSocket proves the provider stamps the configured
// denied unix-socket paths (the root k3sm-netd helper) onto every pod's
// SandboxProfile, so a same-uid (_k3sm) pod cannot connect() the privileged
// daemon socket.
//
// It asserts CONTAINMENT, not equality: the configured list extends a base
// deny-set the provider derives for itself, so the profile legitimately carries
// more paths than the caller named. The base set is asserted — against the
// rendered SBPL — by TestRuntimedSocketDeniedToPods; this test owns only the
// caller-supplied half.
func TestRuntimedDeniesHelperSocket(t *testing.T) {
	const sock = "/var/lib/k3sm/run/netd.sock"
	f := newFakeRuntimeServer()
	r := newRuntimedWith(f, RuntimedConfig{
		NodeName: "n",
		NodeIP:   "192.168.1.10",
		Root:     t.TempDir(), PodLogsDir: t.TempDir(),
		DeniedUnixSocketPaths: []string{sock},
	}, nil, nil)

	box, err := r.buildBox(context.Background(), runtimedPod("default", "web"), "192.168.1.10")
	if err != nil {
		t.Fatalf("buildBox: %v", err)
	}
	got := box.GetSandboxProfile().GetDeniedUnixSocketPaths()
	if !slices.Contains(got, sock) {
		t.Errorf("DeniedUnixSocketPaths = %v, want it to contain %q", got, sock)
	}
}

// TestBuildBoxResolvesTheServiceAccountThroughTheOneHelper pins the downward
// API's spec.serviceAccountName at the translate boundary: a pod the apiserver's
// admission stamped reads its own account, and a pod that reaches the provider
// with the field unset reads "default", the same answer the token binding gives
// (podServiceAccount), never an empty string a workload would take as a value.
//
// Fails-before: the translate site copied the bare spec field, so the unset row
// resolved to "".
func TestBuildBoxResolvesTheServiceAccountThroughTheOneHelper(t *testing.T) {
	for _, tc := range []struct {
		name, spec, want string
	}{
		{name: "stamped by admission", spec: "api-sa", want: "api-sa"},
		{name: "unset on the pod", spec: "", want: defaultServiceAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeRuntimeServer()
			r := newRuntimedWith(f, RuntimedConfig{NodeName: "n", NodeIP: "192.168.1.10", Root: t.TempDir(), PodLogsDir: t.TempDir()}, nil, nil)
			pod := runtimedPod("default", "web")
			pod.Spec.ServiceAccountName = tc.spec
			pod.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "SA", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.serviceAccountName"}}}}

			box, err := r.buildBox(context.Background(), pod, "192.168.1.10")
			if err != nil {
				t.Fatalf("buildBox: %v", err)
			}
			var got string
			for _, e := range box.GetContainers()[0].GetEnv() {
				if e.GetName() == "SA" {
					got = e.GetValue()
				}
			}
			if got != tc.want {
				t.Errorf("downward spec.serviceAccountName = %q, want %q", got, tc.want)
			}
		})
	}
}

func runtimedPod(ns, name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-" + name)},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "c0", Image: "registry/web:latest", Command: []string{"/web"}}},
		},
	}
}

// TestRuntimedCreateRunning is the unit-level proof that a pod handed to the
// runtimed-backed provider comes back Running with the gate-filling PodBox sent
// to the runtime.
func TestRuntimedCreateRunning(t *testing.T) {
	r, f := newRuntimedFake(t)
	pod := runtimedPod("default", "web")
	if err := r.CreatePod(context.Background(), pod); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}

	st, err := r.GetPodStatus(context.Background(), "default", "web")
	if err != nil {
		t.Fatalf("GetPodStatus: %v", err)
	}
	if st.Phase != corev1.PodRunning {
		t.Fatalf("phase = %s, want Running", st.Phase)
	}
	if st.HostIP != "192.168.1.10" {
		t.Errorf("HostIP = %q, want the node IP", st.HostIP)
	}

	box := f.created["uid-web"]
	if box.GetSandboxProfile() == nil || box.GetSignaturePolicy() == runtimev1.SignaturePolicy_SIGNATURE_POLICY_UNSPECIFIED {
		t.Error("PodBox sent to runtime did not fill the fail-closed gate")
	}
}

// TestRuntimedStableStartTime verifies the StartTime is stable across snapshots
// even though the fake regenerates it every call.
func TestRuntimedStableStartTime(t *testing.T) {
	r, _ := newRuntimedFake(t)
	pod := runtimedPod("default", "web")
	if err := r.CreatePod(context.Background(), pod); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
	st1, _ := r.GetPodStatus(context.Background(), "default", "web")
	time.Sleep(10 * time.Millisecond)
	st2, _ := r.GetPodStatus(context.Background(), "default", "web")
	if st1.StartTime == nil || st2.StartTime == nil {
		t.Fatal("StartTime must be set")
	}
	if !st1.StartTime.Equal(st2.StartTime) {
		t.Errorf("StartTime changed between snapshots: %v vs %v (must be stable)", st1.StartTime, st2.StartTime)
	}
}

// TestRuntimedGetPodNotFound confirms an unknown pod surfaces NotFound.
func TestRuntimedGetPodNotFound(t *testing.T) {
	r, _ := newRuntimedFake(t)
	if _, err := r.GetPodStatus(context.Background(), "default", "nope"); err == nil {
		t.Fatal("want error for unknown pod")
	}
}

// TestRuntimedWatchFires verifies Watch drives the callback off the runtime
// stream (the snapshot emitted on subscribe).
func TestRuntimedWatchFires(t *testing.T) {
	r, _ := newRuntimedFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := r.CreatePod(ctx, runtimedPod("default", "web")); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}

	got := make(chan *corev1.Pod, 8)
	r.Watch(ctx, func(p *corev1.Pod) { got <- p })

	select {
	case p := <-got:
		if p.Name != "web" {
			t.Fatalf("watch delivered pod %q, want web", p.Name)
		}
		if p.Status.Phase != corev1.PodRunning {
			t.Fatalf("watched pod phase = %s, want Running", p.Status.Phase)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch callback did not fire within 3s")
	}
}

// TestRuntimedDeleteForgets confirms DeletePod is idempotent and forgets the pod.
func TestRuntimedDeleteForgets(t *testing.T) {
	r, _ := newRuntimedFake(t)
	pod := runtimedPod("default", "web")
	if err := r.CreatePod(context.Background(), pod); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
	if err := r.DeletePod(context.Background(), pod); err != nil {
		t.Fatalf("DeletePod #1: %v", err)
	}
	if err := r.DeletePod(context.Background(), pod); err != nil {
		t.Fatalf("DeletePod #2 (idempotent): %v", err)
	}
	if _, err := r.GetPodStatus(context.Background(), "default", "web"); err == nil {
		t.Fatal("want NotFound after delete")
	}
}

// TestRuntimedStatsSummaryFootprint proves that GetStatsSummary
// reports the runtimed working-set footprint: a fake PodMetrics value flows into
// the Summary API the kubelet serves (kubectl top reads it).
func TestRuntimedStatsSummaryFootprint(t *testing.T) {
	r, f := newRuntimedFake(t)
	pod := runtimedPod("default", "web")
	if err := r.CreatePod(context.Background(), pod); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
	f.mu.Lock()
	f.footprint["uid-web"] = 256 << 20 // 256 MiB
	f.mu.Unlock()

	summary, err := r.StatsSummary(context.Background())
	if err != nil {
		t.Fatalf("StatsSummary: %v", err)
	}
	if summary.Node.NodeName != "n" {
		t.Errorf("node name = %q, want n", summary.Node.NodeName)
	}
	if len(summary.Pods) != 1 {
		t.Fatalf("want 1 pod stat, got %d", len(summary.Pods))
	}
	ps := summary.Pods[0]
	if ps.PodRef.Name != "web" || ps.PodRef.Namespace != "default" {
		t.Errorf("podRef = %+v, want web/default", ps.PodRef)
	}
	if ps.Memory == nil || ps.Memory.WorkingSetBytes == nil || *ps.Memory.WorkingSetBytes != 256<<20 {
		t.Fatalf("pod memory working set = %v, want %d", ps.Memory, 256<<20)
	}
	// The pod-level footprint is attributed to the first container so a
	// container-summing consumer (metrics-server) gets the right total.
	if len(ps.Containers) != 1 || ps.Containers[0].Memory == nil || *ps.Containers[0].Memory.WorkingSetBytes != 256<<20 {
		t.Errorf("container memory not attributed to first container: %+v", ps.Containers)
	}
}

// TestRuntimedStatsSummaryUnsampled confirms a pod without a footprint (no memory
// limit ⇒ no sampler) is omitted from the summary rather than reported as zero.
func TestRuntimedStatsSummaryUnsampled(t *testing.T) {
	r, _ := newRuntimedFake(t)
	if err := r.CreatePod(context.Background(), runtimedPod("default", "web")); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
	summary, err := r.StatsSummary(context.Background())
	if err != nil {
		t.Fatalf("StatsSummary: %v", err)
	}
	if len(summary.Pods) != 0 {
		t.Errorf("want no pod stats for an unsampled pod, got %d", len(summary.Pods))
	}
}

// TestStatsSummaryFromListPodStats proves that GetStatsSummary
// builds the kubelet Summary from the typed ListPodStats RPC (not the in-proc
// PodMetrics path): a fake ListPodStats footprint flows through the wire contract
// into the Summary's working-set (pod + per-container), and the stable per-pod
// StartTime comes from the provider's own bookkeeping. Driven through the
// VKProvider.GetStatsSummary entrypoint kubectl top hits.
func TestStatsSummaryFromListPodStats(t *testing.T) {
	r, f := newRuntimedFake(t)
	pod := runtimedPod("default", "web")
	if err := r.CreatePod(context.Background(), pod); err != nil {
		t.Fatalf("CreatePod: %v", err)
	}
	f.mu.Lock()
	f.footprint["uid-web"] = 256 << 20 // 256 MiB
	f.mu.Unlock()

	v := NewVKProvider(r, "n")
	summary, err := v.GetStatsSummary(context.Background())
	if err != nil {
		t.Fatalf("GetStatsSummary: %v", err)
	}
	if summary.Node.NodeName != "n" {
		t.Errorf("node name = %q, want n", summary.Node.NodeName)
	}
	if len(summary.Pods) != 1 {
		t.Fatalf("want 1 pod stat from ListPodStats, got %d", len(summary.Pods))
	}
	ps := summary.Pods[0]
	if ps.PodRef.Name != "web" || ps.PodRef.Namespace != "default" || ps.PodRef.UID != "uid-web" {
		t.Errorf("podRef = %+v, want web/default/uid-web", ps.PodRef)
	}
	// footprint → working-set: the ri_phys_footprint the RPC carries is the kubectl
	// top working set, at the pod level and attributed per container.
	if ps.Memory == nil || ps.Memory.WorkingSetBytes == nil || *ps.Memory.WorkingSetBytes != 256<<20 {
		t.Fatalf("pod working-set = %v, want %d (footprint→working-set)", ps.Memory, 256<<20)
	}
	if len(ps.Containers) != 1 || ps.Containers[0].Memory == nil || ps.Containers[0].Memory.WorkingSetBytes == nil || *ps.Containers[0].Memory.WorkingSetBytes != 256<<20 {
		t.Errorf("container working-set not built from ListPodStats: %+v", ps.Containers)
	}
	// StartTime comes from the provider's stable bookkeeping, not the sample.
	if ps.StartTime.IsZero() {
		t.Error("pod StartTime should come from the provider's stable bookkeeping")
	}
}

// TestRuntimedDeleteGrace is the proof for the SIGTERM→SIGKILL grace: the
// pod's terminationGracePeriodSeconds is passed through to runtimed, and the k8s
// 30s default is applied when unset (runtimed treats 0 as immediate-kill).
func TestRuntimedDeleteGrace(t *testing.T) {
	tests := []struct {
		name      string
		grace     *int64
		wantGrace int64
	}{
		{"unset defaults to 30", nil, 30},
		{"explicit 10 passed through", ptr(int64(10)), 10},
		{"explicit 1 floored to 2", ptr(int64(1)), 2},
		{"spec 0 floored to 2", ptr(int64(0)), 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, f := newRuntimedFake(t)
			pod := runtimedPod("default", "web")
			pod.Spec.TerminationGracePeriodSeconds = tt.grace
			if err := r.CreatePod(context.Background(), pod); err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			if err := r.DeletePod(context.Background(), pod); err != nil {
				t.Fatalf("DeletePod: %v", err)
			}
			f.mu.Lock()
			got := f.lastGrace
			f.mu.Unlock()
			if got != tt.wantGrace {
				t.Errorf("DeletePod grace = %d, want %d", got, tt.wantGrace)
			}
		})
	}
}

// TestVMBackendAvailableFromInfo covers the pure GetRuntimeInfo->vm-capability
// mapping the node uses to set the k3sm.io/virtualization label: the
// VMBackendAvailable condition TRUE => capable; FALSE, a missing condition (an
// older runtimed that predates the vm condition), or a nil response => NOT capable (fail-closed,
// so a probe/skew miss never FALSELY advertises a node as vm-schedulable).
//
// The three capability readers are consolidated into nodeCapabilitiesFromInfo, so
// this proof reads the VMBackend field of that mapper — same assertions,
// same fail-closed verdicts, one mapper. The condition Types come from the IMPORTED
// runtimed constants (never restated literals), for the same reason the mapper imports
// them: a producer/consumer rename must be a compile error here, not a permanently
// false capability verdict. runtimed's own tests pin those constants to their wire
// values.
func TestVMBackendAvailableFromInfo(t *testing.T) {
	cond := func(typ string, st runtimev1.ConditionStatus) *runtimev1.RuntimeCondition {
		return &runtimev1.RuntimeCondition{Type: typ, Status: st}
	}
	cases := []struct {
		name string
		info *runtimev1.GetRuntimeInfoResponse
		want bool
	}{
		{"vm available", &runtimev1.GetRuntimeInfoResponse{Conditions: []*runtimev1.RuntimeCondition{
			cond(runtimed.ConditionSandboxBackend, runtimev1.ConditionStatus_CONDITION_STATUS_TRUE),
			cond(runtimed.ConditionVMBackendAvailable, runtimev1.ConditionStatus_CONDITION_STATUS_TRUE),
		}}, true},
		{"vm unavailable", &runtimev1.GetRuntimeInfoResponse{Conditions: []*runtimev1.RuntimeCondition{
			cond(runtimed.ConditionVMBackendAvailable, runtimev1.ConditionStatus_CONDITION_STATUS_FALSE),
		}}, false},
		{"condition missing (older runtimed, before the condition existed)", &runtimev1.GetRuntimeInfoResponse{Conditions: []*runtimev1.RuntimeCondition{
			cond(runtimed.ConditionSandboxBackend, runtimev1.ConditionStatus_CONDITION_STATUS_TRUE),
		}}, false},
		{"nil response", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nodeCapabilitiesFromInfo(tc.info).VMBackend; got != tc.want {
				t.Errorf("nodeCapabilitiesFromInfo(...).VMBackend = %v, want %v", got, tc.want)
			}
		})
	}
}
