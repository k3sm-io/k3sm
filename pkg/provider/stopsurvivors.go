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
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// errStopSurvivors reports a stop the runtime carried out to its end while a process of
// the pod, or its vm helper, may still be running. The pod is not stopped.
var errStopSurvivors = errors.New("the pod's stop ended with something of the pod possibly still running")

// podStops is what the provider knows of the runtime DeletePod calls in flight for one
// pod id. Guarded by runtimedRuntime.mu.
type podStops struct {
	// calls are the calls the runtime has not answered yet.
	calls []*stopCall
	// open counts the calls that have not ended: those in calls, and those answered that
	// still wait for others.
	open int
	// held is the last status the runtime reported during the calls that reads as a
	// stopped pod (readsStopped). It is published once the calls have all succeeded.
	held *runtimev1.PodStatus
}

// stopCall is one runtime DeletePod in flight.
type stopCall struct {
	// answered is closed once the runtime has answered and what it said of survivors is
	// recorded, before the call waits for any other.
	answered chan struct{}
	// nodeSide is the track a node-side stop (a deadline's or an eviction's) is of, else
	// nil.
	nodeSide *podTrack
}

// stopCaller says which stop a runtime DeletePod serves (stopRuntimePod).
type stopCaller int

const (
	// teardownStop is a delete's stop, or the orphan reaper's (teardownPod).
	teardownStop stopCaller = iota
	// nodeStop is a node-side stop: an active deadline's or an eviction's.
	nodeStop
	// lateStop is the delete of what a late create built (compensatingStop).
	lateStop
)

// stopRuntimePod is the provider's one call of the runtime's DeletePod. Nil means the
// runtime stopped the pod and nothing of it is left.
//
// The runtime answers a teardown that left survivors with a nil gRPC error and an error
// in the reply, and it has forgotten the pod by then: a second DeletePod answers success
// and proves nothing. So the first such reply is recorded (noteStopSurvivors), and from
// then on no success of the id is taken for a stop: every later call that succeeds returns
// errStopSurvivors too. A caller that would only be retrying asks stopSurvivorsLeft and
// does not call at all.
//
// THE PUBLISHED STATUS WAITS FOR THE REPLY. The runtime forgets the pod as its DeletePod
// begins and publishes its DELETED event, phase Succeeded, before it answers. Virtual
// Kubelet removes a pod being deleted from the apiserver as soon as its status has no
// running container, without asking the provider. So until the reply a status that reads
// as stopped is held back (emit), and the readers report the status taken here, before the
// call (holdLiveStatus). A success publishes what was held; any other end drops it. A stop
// that failed without a definite refusal may have happened, so the status stays then too,
// until the runtime reports the pod again (observedLive).
//
// A call takes no success for a stop before every other call of the id in flight has
// answered, whichever began first: the runtime tells one caller of the survivors and
// answers any that reaches it behind that one with success. Each call records what it was
// told and counts as answered BEFORE it waits, so two calls never wait for each other. Two kinds
// of call do not wait here:
//
//   - A teardown leaves a node-side stop of its own track to awaitNodeStop, which can cut
//     that stop's grace, and then asks stopSurvivorsLeft again (teardownPod).
//   - A lateStop waits for none, as the delete it is behind can outlast it and nothing is
//     released while it is counted (inFlightLocked). It takes no status first either, as
//     its guest was never reported.
//
// An older runtime words the survivors reply with the reason INTERNAL and the code
// Internal, and has no other use for either in this reply. Any other error in the reply is
// returned as the gRPC error it embeds.
func (r *runtimedRuntime) stopRuntimePod(ctx context.Context, pod *corev1.Pod, grace int64, caller stopCaller) error {
	id := string(pod.UID)
	t := r.trackByID(id)
	call := &stopCall{answered: make(chan struct{})}
	if caller == nodeStop {
		call.nodeSide = t
	}
	r.beginStopCall(id, call)
	if caller != lateStop {
		r.holdLiveStatus(ctx, pod, t)
	}

	err := r.askRuntimeStop(ctx, id, grace)
	if errors.Is(err, errStopSurvivors) {
		r.noteStopSurvivors(pod, t)
	}
	others := r.answerStopCall(id, call)
	if err == nil && caller != lateStop {
		err = awaitStopCalls(ctx, others, caller, t)
	}
	if err == nil {
		// Another call may have been the one told of the survivors.
		if err = r.stopSurvivorsLeft(id); err != nil {
			r.noteStopSurvivors(pod, t)
		}
	}
	if caller != lateStop {
		t.releaseLiveStatus(err != nil && !stopNotIssued(err))
	}
	if held := r.endStopCall(id, err); held != nil {
		r.emit(held)
	}
	return err
}

// awaitStopCalls waits until the runtime has answered others, the calls in flight beside
// one that caller made of t, or ctx ends. A teardown skips the node-side stop of t.
func awaitStopCalls(ctx context.Context, others []*stopCall, caller stopCaller, t *podTrack) error {
	for _, other := range others {
		if caller == teardownStop && t != nil && other.nodeSide == t {
			continue
		}
		select {
		case <-other.answered:
		case <-ctx.Done():
			return status.FromContextError(ctx.Err()).Err()
		}
	}
	return nil
}

// askRuntimeStop makes the RPC and reads its first reply.
func (r *runtimedRuntime) askRuntimeStop(ctx context.Context, id string, grace int64) error {
	resp, err := r.rt.DeletePod(ctx, &runtimev1.DeletePodRequest{PodId: id, GracePeriodSeconds: grace})
	if err != nil {
		return err
	}
	e, reason := resp.GetError(), resp.GetFailureReason()
	switch {
	case reason == runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS,
		e != nil && reason == runtimev1.FailureReason_FAILURE_REASON_INTERNAL,
		e.GetCode() == int32(codes.Internal):
		return fmt.Errorf("%w: %s (%s)", errStopSurvivors, e.GetMessage(), reason)
	case e.GetCode() != int32(codes.OK):
		return status.ErrorProto(e)
	}
	return nil
}

// beginStopCall counts call, a runtime DeletePod of pod id about to be made.
func (r *runtimedRuntime) beginStopCall(id string, call *stopCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stops := r.stopCalls[id]
	if stops == nil {
		if r.stopCalls == nil {
			r.stopCalls = map[string]*podStops{}
		}
		stops = &podStops{}
		r.stopCalls[id] = stops
	}
	stops.calls = append(stops.calls, call)
	stops.open++
}

// answerStopCall marks call answered, once what the runtime said of survivors is recorded,
// and returns the calls the runtime has still to answer. One that begins later cannot have
// made this one's answer untrue: it reaches the runtime behind it.
func (r *runtimedRuntime) answerStopCall(id string, call *stopCall) []*stopCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	stops := r.stopCalls[id]
	stops.calls = slices.DeleteFunc(stops.calls, func(c *stopCall) bool { return c == call })
	close(call.answered)
	return slices.Clone(stops.calls)
}

// endStopCall ends the count of an answered call that ended with err, and returns the held
// status to publish, if this was the last call open and none failed since it was held.
func (r *runtimedRuntime) endStopCall(id string, err error) *runtimev1.PodStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	stops := r.stopCalls[id]
	stops.open--
	if err != nil {
		stops.held = nil
	}
	if stops.open != 0 {
		return nil
	}
	delete(r.stopCalls, id)
	return stops.held
}

// withholdLocked reports whether rs, a status the runtime reported of pod id, must not be
// published: something of the pod may still run after its stop, so what the runtime says of
// it is that stop's, or a stop is in flight and rs reads as a stopped pod, in which case it
// is held for the reply. The caller holds r.mu.
func (r *runtimedRuntime) withholdLocked(id string, rs *runtimev1.PodStatus) bool {
	if r.stopSurvivorsLeftLocked(id) {
		return true
	}
	stops := r.stopCalls[id]
	if stops == nil || !readsStopped(rs) {
		return false
	}
	stops.held = rs
	return true
}

// readsStopped reports whether Virtual Kubelet would take a pod with status rs for one with
// nothing running: a terminal phase, or every container terminated or waiting.
func readsStopped(rs *runtimev1.PodStatus) bool {
	switch rs.GetPhase() {
	case runtimev1.PodPhase_POD_PHASE_SUCCEEDED, runtimev1.PodPhase_POD_PHASE_FAILED:
		return true
	}
	return !slices.ContainsFunc(rs.GetContainerStatuses(), func(cs *runtimev1.ContainerStatus) bool {
		return cs.GetState().GetTerminated() == nil && cs.GetState().GetWaiting() == nil
	})
}

// holdLiveStatus makes t report the status it has now for as long as a stop of it is in
// flight, until the releaseLiveStatus each call pairs with it. It takes none when t is nil
// or terminal, or already keeps one: another call's, its node-side stop's or a failed one's.
//
// The status is assembled without the observations of buildStatus: the pod's workers were
// just cancelled, and an exit seen here must not schedule a restart.
func (r *runtimedRuntime) holdLiveStatus(ctx context.Context, pod *corev1.Pod, t *podTrack) {
	if t == nil {
		return
	}
	t.restartMu.Lock()
	t.liveHolds++
	taken := t.evicted != nil || t.stoppingLive != nil
	t.restartMu.Unlock()
	if taken {
		return
	}

	live := pod.Status.DeepCopy()
	resp, err := r.rt.GetPodStatus(ctx, &runtimev1.GetPodStatusRequest{PodId: string(pod.UID)})
	if err == nil {
		tracked := r.trackPod(t).DeepCopy()
		rs := resp.GetStatus()
		if resp.GetError().GetCode() != int32(codes.OK) {
			rs = r.synthesizedStatus(tracked, t)
		}
		st := r.assembleStatus(tracked, t, rs, r.proberFor(string(pod.UID)))
		live = &st
	}
	if live.Phase == "" {
		return
	}
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.evicted != nil || t.stoppingLive != nil {
		return
	}
	t.stoppingLive = live
	t.heldLive = live
}

// releaseLiveStatus ends one holdLiveStatus. The status holdLiveStatus took goes with the
// last hold, unless a call set keep or a node-side stop has put its own in its place. The
// epoch moves so that a runtime read issued before the stop cannot drop one that stays
// (observedLive). t may be nil.
func (t *podTrack) releaseLiveStatus(keep bool) {
	if t == nil {
		return
	}
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	t.liveHolds--
	t.stopEpoch++
	if keep {
		t.heldLive = nil
	}
	if t.liveHolds != 0 {
		return
	}
	if t.heldLive != nil && t.stoppingLive == t.heldLive {
		t.stoppingLive = nil
	}
	t.heldLive = nil
}

// observeForgotten takes down the transport override of a vm pod that the runtime no longer
// knows though its stop failed. The pod keeps its last status then, so the read that found
// it gone does not reach buildStatus, which would. While a stop is in flight the guest may
// still be in its grace, so the override stays.
func (r *runtimedRuntime) observeForgotten(pod *corev1.Pod, t *podTrack) {
	t.restartMu.Lock()
	inFlight := t.stopping || t.liveHolds != 0
	t.restartMu.Unlock()
	if !inFlight {
		r.observeTransport(pod, nil)
	}
}

// noteStopSurvivors records that a stop of pod left something that may still run, and
// tells the pod's owner: one Warning Event, at the first stop that says so, and a message
// on the status the pod keeps (keepSurvivorStatus). t may be nil.
//
// A vm pod's override drops: the runtime no longer watches the guest's lease, and the
// lease can go to another guest.
func (r *runtimedRuntime) noteStopSurvivors(pod *corev1.Pod, t *podTrack) {
	id := string(pod.UID)
	r.mu.Lock()
	known := r.stopSurvivorsLeftLocked(id)
	if r.stopSurvivors == nil {
		r.stopSurvivors = map[string]struct{}{}
	}
	r.stopSurvivors[id] = struct{}{}
	r.mu.Unlock()
	t.keepSurvivorStatus(pod)
	if known {
		return
	}
	r.transport.drop(id)
	r.recorder.Event(pod, corev1.EventTypeWarning, reasonPodStopIncomplete, msgStopSurvivorsOnNode)
}

// stopSurvivorsLeft returns errStopSurvivors when a stop of pod id left survivors, else
// nil.
func (r *runtimedRuntime) stopSurvivorsLeft(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopSurvivorsLeftLocked(id) {
		return errStopSurvivors
	}
	return nil
}

// stopSurvivorsLeftLocked reports whether a stop of pod id left survivors. The caller
// holds r.mu.
func (r *runtimedRuntime) stopSurvivorsLeftLocked(id string) bool {
	_, left := r.stopSurvivors[id]
	return left
}

// keepSurvivorStatus makes t report its last live status, with a message that says why,
// after a stop that left survivors: the runtime has forgotten the pod, which would
// otherwise read as one being created. The status is the one taken before the stop, else
// the one pod, the caller's, carries, else a bare Running, since something of the pod may
// be. One container of it reads as running (keepOneRunning). A terminal status stands. t
// may be nil.
func (t *podTrack) keepSurvivorStatus(pod *corev1.Pod) {
	if t == nil {
		return
	}
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.evicted != nil {
		return
	}
	if t.stoppingLive == nil {
		t.stoppingLive = pod.Status.DeepCopy()
		if t.stoppingLive.Phase == "" {
			t.stoppingLive.Phase = corev1.PodRunning
		}
	}
	keepOneRunning(t.stoppingLive, pod)
	t.stoppingLive.Message = msgStopSurvivorsOnNode
	t.stopEpoch++
}

// keepOneRunning makes st, the status of a pod whose stop left survivors, report one
// container Running and not ready when it reports none running, as after an exit in a
// preStop hook. Virtual Kubelet would remove such a pod from the apiserver, if it is being
// deleted, while something of it may still run.
//
// It passes over a container that pod's own status, the apiserver's, reports exited for
// good: the apiserver refuses a status that takes such an exit back. With no other
// container st stays as it is.
func keepOneRunning(st *corev1.PodStatus, pod *corev1.Pod) {
	if slices.ContainsFunc(st.ContainerStatuses, func(cs corev1.ContainerStatus) bool {
		return cs.State.Terminated == nil && cs.State.Waiting == nil
	}) {
		return
	}
	named := func(css []corev1.ContainerStatus, name string) int {
		return slices.IndexFunc(css, func(cs corev1.ContainerStatus) bool { return cs.Name == name })
	}
	for _, c := range pod.Spec.Containers {
		if i := named(pod.Status.ContainerStatuses, c.Name); i >= 0 {
			exit := pod.Status.ContainerStatuses[i].State.Terminated
			if exit != nil && !shouldRestartOnExit(effectivePodRestartPolicy(pod), c.RestartPolicy, exit) {
				continue
			}
		}
		i := named(st.ContainerStatuses, c.Name)
		if i < 0 {
			i = len(st.ContainerStatuses)
			st.ContainerStatuses = append(st.ContainerStatuses, corev1.ContainerStatus{Name: c.Name, Image: c.Image})
		}
		cs := &st.ContainerStatuses[i]
		running := &corev1.ContainerStateRunning{}
		if exit := cs.State.Terminated; exit != nil {
			running.StartedAt = exit.StartedAt
		}
		cs.State = corev1.ContainerState{Running: running}
		cs.Ready = false
		st.Phase = corev1.PodRunning
		return
	}
}
