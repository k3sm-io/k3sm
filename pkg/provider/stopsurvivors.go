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
	// calls are the calls in flight, in the order they began. Each channel is closed once
	// its call has answered and what it said of survivors is recorded.
	calls []chan struct{}
	// held is the last status the runtime reported during the calls that reads as a
	// stopped pod (readsStopped). It is published once the calls have all succeeded.
	held *runtimev1.PodStatus
}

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
// call (holdLiveStatus). A success publishes what was held; any other end drops it.
//
// A call takes no success for a stop before every call of the id that began earlier has
// answered: the runtime tells one caller of the survivors, and answers a call that comes
// just behind that one with success. late is the delete of what a late create built. It
// neither waits, as the delete it is behind can outlast it and nothing is released while it
// is counted (inFlightLocked), nor takes a status first, as its guest was never reported.
//
// An older runtime words the survivors reply with the reason INTERNAL and the code
// Internal, and has no other use for either in this reply. Any other error in the reply is
// returned as the gRPC error it embeds.
func (r *runtimedRuntime) stopRuntimePod(ctx context.Context, pod *corev1.Pod, grace int64, late bool) error {
	id := string(pod.UID)
	answered, earlier := r.beginStopCall(id)
	t := r.trackByID(id)
	var live *corev1.PodStatus
	if !late {
		live = r.holdLiveStatus(ctx, pod, t)
	}

	err := r.askRuntimeStop(ctx, id, grace)
	if !late {
		for _, ch := range earlier {
			if err != nil {
				break
			}
			select {
			case <-ch:
			case <-ctx.Done():
				err = status.FromContextError(ctx.Err()).Err()
			}
		}
	}
	if err == nil {
		err = r.stopSurvivorsLeft(id)
	}
	survivors := errors.Is(err, errStopSurvivors)
	if survivors {
		r.noteStopSurvivors(pod, t)
	}
	if !late {
		t.releaseLiveStatus(live, survivors)
	}
	if held := r.endStopCall(id, answered, err); held != nil {
		r.emit(held)
	}
	return err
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

// beginStopCall counts a runtime DeletePod of pod id about to be made. It returns the
// call's own channel, for endStopCall, and those of the calls already in flight.
func (r *runtimedRuntime) beginStopCall(id string) (answered chan struct{}, earlier []chan struct{}) {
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
	earlier = slices.Clone(stops.calls)
	answered = make(chan struct{})
	stops.calls = append(stops.calls, answered)
	return answered, earlier
}

// endStopCall ends the count of a call that ended with err, and returns the held status to
// publish, if this was the last call in flight and none failed since it was held.
func (r *runtimedRuntime) endStopCall(id string, answered chan struct{}, err error) *runtimev1.PodStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer close(answered)
	stops := r.stopCalls[id]
	stops.calls = slices.DeleteFunc(stops.calls, func(ch chan struct{}) bool { return ch == answered })
	if err != nil {
		stops.held = nil
	}
	if len(stops.calls) != 0 {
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
// flight, and returns that status for releaseLiveStatus. It returns nil when there is
// nothing to take: t is nil or terminal, or it already keeps one, its node-side stop's.
//
// The status is assembled without the observations of buildStatus: the pod's workers were
// just cancelled, and an exit seen here must not schedule a restart.
func (r *runtimedRuntime) holdLiveStatus(ctx context.Context, pod *corev1.Pod, t *podTrack) *corev1.PodStatus {
	if t == nil {
		return nil
	}
	t.restartMu.Lock()
	t.liveHolds++
	taken := t.evicted != nil || t.stoppingLive != nil
	t.restartMu.Unlock()
	if taken {
		return nil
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
		return nil
	}
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.evicted != nil || t.stoppingLive != nil {
		return nil
	}
	t.stoppingLive = live
	return live
}

// releaseLiveStatus ends holdLiveStatus. The status goes unless keep is set or a node-side
// stop has put its own in its place. The epoch moves so that a runtime read issued before
// the stop cannot drop one that stays (observedLive). t may be nil.
func (t *podTrack) releaseLiveStatus(live *corev1.PodStatus, keep bool) {
	if t == nil {
		return
	}
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	t.liveHolds--
	t.stopEpoch++
	if !keep && live != nil && t.stoppingLive == live {
		t.stoppingLive = nil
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
	t.keepSurvivorStatus(pod.Status)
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
// last, the one the caller's pod carries, else a bare Running, since something of the pod
// may be. A terminal status stands. t may be nil.
func (t *podTrack) keepSurvivorStatus(last corev1.PodStatus) {
	if t == nil {
		return
	}
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.evicted != nil {
		return
	}
	if t.stoppingLive == nil {
		t.stoppingLive = last.DeepCopy()
		if t.stoppingLive.Phase == "" {
			t.stoppingLive.Phase = corev1.PodRunning
		}
	}
	t.stoppingLive.Message = msgStopSurvivorsOnNode
	t.stopEpoch++
}
