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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// errStopSurvivors reports a stop the runtime carried out to its end while a process of
// the pod, or its vm helper, may still be running. The pod is not stopped.
var errStopSurvivors = errors.New("the pod's stop ended with something of the pod possibly still running")

// stopRuntimePod is the provider's one call of the runtime's DeletePod. Nil means the
// runtime stopped pod id and nothing of it is left.
//
// The runtime answers a teardown that left survivors with a nil gRPC error and an error
// in the reply, and it has forgotten the pod by then: a second DeletePod answers success
// and proves nothing. So the first such reply is recorded (stopSurvivors), and from then
// on no success of the id is taken for a stop: every later call that succeeds returns
// errStopSurvivors too. A caller that would only be retrying asks stopSurvivorsLeft and
// does not call at all.
//
// An older runtime words the same reply with the reason INTERNAL and the code Internal,
// and has no other use for either in this reply. Any other error in the reply is returned
// as the gRPC error it embeds.
func (r *runtimedRuntime) stopRuntimePod(ctx context.Context, id string, grace int64) error {
	resp, err := r.rt.DeletePod(ctx, &runtimev1.DeletePodRequest{PodId: id, GracePeriodSeconds: grace})
	if err != nil {
		return err
	}
	e, reason := resp.GetError(), resp.GetFailureReason()
	switch {
	case reason == runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS,
		e != nil && reason == runtimev1.FailureReason_FAILURE_REASON_INTERNAL,
		e.GetCode() == int32(codes.Internal):
		r.mu.Lock()
		if r.stopSurvivors == nil {
			r.stopSurvivors = map[string]struct{}{}
		}
		r.stopSurvivors[id] = struct{}{}
		r.mu.Unlock()
		return fmt.Errorf("%w: %s (%s)", errStopSurvivors, e.GetMessage(), reason)
	case e.GetCode() != int32(codes.OK):
		return status.ErrorProto(e)
	}
	return r.stopSurvivorsLeft(id)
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
// otherwise read as one being created. The status is the one a node-side stop recorded
// (markStopping), else last, the status the pod's delete carried. The epoch moves so that
// a runtime read issued before the stop cannot drop it (observedLive). t may be nil.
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
		if last.Phase == "" {
			return
		}
		t.stoppingLive = last.DeepCopy()
	}
	t.stoppingLive.Message = msgStopSurvivorsOnNode
	t.stopEpoch++
}
