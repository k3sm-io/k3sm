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

// createRPCError is the runtime's CreatePod error as CreatePod returns it. Virtual Kubelet
// copies a create error's text into the pod's status message and an Event, and the
// runtime's can name paths of this node, so the text is a plain sentence. The cause stays
// in the chain for errors.Is, and CreatePod logs it.
type createRPCError struct{ cause error }

func (e *createRPCError) Error() string {
	return "the node could not create the pod; the node's k3sm log has the details"
}

func (e *createRPCError) Unwrap() error { return e.cause }

// restoreReplacedTrack puts back old, the track a re-create of pod id replaced with t, when
// the runtime refused the re-create because an earlier create of the pod is in flight
// (runtimed.ErrPodCreateInFlight). That create answers to old: it adopts its guest there,
// or leaves the pod parked, or drops the track for Virtual Kubelet's retry. t would outlive
// a create that failed, with no pod in the runtime and nothing to create it again. old's
// cancelled pull schedules are filed again by the next status observation.
//
// t stays when a delete or a node-side stop has begun on it or a delete is owed, and a
// track that replaced t is left alone: each has the pod by then.
func (r *runtimedRuntime) restoreReplacedTrack(id string, t, old *podTrack) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, owed := r.deleteOwed[id]; owed || r.track[id] != t || trackDeleting(t) || t.stopFenced() {
		return
	}
	r.track[id] = old
}
