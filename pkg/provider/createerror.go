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

import "errors"

// A pod's owner reads every pod status message, container state message and Event, and
// Virtual Kubelet copies the text of an error CreatePod, UpdatePod or DeletePod returns
// into them. None of them may name a path, a uid or a file's content of this node, so an
// error is published in one of two ways: as it is, when its text is known to be the
// owner's to read (publicError and the typed spec refusals), or as a fixed sentence
// (nodeError), with the full error in the node's log.

// nodeLogTail ends every sentence that stands in for an error of the node.
const nodeLogTail = "; the node's k3sm log has the details"

// The sentences published for a failed operation.
const (
	msgCreateFailedOnNode       = "the node could not create the pod" + nodeLogTail
	msgUpdateFailedOnNode       = "the node could not update the pod" + nodeLogTail
	msgDeleteFailedOnNode       = "the node could not delete the pod" + nodeLogTail
	msgStopSurvivorsOnNode      = "the node could not confirm that every process of the pod has stopped" + nodeLogTail
	msgTranslateFailedOnNode    = "the node could not prepare the pod's configuration" + nodeLogTail
	msgAddressFailedOnNode      = "the node could not allocate the pod's address" + nodeLogTail
	msgRestartFailedOnNode      = "the node could not restart the container" + nodeLogTail
	msgStartFailedOnNode        = "the node could not start the container's process" + nodeLogTail
	msgPodDirFailedOnNode       = "the node could not create the pod's directory" + nodeLogTail
	msgContainerLogFailedOnNode = "the node could not create the container's log file" + nodeLogTail
)

// nodeError is an error of the node as a pod's owner may read it: Error is the fixed
// sentence, and cause stays in the chain for errors.Is. The text of cause is published
// nowhere, so whoever makes a nodeError logs it (nodeDetail).
type nodeError struct {
	sentence string
	cause    error
}

func (e *nodeError) Error() string { return e.sentence }

func (e *nodeError) Unwrap() error { return e.cause }

// nodeDetail is the text of err for the node's log: the cause's when a nodeError hides it.
func nodeDetail(err error) string {
	var ne *nodeError
	if errors.As(err, &ne) {
		return ne.cause.Error()
	}
	return err.Error()
}

// publicError marks an error whose whole text a pod's owner may read: it is made of the
// owner's own spec, or it is a typed refusal the runtime words for the owner. It is set
// where such an error is made; an unmarked error is taken for the node's.
type publicError struct{ err error }

func (e *publicError) Error() string { return e.err.Error() }

func (e *publicError) Unwrap() error { return e.err }

// translateError is a buildBox error as it may be published. It fails closed: only a
// refusal of the pod's own spec keeps its text. A volume refused because the node's
// host-share file could not be read (loadError) is the node's fault, whatever wraps it.
func translateError(err error) error {
	var (
		public *publicError
		volume *volumeRefusal
		dns    *podDNSRefusal
	)
	if !isLoadError(err) && (errors.As(err, &public) || errors.As(err, &volume) || errors.As(err, &dns)) {
		return err
	}
	return &nodeError{sentence: msgTranslateFailedOnNode, cause: err}
}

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
