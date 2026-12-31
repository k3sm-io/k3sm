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
	"math"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// maxGraceSeconds is the longest grace graceDuration converts. It stays an hour under the
// largest time.Duration, about 292 years, so a caller can add its own slack.
const maxGraceSeconds = int64((math.MaxInt64 - time.Hour) / time.Second)

// graceDuration is a grace in seconds as a time.Duration, clamped to maxGraceSeconds. The
// apiserver bounds terminationGracePeriodSeconds only by its int64, and a larger value
// would wrap to a negative duration, a bound already passed.
func graceDuration(seconds int64) time.Duration {
	return time.Duration(min(seconds, maxGraceSeconds)) * time.Second
}

// lateCreateStop is the grace, in seconds, and the bound of one attempt to delete what a
// create of pod built behind cause (lateCreateCause). A bound of 0 is none.
//
// Behind a node-side stop, an active deadline's or an eviction's, this delete is that stop
// as far as the pod's processes are concerned: the stop's own reached the runtime before
// the create had registered anything. The runtime ends the pod's memory sampler as the
// delete begins, and eviction skips a pod being stopped, so the pod must not choose how
// long it runs with neither: the grace is capped (deadlineStopGrace) and bounded
// (deadlineStopBound). An eviction's is not its immediate kill, as only evictPod sends
// wire 0. Behind the pod's own delete it is the pod's whole grace, floored, with no bound,
// as an ordinary delete resolves it.
func lateCreateStop(pod *corev1.Pod, cause string) (grace int64, bound time.Duration) {
	switch cause {
	case causeDeadlineStop, causeEvictionStop:
		return deadlineStopGrace(pod), deadlineStopBound(pod)
	default:
		return floorGrace(graceSeconds(pod)), 0
	}
}
