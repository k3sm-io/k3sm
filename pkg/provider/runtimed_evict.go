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
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/clock"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// The runtimed provider's half of node-pressure eviction (the manager is
// eviction.go): which pods are candidates, and what an evicted pod reports.

// evictedExitCode and evictedContainerReason are what every container of an
// evicted pod reports: the SIGKILL exit (128+9) with the generic reason, the same
// tuple runtimed renders for a killed process. Never OOMKilled: the container did
// not exceed its own limit.
const (
	evictedExitCode        int32 = 137
	evictedContainerReason       = "Error"
	// podCompletedReason is the kubelet's Ready/ContainersReady reason for a pod
	// in a terminal phase (pkg/kubelet/status/generate.go).
	podCompletedReason = "PodCompleted"
)

// persistEvictedBackoff bounds the evicted-status write's retries: six attempts,
// 200 ms doubling to a 3 s cap, about 7 s in all.
var persistEvictedBackoff = wait.Backoff{Steps: 6, Duration: 200 * time.Millisecond, Factor: 2, Cap: 3 * time.Second}

// markStopping takes the first stage of a node-side stop (the active deadline,
// or an eviction through markEvictionStopping): the stop is in flight, but no
// terminal status is recorded yet. It refuses a track that is deleting, was
// rejected at admission, is already stopping, or is already terminal.
// finishStopping records the status once the stop succeeds; clearStopping
// rolls it back. live is the pod's last live status, read before the mark: the
// runtime forgets the pod as its stop begins, so the readers report live
// (stoppingStatus) for the rest of the stop, and after a failed one until the
// retry, instead of a synthesized creating status. A mark bumps t's stop epoch,
// so a read issued before it cannot drop that status (observedLive).
func (t *podTrack) markStopping(live *corev1.PodStatus) bool {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.deleting {
		return false
	}
	return t.beginStopLocked(live, reasonDeadlineExceeded)
}

// markEvictionStopping is markStopping for an eviction (evictPod). Unlike the
// deadline it does not refuse a track whose DeletePod has begun since the
// candidates were listed: the eviction's immediate kill still runs and is
// recorded, as it always has been.
func (t *podTrack) markEvictionStopping(live *corev1.PodStatus) bool {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	return t.beginStopLocked(live, reasonEvicted)
}

// beginStopLocked takes the stopping mark unless t is terminal (evicted, or
// rejected at admission) or another node-side stop is already in flight. The
// caller holds t.restartMu.
func (t *podTrack) beginStopLocked(live *corev1.PodStatus, reason string) bool {
	if t.evicted != nil || t.rejected || t.stopping {
		return false
	}
	t.stopping = true
	t.stopReason = reason
	t.stopDone = make(chan struct{})
	t.stopEpoch++
	t.stoppingLive = live
	t.stopExits = nil
	return true
}

// The causes lateCreateCause names.
const (
	causePodDeleted   = "the pod was deleted"
	causeDeadlineStop = "the pod's active deadline stop"
	causeEvictionStop = "the pod's eviction"
)

// lateCreateCause names what a create of t that has just landed is behind, if t itself says
// so: the pod's delete when one has begun, else the node-side stop in flight or done. It is
// "" when t has neither. The answer decides both that the create is not adopted and how its
// guest is deleted (lateCreateStop), so a caller reads it once: a stop that failed between
// two reads would lose its cap to the second.
func (t *podTrack) lateCreateCause() string {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	return t.lateCreateCauseLocked()
}

// lateCreateCauseLocked is lateCreateCause for a caller that holds t.restartMu.
func (t *podTrack) lateCreateCauseLocked() string {
	switch {
	case t.deleting:
		return causePodDeleted
	case t.evicted == nil && !t.stopping:
		return ""
	case t.stopReason == reasonEvicted:
		return causeEvictionStop
	default:
		return causeDeadlineStop
	}
}

// endStopLocked drops the stopping mark and wakes the teardowns waiting on the stop
// (awaitNodeStop). The caller holds t.restartMu.
func (t *podTrack) endStopLocked() {
	t.stopping = false
	t.stopCancel = nil
	t.stopExits = nil
	if t.stopDone != nil {
		close(t.stopDone)
		t.stopDone = nil
	}
}

// setStopCancel records what ends the grace of the deadline stop in flight.
func (t *podTrack) setStopCancel(cancel context.CancelFunc) {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.stopping {
		t.stopCancel = cancel
	}
}

// cutNodeStop ends the grace of t's deadline stop in flight and reports whether there was
// one to end. runtimed waits out a stop's grace under the caller's context: when that ends
// it kills what is left with SIGKILL, finishes the teardown and answers success as usual.
func (t *podTrack) cutNodeStop() bool {
	t.restartMu.Lock()
	cancel := t.stopCancel
	t.restartMu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

// deleteStopGrace is how long, in seconds, a delete of pod lets a node-side stop already in
// flight run on: the delete's own grace, floored. Virtual Kubelet passes the provider's own
// copy of a pod, with no deletion stamp, when the apiserver no longer holds it (a delete
// with --force): there is no grace left to honor, so it is the floor.
func deleteStopGrace(pod *corev1.Pod) int64 {
	if pod.DeletionTimestamp == nil && pod.DeletionGracePeriodSeconds == nil {
		return minimumGracePeriodSeconds
	}
	return floorGrace(graceSeconds(pod))
}

// awaitNodeStop waits until no node-side stop of t (an active deadline's or an
// eviction's) is in flight, for a delete of pod. The runtime makes a second DeletePod of a
// pod wait for the teardown already running and return its result, but it does not apply the
// second one's grace. Waiting here first lets the delete's shorter grace end the stop
// (cutNodeStop), and lets the delete see how the stop ended, which decides the teardown the
// pod needs. Nothing the pod holds (its address, logs and object) is released before then.
//
// It waits as a delete already waits for a create it overlaps (stopClaimWait) and for its
// own runtime stop. A stop still running when the delete's own grace is over
// (deleteStopGrace) is cut short, as the kubelet shortens a termination in progress: the
// pod's grace is honored in full only while no shorter delete asks otherwise. The wait ends
// with ctx, or deadlineStopSlack after that cut. It then returns an error with nothing
// released, and Virtual Kubelet retries. An error at once would be simpler, but Virtual
// Kubelet gives a delete up after a fixed number of retries, which a long grace outlasts.
//
// Only the grace of the delete that waits counts. Virtual Kubelet runs one sync of a pod at
// a time, so a shorter delete sent meanwhile reaches the provider after this one returns.
//
// The caller has marked t deleting (quiesce), so no deadline stop begins behind the wait.
func (r *runtimedRuntime) awaitNodeStop(ctx context.Context, pod *corev1.Pod, t *podTrack) error {
	if t == nil {
		return nil
	}
	var timer clock.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	cut := false
	for {
		t.restartMu.Lock()
		done := t.stopDone
		t.restartMu.Unlock()
		if done == nil {
			return nil
		}
		if timer == nil {
			timer = r.clk.NewTimer(graceDuration(deleteStopGrace(pod)))
		}
		select {
		case <-done:
		case <-timer.C():
			if cut {
				return fmt.Errorf("wait for the node's own stop of the pod to end: %w", context.DeadlineExceeded)
			}
			cut = true
			if t.cutNodeStop() {
				r.log.Info("DeletePod: the delete's grace ended before the pod's deadline stop did; killing what is left",
					"namespace", pod.Namespace, "name", pod.Name, "uid", string(pod.UID))
			}
			timer = r.clk.NewTimer(deadlineStopSlack)
		case <-ctx.Done():
			return fmt.Errorf("wait for the node's own stop of the pod to end: %w", ctx.Err())
		}
	}
}

// stoppingStatus returns a copy of the last live status the stopping mark
// recorded for t's node-side stop (a deadline's or an eviction's), or the one a delete's
// stop took (holdLiveStatus), or nil. It is
// kept while the stop is in flight and, after a failed stop, until a runtime
// read issued after that stop began succeeds (observedLive) or a stop succeeds
// (finishStopping).
func (t *podTrack) stoppingStatus() *corev1.PodStatus {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.stoppingLive == nil {
		return nil
	}
	return t.stoppingLive.DeepCopy()
}

// stopOwed reports whether a node-side stop of t failed and the last live status it kept
// says the pod had something running: the pod still has to be stopped, even when the
// runtime no longer knows it, since the runtime forgets a pod as its stop begins. A pod
// that had started nothing (parked, or still being created) holds nothing to free. A
// delete's failed stop can keep a status too, but its track is marked deleting, which
// evictionCandidates passes over first: Virtual Kubelet or the orphan reaper retries it.
func (t *podTrack) stopOwed() bool {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.stoppingLive == nil || t.stopping || t.evicted != nil {
		return false
	}
	switch t.stoppingLive.Phase {
	case corev1.PodRunning:
		return true
	case corev1.PodPending:
		return slices.ContainsFunc(t.stoppingLive.InitContainerStatuses, func(cs corev1.ContainerStatus) bool {
			return cs.State.Running != nil
		})
	default:
		return false
	}
}

// liveReadEpoch returns t's stop epoch, which a status reader captures BEFORE
// its runtime GetPodStatus and hands to observedLive with the read's result.
func (t *podTrack) liveReadEpoch() uint64 {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	return t.stopEpoch
}

// observedLive drops the live status a failed stop kept, once the
// runtime reports the pod again: its own status is the truth from then on.
// epoch is t's stop epoch the reader captured (liveReadEpoch) before its
// runtime call. The status is dropped only when no stop is in flight and no
// stop began since that capture: a stop in flight may yet make the runtime
// forget the pod, and a read issued before a stop that has since failed saw
// the pod before the runtime forgot it, so it says nothing about the pod now.
func (t *podTrack) observedLive(epoch uint64) {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if !t.stopping && t.liveHolds == 0 && t.stopEpoch == epoch {
		t.stoppingLive = nil
	}
}

// isStopping reports whether t's node-side stop (an active deadline's or an
// eviction's) is in flight.
func (t *podTrack) isStopping() bool {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	return t.stopping
}

// stopFenced reports whether t is fenced against new work by a node-side stop:
// it is terminal (evicted, or failed by its deadline) or its node-side stop
// (deadline or eviction) is in flight. The fences (a repeat create, an update, a parked create, a
// restart, eviction) consult it; the status readers consult evictedStatus
// alone, because a pod being stopped has published nothing yet and must not
// read Failed.
func (t *podTrack) stopFenced() bool {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	return t.evicted != nil || t.stopping
}

// finishStopping is the second stage, after the stop succeeded (the runtime accepted and
// finished it, which is not proof that no process is left; failPastDeadline): it records st,
// which carries its own reason, as t's terminal mark and ends the stopping
// mark, in one critical section so no tick sees the track neither stopping nor
// terminal. It returns false, recording nothing, if t was meanwhile made
// terminal by another path, whose status stands.
func (t *podTrack) finishStopping(st *corev1.PodStatus) bool {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	t.endStopLocked()
	t.stoppingLive = nil
	if t.evicted != nil || t.rejected {
		return false
	}
	t.evicted = st
	return true
}

// clearStopping rolls back the stopping mark after a failed stop, releasing the
// fence so the next tick (or eviction cycle) retries it and the pod, whose
// processes still run, stays an eviction candidate. Nothing was published, so
// nothing is withdrawn. The live status stays: the runtime may already have
// forgotten the pod, and until the retry the pod must not read as being
// created, nor the retry build its terminal status from such a read.
func (t *podTrack) clearStopping() {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	t.endStopLocked()
}

// takeStopExits returns the container terminations captured for t's stop in
// flight (captureStopExits), or nil.
func (t *podTrack) takeStopExits() map[string]corev1.ContainerState {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	exits := t.stopExits
	t.stopExits = nil
	return exits
}

// overlayStopExits replaces, per container name, the fallback termination in
// st with the one the runtime reported for the stop, keeping the fallback's
// container id and start time where the runtime's is empty.
func overlayStopExits(st *corev1.PodStatus, exits map[string]corev1.ContainerState) {
	apply := func(list []corev1.ContainerStatus) {
		for i := range list {
			cs := &list[i]
			ex, ok := exits[cs.Name]
			if !ok || ex.Terminated == nil {
				continue
			}
			term := ex.Terminated.DeepCopy()
			if prev := cs.State.Terminated; prev != nil {
				if term.ContainerID == "" {
					term.ContainerID = prev.ContainerID
				}
				if term.StartedAt.IsZero() {
					term.StartedAt = prev.StartedAt
				}
				if term.FinishedAt.IsZero() {
					term.FinishedAt = prev.FinishedAt
				}
			}
			cs.State = corev1.ContainerState{Terminated: term}
		}
	}
	apply(st.InitContainerStatuses)
	apply(st.ContainerStatuses)
}

// quiesceForEviction cancels the provider workers that could restart or
// re-create a container (pending re-execs, pull re-attempts, postStart hooks).
// Unlike quiesce it does NOT set the delete fence: an eviction whose runtime
// teardown fails is rolled back, and a pod marked deleting would leave the
// candidate set for good.
func (t *podTrack) quiesceForEviction() {
	t.cancelPostStart()
	t.cancelRestarts()
	t.cancelPulls()
}

// evictedStatus returns a copy of t's evicted status, or nil if t was not
// evicted. Every status path consults it FIRST (buildStatus, GetPodStatus,
// podWithStatus), so an evicted pod reports the eviction and nothing the runtime
// says afterwards can overwrite it.
func (t *podTrack) evictedStatus() *corev1.PodStatus {
	t.restartMu.Lock()
	defer t.restartMu.Unlock()
	if t.evicted == nil {
		return nil
	}
	return t.evicted.DeepCopy()
}

// isEvictedPod reports whether the apiserver object pod is a pod this node (or a
// previous run of it) evicted: phase Failed, reason Evicted.
func isEvictedPod(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodFailed && pod.Status.Reason == reasonEvicted
}

// evictionCandidates implements evictionTarget: every tracked pod the runtime
// reports as still active (not Succeeded or Failed, not unknown to the runtime
// unless an earlier stop of it failed, stopOwed),
// minus pods rejected at admission, already evicted, being stopped (a
// deadline's or an eviction's stop in flight), being deleted, or left with
// survivors by an earlier stop (another would free nothing), each with its
// memory stats. A rejected track is excluded on its own mark, not only through
// its evicted status, because beginStopLocked refuses every rejected track: one
// listed would be ranked, refused, and ranked again every cycle.
//
// Stats come from ONE ListPodStats under ctx, whose deadline the manager keeps
// shorter than the fast sampling tick. A pod absent from the answer, or every
// pod when the call fails or times out, has no stats, which the ranking orders
// first (the kubelet's own rule).
func (r *runtimedRuntime) evictionCandidates(ctx context.Context) []evictionCandidate {
	r.mu.Lock()
	type tracked struct {
		id  string
		pod *corev1.Pod
		t   *podTrack
	}
	all := make([]tracked, 0, len(r.track))
	for id, t := range r.track {
		if r.stopSurvivorsLeftLocked(id) {
			continue
		}
		all = append(all, tracked{id: id, pod: t.pod, t: t})
	}
	r.mu.Unlock()

	var out []evictionCandidate
	// probeFailed names the candidates whose status probe errored or ran out of
	// time. They stay candidates (a slow pod is not a pod that holds nothing),
	// but with NO stats, whatever ListPodStats says later: a pod the runtime
	// could not answer for in time is ranked the way upstream ranks a pod with
	// no stats, first.
	probeFailed := map[types.UID]bool{}
	for _, tr := range all {
		// The kubelet's eviction can shorten a stop in flight; this one skips the pod.
		// An eviction's own stop is an immediate kill, and a deadline's has its grace
		// cut at deadlineStopBound, a minute at most, when the runtime kills what is
		// left; the pod is then terminal, or a candidate again. The runtime would not apply a second stop's grace either.
		if tr.t.rejected || tr.t.stopFenced() || trackDeleting(tr.t) {
			continue
		}
		resp, err := r.rt.GetPodStatus(ctx, &runtimev1.GetPodStatusRequest{PodId: tr.id})
		if err != nil {
			probeFailed[tr.pod.UID] = true
			out = append(out, evictionCandidate{pod: tr.pod.DeepCopy()})
			continue
		}
		if resp.GetError() != nil && resp.GetError().GetCode() != 0 {
			if tr.t.stopOwed() {
				// An earlier stop failed after the runtime had forgotten the pod. Only
				// another stop can end it, so it stays a candidate, with no stats.
				out = append(out, evictionCandidate{pod: tr.pod.DeepCopy()})
			}
			continue // the runtime holds nothing (parked, or mid-create): nothing to free
		}
		switch resp.GetStatus().GetPhase() {
		case runtimev1.PodPhase_POD_PHASE_SUCCEEDED, runtimev1.PodPhase_POD_PHASE_FAILED:
			continue // not active: the kubelet's activePods excludes terminal pods
		}
		out = append(out, evictionCandidate{pod: tr.pod.DeepCopy()})
	}
	if len(out) == 0 {
		return nil
	}
	resp, err := r.rt.ListPodStats(ctx, &runtimev1.ListPodStatsRequest{})
	if err != nil {
		r.log.Warn("eviction: pod stats unavailable; ranking without usage", "err", err)
		return out
	}
	byID := make(map[string]*runtimev1.PodStats, len(resp.GetPodStats()))
	for _, ps := range resp.GetPodStats() {
		if ps != nil {
			byID[ps.GetPodId()] = ps
		}
	}
	for i := range out {
		ps := byID[string(out[i].pod.UID)]
		if ps == nil || probeFailed[out[i].pod.UID] {
			continue
		}
		out[i].hasStats = true
		out[i].containerUsage = map[string]int64{}
		for _, c := range ps.GetContainers() {
			ws := int64(c.GetMemory().GetWorkingSetBytes())
			out[i].containerUsage[c.GetName()] = ws
			out[i].usage += ws
		}
		if len(ps.GetContainers()) == 0 {
			out[i].usage = int64(ps.GetMemory().GetWorkingSetBytes())
		}
	}
	return out
}

// evictedPodStatus derives the evicted pod's terminal status from its last
// status: phase Failed, reason Evicted, message msg; every container not already
// terminated becomes terminated with exit 137 and reason Error; Ready and
// ContainersReady False with the kubelet's terminal-phase reason;
// PodReadyToStartContainers False (the sandbox is gone); and the
// DisruptionTarget condition True with reason TerminationByKubelet and the same
// message (the kubelet's eviction manager sets it; Job podFailurePolicy and
// disruption accounting key off it).
func evictedPodStatus(prior corev1.PodStatus, msg string, now metav1.Time) *corev1.PodStatus {
	st := failedPodStatus(prior, reasonEvicted, msg, now)
	setPodCondition(st, corev1.PodCondition{
		Type:               corev1.DisruptionTarget,
		Status:             corev1.ConditionTrue,
		Reason:             corev1.PodReasonTerminationByKubelet,
		Message:            msg,
		LastTransitionTime: now,
	})
	return st
}

// failedPodStatus is the node-terminated half of evictedPodStatus, shared with
// the active-deadline failure: phase Failed with reason and msg, every container
// not already terminated terminated with exit 137 and reason Error, Ready and
// ContainersReady False, and PodReadyToStartContainers False. It sets no
// DisruptionTarget condition.
func failedPodStatus(prior corev1.PodStatus, reason, msg string, now metav1.Time) *corev1.PodStatus {
	st := prior.DeepCopy()
	st.Phase = corev1.PodFailed
	st.Reason = reason
	st.Message = msg
	terminate := func(list []corev1.ContainerStatus) {
		for i := range list {
			cs := &list[i]
			notStarted := false
			cs.Ready = false
			cs.Started = &notStarted
			if cs.State.Terminated != nil {
				continue
			}
			var startedAt metav1.Time
			if cs.State.Running != nil {
				startedAt = cs.State.Running.StartedAt
			}
			cs.State = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode:    evictedExitCode,
				Reason:      evictedContainerReason,
				StartedAt:   startedAt,
				FinishedAt:  now,
				ContainerID: cs.ContainerID,
			}}
		}
	}
	terminate(st.ContainerStatuses)
	terminate(st.InitContainerStatuses)
	setPodCondition(st, corev1.PodCondition{Type: corev1.PodReady, Status: corev1.ConditionFalse, Reason: podCompletedReason, LastTransitionTime: now})
	setPodCondition(st, corev1.PodCondition{Type: corev1.ContainersReady, Status: corev1.ConditionFalse, Reason: podCompletedReason, LastTransitionTime: now})
	// The eviction tears the sandbox down. A condition already False keeps its
	// transition time.
	toStart := corev1.PodCondition{Type: corev1.PodReadyToStartContainers, Status: corev1.ConditionFalse, LastTransitionTime: now}
	if c := findPodCondition(st.Conditions, corev1.PodReadyToStartContainers); c != nil && c.Status == corev1.ConditionFalse {
		toStart.LastTransitionTime = c.LastTransitionTime
	}
	setPodCondition(st, toStart)
	return st
}

// persistEvictedStatus writes st to the apiserver Pod before the eviction is
// considered done, so the eviction survives a daemon restart (the attach pass
// only adopts Running pods, Virtual Kubelet skips syncing Failed ones, and
// CreatePod refuses an evicted pod). The write is UID-checked: a pod replaced
// under the same name since is not this pod and is left alone. A nil client
// (unit tests that build no apiserver) is a no-op.
//
// Any failure but NotFound (the pod is gone; nothing to record) is retried with
// a bounded exponential backoff (persistEvictedBackoff), and never past ctx: a
// conflict, an apiserver that is briefly unavailable under the very memory
// pressure that caused the eviction, or a timeout. It stops retrying once ctx
// ends.
func (r *runtimedRuntime) persistEvictedStatus(ctx context.Context, pod *corev1.Pod, st *corev1.PodStatus) error {
	if r.client == nil {
		return nil
	}
	retriable := func(err error) bool { return ctx.Err() == nil && !apierrors.IsNotFound(err) }
	return retry.OnError(persistEvictedBackoff, retriable, func() error {
		live, err := r.client.CoreV1().Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
		if err != nil {
			return fmt.Errorf("get pod %s/%s: %w", pod.Namespace, pod.Name, err)
		}
		if live.UID != pod.UID {
			r.log.Warn("eviction: the apiserver pod was replaced; not writing the evicted status",
				"pod", podKey(pod.Namespace, pod.Name), "uid", string(pod.UID), "live_uid", string(live.UID))
			return nil
		}
		live.Status = *st.DeepCopy()
		if _, err := r.client.CoreV1().Pods(pod.Namespace).UpdateStatus(ctx, live, metav1.UpdateOptions{}); err != nil {
			return err
		}
		return nil
	})
}
