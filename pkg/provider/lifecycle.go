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
	"time"

	corev1 "k8s.io/api/core/v1"
)

// Provider-served container lifecycle hooks (postStart / preStop). The Virtual
// Kubelet provider replaces the kubelet, so — exactly as it serves the pod's probes
// (runtimed_probe.go) — it must execute the pod's lifecycle hooks itself: runtimed
// neither receives nor runs them (toPodBox drops corev1 Lifecycle). The provider
// already retains the full Pod at create and delete, so the hooks are read from
// corev1 with NO apis/PodBox/runtimed change.
//
// Handler set: exec (the runtimed Exec RPC the exec-probe uses, runExecProbe),
// httpGet (the SAME host/port/scheme resolution buildCheck uses, over
// r.probeTransport), and sleep (a pure timer on r.clk). tcpSocket is NOT a valid
// lifecycle handler upstream, and an unknown/empty handler is IGNORED — hooks are
// advisory, so they fail OPEN (unlike a probe, whose unresolved handler fails the
// container).
//
// preStop is served in FULL: it runs BEFORE the runtimed DeletePod RPC (which fires
// SIGTERM synchronously inside that RPC), bounded by — and deducted from — the pod's
// termination grace budget, best-effort (a failed hook is logged; termination
// proceeds).
//
// postStart's dispatch, readiness gate, failure handling (a kill that restarts
// through RestartContainer, or a terminal stop through StopContainer under Never)
// and pod-scoped lifetime live in poststart.go — this file owns the shared handler
// dispatch (runHook) and preStop. The terminal stop does not run preStop first
// (upstream's killContainer does; not served here yet).

// runPreStop runs each container's preStop hook BEFORE the runtimed DeletePod RPC
// (which sends SIGTERM synchronously) and returns the residual SIGTERM→SIGKILL grace
// (whole seconds) DeletePod must pass to runtimed.
//
// Grace accounting: the pod's termination budget (graceSeconds — the kubectl
// --grace-period override, else spec.terminationGracePeriodSeconds, else the k8s 30s
// default) covers BOTH the preStop hooks and the SIGTERM→SIGKILL window — the
// upstream contract is that the grace countdown starts before preStop. preStop is
// bounded by that budget; the residual returned is grace − ceil(preStopElapsed).
// Every value returned is floored at minimumGracePeriodSeconds (2 s), with and
// without preStop, as the kubelet's killContainer floors the grace it hands the
// runtime: SIGTERM always fires and the container gets two seconds before
// SIGKILL. A budget of 0 or less (a pod whose grace is 0) skips preStop, as
// upstream does when the grace is not above 0, and still returns the floor; in
// the apis contract a wire 0 is an immediate SIGKILL, which only evictPod sends.
//
// preStop is best-effort: a failed or non-zero hook is logged and termination
// proceeds — it does NOT abort the delete (unlike a probe failure, which fails the
// container).
func (r *runtimedRuntime) runPreStop(ctx context.Context, pod *corev1.Pod) int64 {
	grace := graceSeconds(pod)
	if grace <= 0 {
		return floorGrace(grace) // no budget: skip preStop, still SIGTERM first
	}
	podIP := pod.Status.PodIP
	if podIP == "" {
		podIP = r.nodeIP
	}
	start := r.clk.Now()
	deadline := start.Add(time.Duration(grace) * time.Second)
	ran := false
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if c.Lifecycle == nil || c.Lifecycle.PreStop == nil {
			continue
		}
		ran = true
		remaining := deadline.Sub(r.clk.Now())
		if remaining <= 0 {
			r.log.Warn("preStop grace budget exhausted; skipping remaining hooks",
				"pod", podKey(pod.Namespace, pod.Name), "container", c.Name)
			break
		}
		if err := r.runHook(ctx, string(pod.UID), podIP, c.Name, c.Ports, r.boundedPortsOf(pod), c.Lifecycle.PreStop, remaining); err != nil {
			r.log.Warn("preStop hook failed; proceeding with termination",
				"pod", podKey(pod.Namespace, pod.Name), "container", c.Name, "err", err)
		}
	}
	if !ran {
		return floorGrace(grace) // no preStop hooks: the full budget, floored
	}
	return floorGrace(grace - ceilSeconds(r.clk.Since(start)))
}

// runHook dispatches one lifecycle handler for (podID, container), bounded by
// timeout (non-positive = bounded only by ctx, the postStart lifetime), and
// returns the handler's error (the caller logs it; a hook never aborts
// create or delete). The supported handlers mirror the probe handlers' seams: exec
// over the runtime Exec RPC, httpGet over r.probeTransport with buildCheck's
// resolution, and sleep as a pure r.clk timer. tcpSocket (a no-op upstream) and any
// empty/unknown handler are ignored — hooks fail OPEN (advisory), unlike probes.
// bounded are the further ports an httpGet may not dial for this pod (boundedPortsOf).
func (r *runtimedRuntime) runHook(ctx context.Context, podID, podIP, container string, ports []corev1.ContainerPort, bounded []uint32, h *corev1.LifecycleHandler, timeout time.Duration) error {
	switch {
	case h.Exec != nil:
		return runExecProbe(ctx, r.rt, podID, container, h.Exec.Command, timeout)
	case h.HTTPGet != nil:
		check := httpGetCheck(r.probeTargets.withBoundedPorts(bounded), r.probeTransport, podIP, container, ports, h.HTTPGet)
		return r.reportRefusal(podID, container, check)(ctx, timeout)
	case h.Sleep != nil:
		return r.sleepHook(ctx, time.Duration(h.Sleep.Seconds)*time.Second, timeout)
	default:
		return nil // tcpSocket / empty: ignored (fail-open — hooks are advisory)
	}
}

// sleepHook blocks for want (clamped to the remaining budget) on r.clk, returning
// early if ctx is cancelled. A non-positive sleep is a no-op; a non-positive BUDGET
// means unbounded (the postStart caller — upstream does not cap a postStart sleep,
// only preStop is charged against the termination grace), so it does not clamp.
func (r *runtimedRuntime) sleepHook(ctx context.Context, want, budget time.Duration) error {
	if budget > 0 && want > budget {
		want = budget
	}
	if want <= 0 {
		return nil
	}
	t := r.clk.NewTimer(want)
	defer t.Stop()
	select {
	case <-t.C():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ceilSeconds rounds a non-negative duration UP to whole seconds. preStop wall-time
// is charged against the integer-second grace budget conservatively (round up), so
// the residual SIGTERM→SIGKILL window never exceeds what the remaining budget allows.
func ceilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64((d + time.Second - 1) / time.Second)
}
