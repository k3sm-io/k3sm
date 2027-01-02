//go:build k3sm_flag_namespace_bounds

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

package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"k3sm.io/k3sm/pkg/policy"
	"k3sm.io/k3sm/pkg/status"
)

// The remedies of CheckPodBounds.
const (
	podBoundsRemedy     = "k3sm kubectl -n <namespace> get pod <pod> -o yaml   # correct what creates the Pod, then delete the Pod; doctor changes nothing"
	podBoundsReadRemedy = "sudo k3sm status   # see whether the apiserver is serving, then run sudo k3sm doctor again"
)

// podBoundsCoverage ends every detail of CheckPodBounds. A node applies its own rules for
// a bounded namespace only to a Pod that carries the stamp admission puts on it. A Pod
// that is older than the mark has none until it is created again, and that is not judged.
const podBoundsCoverage = "; only the admission bounds are judged, and node enforcement for Pods created before the mark is not checked"

// maxListedPods bounds how many refused Pods the detail names. Its count is of all.
const maxListedPods = 20

// Result is the outcome of a check.
type Result struct {
	// Severity is status.SeverityOK only when everything was read and nothing was found.
	Severity status.Severity
	// Detail says what is true, and Remedy what to run, one step per line.
	Detail, Remedy string
}

// CheckPodBounds judges the Pods that exist in every namespace with pod bounds by the
// rules that admission holds a new Pod to, and lists each Pod that would be refused now
// with the reasons. Admission does not go back to a Pod that is older than its
// namespace's mark, so this is where one shows. A finished Pod runs nothing, so it is
// left out; one that is being deleted can still run, so it is judged.
//
// A namespace whose Pods could not be read is named as not checked, and the result is
// then never OK. The check covers the pod rules of the bounds: not the cluster-wide
// policies, and not whether a node enforces the bounds of a Pod.
func CheckPodBounds(ctx context.Context, cs kubernetes.Interface) Result {
	r := judgePods(ctx, cs)
	r.Detail += podBoundsCoverage
	return r
}

// judgePods is CheckPodBounds without the coverage in its detail.
func judgePods(ctx context.Context, cs kubernetes.Interface) Result {
	namespaces, err := cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return Result{
			Severity: status.SeverityWarn,
			Detail:   fmt.Sprintf("Pods not checked against the bounds of their namespace: the namespaces could not be read (%s)", readFailure(err)),
			Remedy:   podBoundsReadRemedy,
		}
	}
	marked, judged := 0, 0
	var refused, unread []string
	for _, ns := range namespaces.Items {
		if !policy.HasPodBounds(ns.Labels) {
			continue
		}
		marked++
		pods, err := cs.CoreV1().Pods(ns.Name).List(ctx, metav1.ListOptions{})
		if err != nil {
			unread = append(unread, fmt.Sprintf("%s (%s)", ns.Name, readFailure(err)))
			continue
		}
		for i := range pods.Items {
			pod := &pods.Items[i]
			if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
				continue
			}
			judged++
			var reasons []string
			for _, r := range policy.PodBoundRefusals(pod, ns.Labels) {
				reasons = append(reasons, r.Reason)
			}
			if len(reasons) > 0 {
				refused = append(refused, fmt.Sprintf("%s/%s: %s", ns.Name, pod.Name, strings.Join(reasons, ", ")))
			}
		}
	}
	slices.Sort(refused)
	slices.Sort(unread)

	var details, remedies []string
	if len(refused) > 0 {
		list := strings.Join(refused[:min(len(refused), maxListedPods)], " · ")
		if more := len(refused) - maxListedPods; more > 0 {
			list += fmt.Sprintf(" and %d more", more)
		}
		details = append(details, fmt.Sprintf("%d of %d running or pending Pods would be refused by the bounds of their namespace today: %s", len(refused), judged, list))
		remedies = append(remedies, podBoundsRemedy)
	}
	if len(unread) > 0 {
		details = append(details, "Pods not checked against the bounds of their namespace, because they could not be read: "+strings.Join(unread, ", "))
		remedies = append(remedies, podBoundsReadRemedy)
	}
	switch {
	case len(details) > 0:
		return Result{Severity: status.SeverityWarn, Detail: strings.Join(details, " · "), Remedy: strings.Join(remedies, "\n")}
	case marked == 0:
		return Result{Severity: status.SeverityOK, Detail: "no namespace has pod bounds"}
	default:
		return Result{Severity: status.SeverityOK, Detail: fmt.Sprintf("running or pending Pods that meet the bounds of their namespace: %d of %d (namespaces with pod bounds: %d)", judged, judged, marked)}
	}
}

// readFailure returns the class of err, the error of a failed list, in the words of the
// status report. The error's text can name a host, and doctor's report goes into bug
// reports.
// It repeats UnreadReasonOf of pkg/status/policyobjects.go, so a change belongs in both.
func readFailure(err error) status.UnreadReason {
	var netErr net.Error
	switch {
	case apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err):
		return status.UnreadForbidden
	case apierrors.IsServiceUnavailable(err) || apierrors.IsTooManyRequests(err) ||
		apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled),
		errors.As(err, &netErr):
		return status.UnreadUnavailable
	default:
		return status.UnreadOther
	}
}
