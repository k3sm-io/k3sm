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
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"k3sm.io/k3sm/pkg/status"
)

func testNamespace(name string, labels map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

// testPod is a Pod that meets every bound, changed by mutate.
func testPod(namespace, name string, mutate ...func(*corev1.Pod)) *corev1.Pod {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "main", Image: "registry.example/app:1"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	for _, m := range mutate {
		m(pod)
	}
	return pod
}

func withVolumeSource(src corev1.VolumeSource) func(*corev1.Pod) {
	return func(p *corev1.Pod) { p.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: src}} }
}

func withPhase(phase corev1.PodPhase) func(*corev1.Pod) {
	return func(p *corev1.Pod) { p.Status.Phase = phase }
}

// TestDoctorListsPodsOutsideBounds runs the check against a fake API. A Pod that
// admission would refuse now is listed with the reason, and what could not be read is
// reported as not checked.
func TestDoctorListsPodsOutsideBounds(t *testing.T) {
	marked := map[string]string{"k3sm.io/pod-bounds": "v1"}
	signed := map[string]string{"k3sm.io/pod-bounds": "v1", "k3sm.io/require-signature": "signed"}
	hostNetwork := func(p *corev1.Pod) { p.Spec.HostNetwork = true }
	const (
		hostNetworkReason = "this namespace has pod bounds: hostNetwork, hostPID and hostIPC are refused"
		notChecked        = "Pods not checked against the bounds of their namespace"
		coverage          = "; only the admission bounds are judged, and node enforcement for Pods created before the mark is not checked"
	)
	pods, namespaces := schema.GroupResource{Resource: "pods"}, schema.GroupResource{Resource: "namespaces"}
	class := "other"
	deleted := metav1.Unix(1_800_000_000, 0)

	// offenders is a marked namespace with n Pods outside its bounds, web-00 and on.
	offenders := func(n int) []runtime.Object {
		objects := []runtime.Object{testNamespace("work", marked)}
		for i := range n {
			objects = append(objects, testPod("work", fmt.Sprintf("web-%02d", i), hostNetwork))
		}
		return objects
	}

	// fail makes the list of a resource in a namespace fail; a list of namespaces has
	// none.
	type fail struct {
		resource, namespace string
		err                 error
	}
	tests := []struct {
		name         string
		objects      []runtime.Object
		fail         []fail
		wantSeverity status.Severity
		wantDetail   string   // the whole detail before the coverage, when set
		want         []string // parts of the detail
		not          []string // what the detail does not hold
		wantRemedy   string
	}{
		{
			name: "one Pod for each bound",
			objects: []runtime.Object{
				testNamespace("work", marked), testNamespace("strict", signed),
				testPod("work", "meets-all"), testPod("strict", "meets-all"),
				testPod("work", "host-path", withVolumeSource(corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/data"}})),
				testPod("work", "nfs", withVolumeSource(corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs.example", Path: "/x"}})),
				testPod("work", "host-network", hostNetwork),
				testPod("work", "host-port", func(p *corev1.Pod) {
					p.Spec.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 80, HostPort: 8080}}
				}),
				testPod("work", "class", func(p *corev1.Pod) { p.Spec.RuntimeClassName = &class }),
				testPod("work", "token", withVolumeSource(corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}}},
				}})),
				testPod("work", "egress", func(p *corev1.Pod) { p.Annotations = map[string]string{"k3sm.io/internet-egress": "true"} }),
				testPod("work", "priority", func(p *corev1.Pod) { p.Spec.PriorityClassName = "system-node-critical" }),
				testPod("strict", "native", func(p *corev1.Pod) { p.Spec.Containers[0].Image = "native" }),
			},
			wantSeverity: status.SeverityWarn,
			want: []string{
				"9 of 11 running or pending Pods would be refused by the bounds of their namespace today: ",
				"work/host-path: this namespace has pod bounds: a hostPath volume is refused on a pod without the bounds stamp and its node selector",
				"work/nfs: this namespace has pod bounds: volume data uses a source that is refused here",
				"work/host-network: " + hostNetworkReason,
				"work/host-port: this namespace has pod bounds: hostPort is refused",
				"work/class: this namespace has pod bounds: runtimeClassName other is refused",
				"work/token: this namespace has pod bounds: an API token is refused; set automountServiceAccountToken: false on the Pod or on its ServiceAccount",
				"work/egress: this namespace has pod bounds: annotation k3sm.io/internet-egress is refused",
				"work/priority: this namespace has pod bounds: system priority classes are refused",
				"strict/native: this namespace requires signed start programs: a host binary image is refused",
			},
			not:        []string{"meets-all", notChecked},
			wantRemedy: podBoundsRemedy,
		},
		{
			name: "a Pod that breaks two bounds is listed once with both",
			objects: []runtime.Object{testNamespace("work", marked), testPod("work", "web", hostNetwork, func(p *corev1.Pod) {
				p.Spec.PriorityClassName = "system-node-critical"
			})},
			wantSeverity: status.SeverityWarn,
			wantDetail: "1 of 1 running or pending Pods would be refused by the bounds of their namespace today: work/web: " + hostNetworkReason +
				", this namespace has pod bounds: system priority classes are refused",
			wantRemedy: podBoundsRemedy,
		},
		{
			name:         "twenty refused Pods are all listed",
			objects:      offenders(20),
			wantSeverity: status.SeverityWarn,
			want:         []string{"20 of 20 running or pending Pods", "work/web-00: ", "work/web-19: " + hostNetworkReason + coverage},
			not:          []string{" more"},
			wantRemedy:   podBoundsRemedy,
		},
		{
			name:         "a longer list is cut and the count is not",
			objects:      offenders(23),
			wantSeverity: status.SeverityWarn,
			want:         []string{"23 of 23 running or pending Pods", "work/web-00: ", "work/web-19: " + hostNetworkReason + " and 3 more" + coverage},
			not:          []string{"web-20", "web-21", "web-22"},
			wantRemedy:   podBoundsRemedy,
		},
		{
			name: "a finished Pod is neither listed nor counted",
			objects: []runtime.Object{testNamespace("work", marked), testPod("work", "web"),
				testPod("work", "done", hostNetwork, withPhase(corev1.PodSucceeded)),
				testPod("work", "crashed", hostNetwork, withPhase(corev1.PodFailed))},
			wantSeverity: status.SeverityOK,
			wantDetail:   "running or pending Pods that meet the bounds of their namespace: 1 of 1 (namespaces with pod bounds: 1)",
		},
		{
			name: "a pending Pod and one that is being deleted are listed",
			objects: []runtime.Object{testNamespace("work", marked),
				testPod("work", "leaving", hostNetwork, func(p *corev1.Pod) {
					p.DeletionTimestamp, p.Finalizers = &deleted, []string{"example.com/hold"}
				}),
				testPod("work", "waiting", hostNetwork, withPhase(corev1.PodPending))},
			wantSeverity: status.SeverityWarn,
			wantDetail: "2 of 2 running or pending Pods would be refused by the bounds of their namespace today: work/leaving: " + hostNetworkReason +
				" · work/waiting: " + hostNetworkReason,
			wantRemedy: podBoundsRemedy,
		},
		{
			name:         "a namespace without the mark is not judged",
			objects:      []runtime.Object{testNamespace("plain", map[string]string{"team": "a"}), testPod("plain", "web", hostNetwork)},
			fail:         []fail{{"pods", "plain", errors.New("the Pods of an unmarked namespace were read")}},
			wantSeverity: status.SeverityOK,
			wantDetail:   "no namespace has pod bounds",
		},
		{
			name: "every Pod meets its bounds",
			objects: []runtime.Object{testNamespace("work", marked), testNamespace("plain", nil),
				testPod("work", "web"), testPod("work", "db"), testPod("plain", "other", hostNetwork)},
			wantSeverity: status.SeverityOK,
			wantDetail:   "running or pending Pods that meet the bounds of their namespace: 2 of 2 (namespaces with pod bounds: 1)",
		},
		{
			name:         "forbidden Pods are not checked",
			objects:      []runtime.Object{testNamespace("work", marked), testPod("work", "web")},
			fail:         []fail{{"pods", "work", apierrors.NewForbidden(pods, "", errors.New("no"))}},
			wantSeverity: status.SeverityWarn,
			wantDetail:   notChecked + ", because they could not be read: work (forbidden)",
			wantRemedy:   podBoundsReadRemedy,
		},
		{
			name:    "a failed list hides neither the other namespaces nor itself",
			objects: []runtime.Object{testNamespace("work", marked), testNamespace("other", marked), testPod("other", "web", hostNetwork)},
			fail:    []fail{{"pods", "work", apierrors.NewServiceUnavailable("starting on host.example")}},
			wantDetail: "1 of 1 running or pending Pods would be refused by the bounds of their namespace today: other/web: " + hostNetworkReason +
				" · " + notChecked + ", because they could not be read: work (unavailable)",
			wantSeverity: status.SeverityWarn,
			wantRemedy:   podBoundsRemedy + "\n" + podBoundsReadRemedy,
		},
		{
			name:         "forbidden namespaces",
			fail:         []fail{{"namespaces", "", apierrors.NewForbidden(namespaces, "", errors.New("no"))}},
			wantSeverity: status.SeverityWarn,
			wantDetail:   notChecked + ": the namespaces could not be read (forbidden)",
			wantRemedy:   podBoundsReadRemedy,
		},
		{
			name:         "an apiserver that does not answer in time",
			fail:         []fail{{"namespaces", "", context.DeadlineExceeded}},
			wantSeverity: status.SeverityWarn,
			wantDetail:   notChecked + ": the namespaces could not be read (unavailable)",
			wantRemedy:   podBoundsReadRemedy,
		},
		{
			name:         "another failure does not quote its error",
			fail:         []fail{{"namespaces", "", errors.New("bad answer from host.example")}},
			wantSeverity: status.SeverityWarn,
			wantDetail:   notChecked + ": the namespaces could not be read (other)",
			wantRemedy:   podBoundsReadRemedy,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := fake.NewClientset(tt.objects...)
			for _, f := range tt.fail {
				cs.PrependReactor("list", f.resource, func(a k8stesting.Action) (bool, runtime.Object, error) {
					if a.GetNamespace() != f.namespace {
						return false, nil, nil
					}
					return true, nil, f.err
				})
			}
			got := CheckPodBounds(context.Background(), cs)
			if got.Severity != tt.wantSeverity {
				t.Errorf("severity = %v, want %v", got.Severity, tt.wantSeverity)
			}
			if !strings.HasSuffix(got.Detail, coverage) {
				t.Errorf("detail does not end with what the check covers:\n%s", got.Detail)
			}
			if tt.wantDetail != "" && got.Detail != tt.wantDetail+coverage {
				t.Errorf("detail = %q,\n    want %q", got.Detail, tt.wantDetail+coverage)
			}
			for _, part := range tt.want {
				if !strings.Contains(got.Detail, part) {
					t.Errorf("detail does not hold %q:\n%s", part, got.Detail)
				}
			}
			for _, part := range tt.not {
				if strings.Contains(got.Detail, part) {
					t.Errorf("detail holds %q:\n%s", part, got.Detail)
				}
			}
			if got.Remedy != tt.wantRemedy {
				t.Errorf("remedy = %q, want %q", got.Remedy, tt.wantRemedy)
			}
			for _, a := range cs.Actions() {
				if a.GetVerb() != "list" {
					t.Errorf("the check sent a %s of %s; it may only list", a.GetVerb(), a.GetResource().Resource)
				}
			}
		})
	}
}
