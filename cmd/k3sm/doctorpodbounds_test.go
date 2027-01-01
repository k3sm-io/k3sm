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

package main

import (
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/install"
)

// TestDoctorPodsOutsideBoundsRow takes the row from doctor's own list of checks, so it
// also holds that this build registers it.
func TestDoctorPodsOutsideBoundsRow(t *testing.T) {
	const name = "pods-outside-bounds"
	var check func(doctorEnv) checkResult
	for _, c := range doctorChecks() {
		if c.name == name {
			check = c.fn
		}
	}
	if check == nil {
		t.Fatalf("doctor has no %s check", name)
	}
	pod := func(hostNetwork bool) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "work"},
			Spec: corev1.PodSpec{HostNetwork: hostNetwork,
				Containers: []corev1.Container{{Name: "main", Image: "registry.example/app:1"}}},
		}
	}
	cluster := func(p *corev1.Pod) func() (kubernetes.Interface, error) {
		return func() (kubernetes.Interface, error) {
			return fake.NewClientset(p, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
				Name: "work", Labels: map[string]string{"k3sm.io/pod-bounds": "v1"},
			}}), nil
		}
	}
	failing := func(err error) func() (kubernetes.Interface, error) {
		return func() (kubernetes.Interface, error) { return nil, err }
	}
	tests := []struct {
		name       string
		role       install.Role
		installed  bool
		client     func() (kubernetes.Interface, error)
		want       doctorStatus
		wantDetail string
		remedy     bool
	}{
		{"every Pod meets its bounds", install.RoleServer, true, cluster(pod(false)), statusPass, "1 of 1", false},
		{"a Pod outside its bounds", install.RoleServer, true, cluster(pod(true)), statusWarn, "work/web: ", true},
		{"no client can be made", install.RoleServer, true, failing(errors.New("no kubeconfig")), statusWarn, "not checked", true},
		{"no client, with a path and a token in the error", install.RoleServer, true,
			failing(errors.New("kubeconfig /var/lib/k3sm/server/kubeconfig: open \"/var/lib/k3sm/server/kubeconfig\": --token " + seededJoinToken)),
			statusWarn, "kubeconfig <path>: open \"<path>\": ", true},
		{"not root", install.RoleServer, true, failing(errFilesNeedRoot), statusSkip, "not checked", true},
		{"a worker", install.RoleAgent, true, cluster(pod(true)), statusSkip, "not checked", false},
		{"no install", install.RoleServer, false, cluster(pod(true)), statusSkip, "not checked", false},
		{"no seam", install.RoleServer, true, nil, statusSkip, "not probed", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := healthyDoctorEnv()
			env.nodeRole = func() (install.Role, bool) { return tt.role, tt.installed }
			env.clusterClient = tt.client
			got := check(env)
			if got.name != name || got.status != tt.want {
				t.Errorf("row %s is %s, want %s %s", got.name, got.status, name, tt.want)
			}
			if !strings.Contains(got.detail, tt.wantDetail) {
				t.Errorf("detail = %q, want it to hold %q", got.detail, tt.wantDetail)
			}
			for _, secret := range []string{"/var/", "server/kubeconfig", seededJoinToken} {
				if strings.Contains(got.detail, secret) {
					t.Errorf("detail holds %q: %q", secret, got.detail)
				}
			}
			if (got.remedy != "") != tt.remedy {
				t.Errorf("remedy = %q, want one: %v", got.remedy, tt.remedy)
			}
		})
	}
}
