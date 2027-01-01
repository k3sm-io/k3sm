//go:build !k3sm_flag_namespace_bounds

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
	corev1 "k8s.io/api/core/v1"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// boundsStampNodeLabels returns no label in this build.
func (r *runtimedRuntime) boundsStampNodeLabels() map[string]string { return nil }

// stampBoundedPortDenies does nothing in this build: every pod is denied the node-wide
// ports alone.
func (r *runtimedRuntime) stampBoundedPortDenies(*corev1.Pod, *runtimev1.SandboxProfile) error {
	return nil
}

// boundedPortsOf returns no port in this build.
func (r *runtimedRuntime) boundedPortsOf(*corev1.Pod) []uint32 { return nil }

// refuseBoundsStamp refuses nothing in this build.
func refuseBoundsStamp(*corev1.Pod) error { return nil }
