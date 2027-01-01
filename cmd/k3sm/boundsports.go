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
	"cmp"

	"k3sm.io/k3sm/pkg/executor"
)

// serverBoundedLocalPorts returns the control-plane ports of a server's own node that
// only the pods of a bounded namespace are denied: the kubelet API, the scheduler, the
// controller manager, the worker-join supervisor and, in the etcd posture, the etcd
// peer listener. Each is the option its listener reads, so a moved port stays denied.
// Where the executor puts its default in place of a zero, so does this.
//
// The datastore ports are not here, because every pod is denied them
// (serverOptions.deniedLocalPorts). The API server and the registry are not here
// either: pods use both, and the deny is by number, so it would also cut them off from
// a Service on the same port. The registry's loopback push gate, one port above it, is
// left out on purpose too: it is a way into the same registry, and it checks a token on
// every write.
func serverBoundedLocalPorts(opts serverOptions) []int {
	bounded := append(agentBoundedLocalPorts(opts.kubeletPort),
		cmp.Or(opts.schedulerPort, executor.DefaultSchedulerPort),
		cmp.Or(opts.controllerManagerPort, executor.DefaultControllerManagerPort),
		bootstrapPort)
	if opts.etcdPosture() {
		bounded = append(bounded, cmp.Or(opts.etcdPeerPort, executor.DefaultEtcdPeerPort))
	}
	return bounded
}

// agentBoundedLocalPorts is serverBoundedLocalPorts for a worker, whose one
// control-plane listener is the kubelet API. A zero port has no default to stand for
// it, so it is left out.
func agentBoundedLocalPorts(kubeletPort int) []int {
	if kubeletPort == 0 {
		return nil
	}
	return []int{kubeletPort}
}
