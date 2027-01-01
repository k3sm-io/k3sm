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
	"context"
	"log/slog"
	"slices"

	"k8s.io/client-go/kubernetes"

	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/policy"
	"k3sm.io/k3sm/pkg/ports"
)

func init() {
	boundedPortsHooks = boundedPortsHookSet{
		server:                serverControlPlanePorts,
		agent:                 agentControlPlanePorts,
		provisionServicePorts: provisionServicePortPolicy,
	}
}

// serverControlPlanePorts returns the control-plane ports of a server's own node that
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
func serverControlPlanePorts(opts serverOptions) []int {
	bounded := append(agentControlPlanePorts(opts.kubeletPort),
		cmp.Or(opts.schedulerPort, executor.DefaultSchedulerPort),
		cmp.Or(opts.controllerManagerPort, executor.DefaultControllerManagerPort),
		bootstrapPort)
	if opts.etcdPosture() {
		bounded = append(bounded, cmp.Or(opts.etcdPeerPort, executor.DefaultEtcdPeerPort))
	}
	return bounded
}

// agentControlPlanePorts is serverControlPlanePorts for a worker, whose one
// control-plane listener is the kubelet API. A zero port has no default to stand for
// it, so it is left out.
func agentControlPlanePorts(kubeletPort int) []int {
	if kubeletPort == 0 {
		return nil
	}
	return []int{kubeletPort}
}

// boundedServicePorts returns the ports that a Service of a bounded namespace may not
// lead to, sorted and each of them once: the server's own (serverControlPlanePorts) and
// the kubelet API port of every worker, which stays when the server's own is moved. It is
// never empty.
func boundedServicePorts(opts serverOptions) []int {
	bounded := append(serverControlPlanePorts(opts), ports.KubeletAPIPort)
	slices.Sort(bounded)
	return slices.Compact(bounded)
}

// provisionServicePortPolicy provisions the admission policy that keeps the Services of
// a bounded namespace off boundedServicePorts. The node's own deny does not reach them,
// because the Service proxy dials from outside the pod's sandbox. It makes a bounded
// number of attempts, then logs the failure and returns, as provisionClusterPolicies does
// for its own steps. It is not an entry of extraClusterPolicies, which are handed no
// server options.
func provisionServicePortPolicy(ctx context.Context, cs kubernetes.Interface, opts serverOptions, logger *slog.Logger) {
	bounded := boundedServicePorts(opts)
	if err := provisionWithRetry(ctx, cs, func(ctx context.Context, cs kubernetes.Interface) error {
		return policy.ProvisionNamespaceServicePorts(ctx, cs, bounded)
	}); err != nil {
		logger.Error("provision the Service port policy: a Service of a namespace with pod bounds may now lead to a control-plane port", "err", err)
	}
}
