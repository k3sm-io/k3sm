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
	"flag"
	"fmt"
	"io"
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
		servicePorts:          boundedServicePortsOf,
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

// boundedServicePortsOf is boundedServicePorts for a server started with args.
func boundedServicePortsOf(args []string) ([]int, error) {
	var opts serverOptions
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	// The error is that of the default work dir, which no port depends on.
	_ = registerServerFlags(fs, &opts)
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("parse the server's arguments: %w", err)
	}
	return boundedServicePorts(opts), nil
}

// provisionServicePortPolicy provisions the admission policy that keeps the Services of
// a bounded namespace off boundedServicePorts, and returns it if that failed. The node's
// own deny does not reach them, because the Service proxy dials from outside the pod's
// sandbox. It is not an entry of extraClusterPolicies, which are handed no server options.
func provisionServicePortPolicy(ctx context.Context, cs kubernetes.Interface, opts serverOptions, logger *slog.Logger) (failed []clusterPolicy) {
	bounded := boundedServicePorts(opts)
	return provisionPolicies(ctx, cs, []clusterPolicy{{
		control: "the namespace bounds control (the ports a Service may lead to)",
		provision: func(ctx context.Context, cs kubernetes.Interface) error {
			if err := policy.ProvisionNamespaceServicePorts(ctx, cs, bounded); err != nil {
				return fmt.Errorf("a Service of a namespace with pod bounds may lead to a control-plane port: %w", err)
			}
			return nil
		},
	}}, logger)
}
