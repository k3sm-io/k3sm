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
	"context"
	"log/slog"

	"k8s.io/client-go/kubernetes"
)

// boundedPortsHookSet holds what a build with a development flag does to keep a bounded
// namespace off the control-plane ports. A nil hook does nothing.
type boundedPortsHookSet struct {
	// server and agent return the ports that only the pods of a bounded namespace are
	// denied, on a server's own node and on a worker.
	server func(serverOptions) []int
	agent  func(kubeletPort int) []int
	// provisionServicePorts provisions the policy for the namespace's Services, and
	// returns it if that failed.
	provisionServicePorts func(context.Context, kubernetes.Interface, serverOptions, *slog.Logger) []clusterPolicy
	// servicePorts returns the ports that policy holds for a server started with args.
	// The status report compares the stored policy with them.
	servicePorts func(args []string) ([]int, error)
}

// boundedPortsHooks is empty in a build without the flag: a file under the flag's build
// tag fills it from an init function.
var boundedPortsHooks boundedPortsHookSet

// serverBoundedLocalPorts returns the local ports that only the pods of a bounded
// namespace are denied on a server's own node, and none without the hook.
func serverBoundedLocalPorts(opts serverOptions) []int {
	if boundedPortsHooks.server == nil {
		return nil
	}
	return boundedPortsHooks.server(opts)
}

// agentBoundedLocalPorts is serverBoundedLocalPorts for a worker.
func agentBoundedLocalPorts(kubeletPort int) []int {
	if boundedPortsHooks.agent == nil {
		return nil
	}
	return boundedPortsHooks.agent(kubeletPort)
}

// provisionBoundedServicePorts provisions the policy that keeps the Services of a bounded
// namespace off the control-plane ports, and returns it if that failed. Without the hook
// it sends nothing.
func provisionBoundedServicePorts(ctx context.Context, cs kubernetes.Interface, opts serverOptions, logger *slog.Logger) (failed []clusterPolicy) {
	if boundedPortsHooks.provisionServicePorts == nil {
		return nil
	}
	return boundedPortsHooks.provisionServicePorts(ctx, cs, opts, logger)
}
