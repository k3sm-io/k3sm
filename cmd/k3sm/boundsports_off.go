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

package main

import (
	"context"
	"log/slog"

	"k8s.io/client-go/kubernetes"
)

// serverBoundedLocalPorts returns no port in this build.
func serverBoundedLocalPorts(serverOptions) []int { return nil }

// agentBoundedLocalPorts returns no port in this build.
func agentBoundedLocalPorts(int) []int { return nil }

// provisionBoundedServicePorts provisions nothing in this build.
func provisionBoundedServicePorts(context.Context, kubernetes.Interface, serverOptions, *slog.Logger) {
}
