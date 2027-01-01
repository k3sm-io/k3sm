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
	"testing"

	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/ports"
)

// TestNoBoundedLocalPortsInThisBuild pins that a build without the feature hands the
// node no bounded port, whatever the flags say.
func TestNoBoundedLocalPortsInThisBuild(t *testing.T) {
	server := serverOptions{kubeletPort: 12250, schedulerPort: 12259, controllerManagerPort: 12257, etcdPeerPort: 12380, clusterInit: true}
	if got := serverBoundedLocalPorts(server); got != nil {
		t.Errorf("serverBoundedLocalPorts = %v, want nil", got)
	}
	if got := agentBoundedLocalPorts(ports.KubeletAPIPort); got != nil {
		t.Errorf("agentBoundedLocalPorts = %v, want nil", got)
	}
}

// TestNoBoundedServicePortsInThisBuild pins that a build without the feature sends the
// API server nothing for it.
func TestNoBoundedServicePortsInThisBuild(t *testing.T) {
	cs := fake.NewClientset()
	provisionBoundedServicePorts(context.Background(), cs, serverOptions{kubeletPort: 12250}, slog.New(slog.DiscardHandler))
	if actions := cs.Actions(); len(actions) != 0 {
		t.Errorf("sent %v, want nothing", actions)
	}
}
