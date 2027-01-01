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
	"reflect"
	"testing"

	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/ports"
)

// wantBoundedPortsHooks says whether this build fills boundedPortsHooks. The test file
// under the flag's build tag sets it from an init function.
var wantBoundedPortsHooks bool

// TestBoundedPortsHooks holds that a build without the flag has no hook, and that a build
// with it has every one.
func TestBoundedPortsHooks(t *testing.T) {
	hooks := reflect.ValueOf(boundedPortsHooks)
	for i := range hooks.NumField() {
		if set := !hooks.Field(i).IsNil(); set != wantBoundedPortsHooks {
			t.Errorf("hook %s set = %t, want %t", hooks.Type().Field(i).Name, set, wantBoundedPortsHooks)
		}
	}
}

// clearBoundedPortsHooks empties boundedPortsHooks until the test ends. The caller must
// not be parallel.
func clearBoundedPortsHooks(t *testing.T) {
	t.Helper()
	saved := boundedPortsHooks
	t.Cleanup(func() { boundedPortsHooks = saved })
	boundedPortsHooks = boundedPortsHookSet{}
}

// TestNoBoundedLocalPortsWithoutHooks pins that without the hooks the node is handed no
// bounded port, whatever the flags say.
func TestNoBoundedLocalPortsWithoutHooks(t *testing.T) {
	clearBoundedPortsHooks(t)
	server := serverOptions{kubeletPort: 12250, schedulerPort: 12259, controllerManagerPort: 12257, etcdPeerPort: 12380, clusterInit: true}
	if got := serverBoundedLocalPorts(server); got != nil {
		t.Errorf("serverBoundedLocalPorts = %v, want nil", got)
	}
	if got := agentBoundedLocalPorts(ports.KubeletAPIPort); got != nil {
		t.Errorf("agentBoundedLocalPorts = %v, want nil", got)
	}
}

// TestNoBoundedServicePortsWithoutHooks pins that without the hooks the API server is sent
// nothing.
func TestNoBoundedServicePortsWithoutHooks(t *testing.T) {
	clearBoundedPortsHooks(t)
	cs := fake.NewClientset()
	provisionBoundedServicePorts(context.Background(), cs, serverOptions{kubeletPort: 12250}, slog.New(slog.DiscardHandler))
	if actions := cs.Actions(); len(actions) != 0 {
		t.Errorf("sent %v, want nothing", actions)
	}
}
