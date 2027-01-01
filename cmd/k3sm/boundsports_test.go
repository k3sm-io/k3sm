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
	"flag"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"

	"k8s.io/client-go/rest"

	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/hostnet"
	"k3sm.io/k3sm/pkg/ports"
	"k3sm.io/k3sm/pkg/registrysvc"
)

// TestBoundedLocalPorts holds each role's bounded ports to the options its listeners
// read, and their way into the runtime configuration.
func TestBoundedLocalPorts(t *testing.T) {
	// No port here is a default, so a number written twice in the code shows.
	moved := []string{
		"--kubelet-port", "12250", "--scheduler-port", "12259", "--controller-manager-port", "12257",
		"--etcd-peer-port", "12380", "--etcd-metrics-port", "12381", "--kine-port", "12379",
		"--api-port", "12444", "--registry-port", "12450",
	}
	parse := func(t *testing.T, args ...string) serverOptions {
		t.Helper()
		var opts serverOptions
		fs := flag.NewFlagSet("server", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		if err := registerServerFlags(fs, &opts); err != nil {
			t.Fatalf("registerServerFlags: %v", err)
		}
		if err := fs.Parse(args); err != nil {
			t.Fatalf("parse %v: %v", args, err)
		}
		return opts
	}
	// These stay open to a bounded pod: cluster DNS, the API server, the registry and
	// the registry's loopback push gate.
	reachable := func(t *testing.T, opts serverOptions, got []int) {
		t.Helper()
		for _, port := range []int{53, 443, executor.DefaultAPIServerPort, opts.apiPort,
			executor.DefaultRegistryPort, opts.registryPort, registrysvc.FlatServicePort,
			registrysvc.GatePort(executor.DefaultRegistryPort), registrysvc.GatePort(opts.registryPort)} {
			if slices.Contains(got, port) {
				t.Errorf("bounded ports %v hold %d, which stays open", got, port)
			}
		}
	}

	for _, tt := range []struct {
		name string
		args []string
		want []int
	}{
		{name: "default flags", want: []int{10250, 10259, 10257, 9345}},
		{name: "default flags, --cluster-init", args: []string{"--cluster-init"}, want: []int{10250, 10259, 10257, 9345, 2380}},
		{name: "moved ports", args: moved, want: []int{12250, 12259, 12257, bootstrapPort}},
		{name: "moved ports, --cluster-init", args: append(slices.Clone(moved), "--cluster-init"), want: []int{12250, 12259, 12257, bootstrapPort, 12380}},
		{name: "moved ports, --server-join", args: append(slices.Clone(moved), "--server-join"), want: []int{12250, 12259, 12257, bootstrapPort, 12380}},
		// The executor listens on its default where one of these is zero.
		{name: "zero ports", args: []string{"--scheduler-port", "0", "--controller-manager-port", "0", "--etcd-peer-port", "0"},
			want: []int{10250, 10259, 10257, 9345}},
		{name: "zero ports, --cluster-init", args: []string{"--scheduler-port", "0", "--controller-manager-port", "0", "--etcd-peer-port", "0", "--cluster-init"},
			want: []int{10250, 10259, 10257, 9345, 2380}},
		{name: "a zero kubelet port is left out", args: []string{"--kubelet-port", "0"}, want: []int{10259, 10257, 9345}},
	} {
		t.Run("server/"+tt.name, func(t *testing.T) {
			opts := parse(t, tt.args...)
			got := serverBoundedLocalPorts(opts)
			if !slices.Equal(got, tt.want) {
				t.Errorf("serverBoundedLocalPorts = %v, want %v", got, tt.want)
			}
			reachable(t, opts, got)
		})
	}

	t.Run("agent", func(t *testing.T) {
		if got := agentBoundedLocalPorts(12250); !slices.Equal(got, []int{12250}) {
			t.Errorf("agentBoundedLocalPorts(12250) = %v, want [12250]", got)
		}
		if got := agentBoundedLocalPorts(0); len(got) != 0 {
			t.Errorf("agentBoundedLocalPorts(0) = %v, want none", got)
		}
	})

	t.Run("the server's node carries them to the runtime", func(t *testing.T) {
		opts := parse(t, append(slices.Clone(moved), "--cluster-init", "--node-name", "n1",
			"--work-dir", filepath.Join(t.TempDir(), "server"))...)
		if _, err := certs.EnsureHierarchy(opts.workDir, opts.role(), opts.posture()); err != nil {
			t.Fatalf("EnsureHierarchy: %v", err)
		}
		nodeOpts, err := serverNodeOptions(serverPlan{opts: opts}, &rest.Config{Host: "https://127.0.0.1:6443"}, nodeOptions{}, serverNodeWiring{}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("serverNodeOptions: %v", err)
		}
		cfg := runtimedConfig(nodeOpts, nil)
		if want := []int{12250, 12259, 12257, bootstrapPort, 12380}; !slices.Equal(cfg.BoundedLocalPorts, want) {
			t.Errorf("BoundedLocalPorts = %v, want %v", cfg.BoundedLocalPorts, want)
		}
		// What every pod is denied does not grow.
		if want := []int{12379, 12381}; !slices.Equal(cfg.DeniedLocalPorts, want) {
			t.Errorf("DeniedLocalPorts = %v, want %v", cfg.DeniedLocalPorts, want)
		}
	})

	t.Run("the agent's node carries its own to the runtime", func(t *testing.T) {
		join := &bootstrap.JoinResult{PodCIDR: "100.64.2.0/24", MeshIP: "100.64.2.1"}
		nodeOpts := agentNodeOptions(agentOptions{}, join, "", hostnet.Mode{Backend: hostnet.BackendHelper}, nil)
		cfg := runtimedConfig(nodeOpts, nil)
		if want := []int{ports.KubeletAPIPort}; !slices.Equal(cfg.BoundedLocalPorts, want) {
			t.Errorf("BoundedLocalPorts = %v, want %v", cfg.BoundedLocalPorts, want)
		}
		if nodeOpts.kubeletPort != ports.KubeletAPIPort {
			t.Errorf("the agent's kubelet API port is %d and its bounded port %d", nodeOpts.kubeletPort, ports.KubeletAPIPort)
		}
		if len(cfg.DeniedLocalPorts) != 0 {
			t.Errorf("DeniedLocalPorts = %v, want none", cfg.DeniedLocalPorts)
		}
	})

	t.Run("a standalone node has none", func(t *testing.T) {
		if got := runtimedConfig(nodeOptions{standalone: true}, nil).BoundedLocalPorts; len(got) != 0 {
			t.Errorf("BoundedLocalPorts = %v, want none", got)
		}
	})
}
