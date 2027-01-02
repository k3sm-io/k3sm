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
	"context"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"testing"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/hostnet"
	"k3sm.io/k3sm/pkg/ports"
	"k3sm.io/k3sm/pkg/registrysvc"
)

func init() { wantBoundedPortsHooks = true }

// movedServerPorts are flags that move every port a server can move. None is a default,
// so a number written twice in the code shows.
var movedServerPorts = []string{
	"--kubelet-port", "12250", "--scheduler-port", "12259", "--controller-manager-port", "12257",
	"--etcd-peer-port", "12380", "--etcd-metrics-port", "12381", "--kine-port", "12379",
	"--api-port", "12444", "--registry-port", "12450",
}

// parseServerOptions returns the options that `k3sm server` takes from args.
func parseServerOptions(t *testing.T, args ...string) serverOptions {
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

// checkReachable holds got to leave out what stays open to a bounded pod: cluster DNS, the
// API server, the registry and the registry's loopback push gate.
func checkReachable(t *testing.T, opts serverOptions, got []int) {
	t.Helper()
	for _, port := range []int{53, 443, executor.DefaultAPIServerPort, opts.apiPort,
		executor.DefaultRegistryPort, opts.registryPort, registrysvc.FlatServicePort,
		registrysvc.GatePort(executor.DefaultRegistryPort), registrysvc.GatePort(opts.registryPort)} {
		if slices.Contains(got, port) {
			t.Errorf("bounded ports %v hold %d, which stays open", got, port)
		}
	}
}

// TestBoundedLocalPorts holds each role's bounded ports to the options its listeners
// read, and their way into the runtime configuration.
func TestBoundedLocalPorts(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want []int
	}{
		{name: "default flags", want: []int{10250, 10259, 10257, 9345}},
		{name: "default flags, --cluster-init", args: []string{"--cluster-init"}, want: []int{10250, 10259, 10257, 9345, 2380}},
		{name: "moved ports", args: movedServerPorts, want: []int{12250, 12259, 12257, bootstrapPort}},
		{name: "moved ports, --cluster-init", args: append(slices.Clone(movedServerPorts), "--cluster-init"), want: []int{12250, 12259, 12257, bootstrapPort, 12380}},
		{name: "moved ports, --server-join", args: append(slices.Clone(movedServerPorts), "--server-join"), want: []int{12250, 12259, 12257, bootstrapPort, 12380}},
		// The executor listens on its default where one of these is zero.
		{name: "zero ports", args: []string{"--scheduler-port", "0", "--controller-manager-port", "0", "--etcd-peer-port", "0"},
			want: []int{10250, 10259, 10257, 9345}},
		{name: "zero ports, --cluster-init", args: []string{"--scheduler-port", "0", "--controller-manager-port", "0", "--etcd-peer-port", "0", "--cluster-init"},
			want: []int{10250, 10259, 10257, 9345, 2380}},
		{name: "a zero kubelet port is left out", args: []string{"--kubelet-port", "0"}, want: []int{10259, 10257, 9345}},
	} {
		t.Run("server/"+tt.name, func(t *testing.T) {
			opts := parseServerOptions(t, tt.args...)
			got := serverBoundedLocalPorts(opts)
			if !slices.Equal(got, tt.want) {
				t.Errorf("serverBoundedLocalPorts = %v, want %v", got, tt.want)
			}
			checkReachable(t, opts, got)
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
		opts := parseServerOptions(t, append(slices.Clone(movedServerPorts), "--cluster-init", "--node-name", "n1",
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

// createdObject is one object a client created: its name, and the JSON it sent.
type createdObject struct{ name, body string }

// createRecorder is an API server on which every create succeeds. It keeps what was
// created, in order.
type createRecorder struct{ created []createdObject }

func (c *createRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var obj struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c.created = append(c.created, createdObject{obj.Metadata.Name, string(body)})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(body)
}

// policyPorts returns the ports the policy in body refuses: its variable controlPlanePorts,
// a CEL list of numbers, which reads as JSON too.
func policyPorts(t *testing.T, body string) []int {
	t.Helper()
	var policy struct {
		Spec struct {
			Variables []struct{ Name, Expression string } `json:"variables"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(body), &policy); err != nil {
		t.Fatalf("decode the policy: %v", err)
	}
	for _, v := range policy.Spec.Variables {
		if v.Name != "controlPlanePorts" {
			continue
		}
		var ports []int
		if err := json.Unmarshal([]byte(v.Expression), &ports); err != nil {
			t.Fatalf("read the ports %q: %v", v.Expression, err)
		}
		return ports
	}
	t.Fatalf("the policy has no variable controlPlanePorts: %s", body)
	return nil
}

// TestBoundedServicePortsOfBadArguments holds that arguments the server does not take are an
// error and never the default ports.
func TestBoundedServicePortsOfBadArguments(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
	}{
		{"an unknown flag", []string{"--no-such-flag"}},
		{"a port that is no number", []string{"--kubelet-port", "kubelet"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := boundedServicePortsOf(tt.args); err == nil || got != nil {
				t.Errorf("boundedServicePortsOf(%q) = %v, %v, want no ports and an error", tt.args, got, err)
			}
		})
	}
}

// TestBoundedServicePortsWiring holds the ports that a bounded namespace's Services may not
// lead to, and that bringing the cluster up provisions the policy with them.
func TestBoundedServicePortsWiring(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want []int
	}{
		{name: "default flags", want: []int{9345, 10250, 10257, 10259}},
		{name: "default flags, --cluster-init", args: []string{"--cluster-init"}, want: []int{2380, 9345, 10250, 10257, 10259}},
		// The workers' kubelet port stays when the server's own moves.
		{name: "moved ports", args: movedServerPorts, want: []int{9345, 10250, 12250, 12257, 12259}},
		{name: "moved ports, --cluster-init", args: append(slices.Clone(movedServerPorts), "--cluster-init"),
			want: []int{9345, 10250, 12250, 12257, 12259, 12380}},
		{name: "moved ports, --server-join", args: append(slices.Clone(movedServerPorts), "--server-join"),
			want: []int{9345, 10250, 12250, 12257, 12259, 12380}},
		{name: "a zero kubelet port", args: []string{"--kubelet-port", "0"}, want: []int{9345, 10250, 10257, 10259}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := parseServerOptions(t, tt.args...)
			got := boundedServicePorts(opts)
			if !slices.Equal(got, tt.want) {
				t.Errorf("boundedServicePorts = %v, want %v", got, tt.want)
			}
			// The status report compares the stored policy with these.
			if of, err := boundedServicePortsOf(tt.args); err != nil || !slices.Equal(of, tt.want) {
				t.Errorf("boundedServicePortsOf = %v, %v, want %v", of, err, tt.want)
			}
			checkReachable(t, opts, got)

			mode, err := hostnet.ResolveFor("none", 501)
			if err != nil {
				t.Fatalf("hostnet.ResolveFor: %v", err)
			}
			api := &createRecorder{}
			cfg := stubServer(t, api)
			cfg.ContentType = "application/json"
			stop, err := provisionServerCluster(context.Background(), serverPlan{opts: opts, mode: mode}, cfg, fake.NewClientset(), slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatalf("provisionServerCluster: %v", err)
			}
			defer stop()
			// It comes after the whole of provisionClusterPolicies. The RBAC graph goes
			// through the other client.
			var names []string
			for _, o := range api.created {
				names = append(names, o.name)
			}
			const policyName = "k3sm-namespace-service-ports"
			at := slices.Index(names, policyName)
			if at < 1 || !slices.Equal(names[at:], []string{policyName, policyName + "-binding"}) {
				t.Fatalf("created %q, want %s and its binding last", names, policyName)
			}
			if ports := policyPorts(t, api.created[at].body); !slices.Equal(ports, tt.want) {
				t.Errorf("the policy holds the ports %v, want %v", ports, tt.want)
			}
		})
	}
}
