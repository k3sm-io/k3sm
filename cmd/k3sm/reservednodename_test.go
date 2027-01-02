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
	"log/slog"
	"slices"
	"strings"
	"testing"

	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
)

// TestTLSSANDNSNamesLeavesOutAddresses pins what reaches the join handler.
func TestTLSSANDNSNamesLeavesOutAddresses(t *testing.T) {
	got := tlsSANDNSNames([]string{"api.example.test", "192.0.2.5", "fd00::1", "lb.example.test"})
	if !slices.Equal(got, []string{"api.example.test", "lb.example.test"}) {
		t.Errorf("got %v", got)
	}
}

// TestWarnReservedNodeName pins what an installed node under a reserved name reads
// on restart: it is told, and only when it reuses its credential.
func TestWarnReservedNodeName(t *testing.T) {
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	warnReservedNodeName(logger, startModeReuseCredential, "worker-a", "corp.internal")
	warnReservedNodeName(logger, startModeTokenJoin, "localhost", "")
	if logs.Len() != 0 {
		t.Errorf("warned with nothing to say: %s", logs.String())
	}
	warnReservedNodeName(logger, startModeReuseCredential, "localhost", "")
	for _, want := range []string{"keeps running", "will be refused", "localhost", "--node-name"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("warning %q does not say %q", logs.String(), want)
		}
	}
}

// TestWarnReservedNodeNameUnderTheClusterDomain pins that the agent judges its name
// under its own --cluster-domain.
func TestWarnReservedNodeNameUnderTheClusterDomain(t *testing.T) {
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	warnReservedNodeName(logger, startModeReuseCredential, "worker.corp.internal", "cluster.local")
	if logs.Len() != 0 {
		t.Errorf("warned of a name under a domain that is not this agent's: %s", logs.String())
	}
	warnReservedNodeName(logger, startModeReuseCredential, "worker.corp.internal", "corp.internal")
	if !strings.Contains(logs.String(), "worker.corp.internal") {
		t.Errorf("no warning names the node: %q", logs.String())
	}
}

// TestJoinServerConfigCarriesTheNodeNameRules pins the wiring from the server's flags
// to the join server: --cluster-domain, --tls-san and the registry's Service names.
func TestJoinServerConfigCarriesTheNodeNameRules(t *testing.T) {
	plan := serverPlan{
		opts: serverOptions{
			workDir: t.TempDir(), nodeName: "k3sm-host", meshIP: "100.64.0.1",
			domain: "corp.internal", tlsSANs: []string{"api.example.test"},
		},
		serverPKI: serverPKI{hierarchy: &certs.Hierarchy{}},
	}
	cfg := bootstrapServerConfig(joinSupervisorDeps(plan, nil, serverMesh{}), quietLogger())
	if cfg.ClusterDomain != "corp.internal" {
		t.Errorf("ClusterDomain = %q, want the --cluster-domain", cfg.ClusterDomain)
	}
	for _, name := range []string{"api.example.test", "registry-k3sm", "registry-k3sm.k3sm-registry"} {
		if err := bootstrap.CheckReservedNodeName(name, cfg.ReservedNodeNames); err == nil {
			t.Errorf("the join server does not reserve %s: %v", name, cfg.ReservedNodeNames)
		}
	}
}
