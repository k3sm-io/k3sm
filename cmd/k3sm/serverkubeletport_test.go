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
	"errors"
	"flag"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// TestServerRefusesZeroKubeletPort pins that an unusable --kubelet-port is
// refused with the other flags, before the work dir exists, instead of failing
// the node after the control plane is up. `k3sm server` is the only command with
// the flag: the agent's port is fixed and the standalone node takes --listen, so
// a command that gains the flag fails here until it has its own refusal.
func TestServerRefusesZeroKubeletPort(t *testing.T) {
	const flagName = "kubelet-port"

	for _, tc := range []struct {
		name    string
		port    string
		refused bool
	}{
		{"zero", "0", true},
		{"negative", "-1", true},
		{"above the range", "65536", true},
		{"lowest", "1", false},
		{"ordinary", "10450", false},
		{"highest", "65535", false},
	} {
		t.Run("server "+tc.name, func(t *testing.T) {
			var opts serverOptions
			flags := flag.NewFlagSet("server", flag.ContinueOnError)
			_ = registerServerFlags(flags, &opts) // the work-dir default; --work-dir is passed
			workDir := tempServerWorkDir(t)
			if err := flags.Parse([]string{"--work-dir", workDir, "--node-name", "server-a", "--" + flagName, tc.port}); err != nil {
				t.Fatalf("parse: %v", err)
			}
			err := validateServerOptions(&opts, nil, slog.New(slog.DiscardHandler))
			if !tc.refused {
				if err != nil {
					t.Fatalf("validateServerOptions = %v, want --%s %s accepted", err, flagName, tc.port)
				}
				return
			}
			if want := "--kubelet-port must be between 1 and 65535"; err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("validateServerOptions = %v, want an error saying %q", err, want)
			}
			if _, serr := os.Stat(workDir); !errors.Is(serr, fs.ErrNotExist) {
				t.Errorf("the refused start touched the work dir (stat: %v)", serr)
			}
		})
	}

	for _, tc := range []struct {
		command  string
		register func(*flag.FlagSet)
		takes    bool
	}{
		{"server", func(f *flag.FlagSet) { _ = registerServerFlags(f, &serverOptions{}) }, true},
		{"agent", func(f *flag.FlagSet) { registerAgentFlags(f, &agentOptions{}) }, false},
		{"node", func(f *flag.FlagSet) { registerNodeFlags(f, &nodeOptions{}) }, false},
	} {
		t.Run(tc.command+" flag surface", func(t *testing.T) {
			flags := flag.NewFlagSet(tc.command, flag.ContinueOnError)
			tc.register(flags)
			if got := flags.Lookup(flagName) != nil; got != tc.takes {
				t.Errorf("k3sm %s registers --%s = %v, want %v", tc.command, flagName, got, tc.takes)
			}
		})
	}
}
