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
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/version"
)

// wantFlagVerbs names the verbs this build must have beside the list below. It is
// empty but for what the test files of a flag add from an init function, under the
// flag's build tag. Each is hidden, because the usage text is the same in every build.
var wantFlagVerbs []string

// TestDispatchTableMatchesLiteralVerbList compares the table with a list written
// out here, in order, so a verb cannot be added, removed, renamed or hidden
// without a deliberate change to this list. The names are literals on purpose:
// none is read from a constant the table shares.
func TestDispatchTableMatchesLiteralVerbList(t *testing.T) {
	want := []struct {
		name    string
		aliases []string
		hidden  bool
	}{
		{name: "version", aliases: []string{"-v", "--version"}},
		{name: "help", aliases: []string{"-h", "--help"}, hidden: true},
		{name: "server"},
		{name: "node"},
		{name: "agent"},
		{name: "netd"},
		{name: "install"},
		{name: "payload", hidden: true},
		{name: "stop"},
		{name: "start"},
		{name: "restart"},
		{name: "network"},
		{name: "share"},
		{name: "expose"},
		{name: "__netd-remove-mesh", hidden: true},
		{name: "uninstall"},
		{name: "datavol"},
		{name: "token"},
		{name: "certificate"},
		{name: "snapshot"},
		{name: "secrets-encrypt"},
		{name: "keys"},
		{name: "interconnect"},
		{name: "kubectl"},
		{name: "kubeconfig"},
		{name: "status"},
		{name: "alerts"},
		{name: "update"},
		{name: "doctor"},
		{name: "dev"},
		{name: "build"},
		{name: "builder"},
		{name: "image"},
		{name: "files"},
		{name: "model"},
		{name: "registry"},
	}
	for _, name := range wantFlagVerbs {
		v := want[0]
		v.name, v.aliases, v.hidden = name, nil, true
		want = append(want, v)
	}
	if len(topVerbs) != len(want) {
		t.Errorf("the table has %d verbs, the list %d", len(topVerbs), len(want))
	}
	for i := range min(len(topVerbs), len(want)) {
		got, w := topVerbs[i], want[i]
		if got.name != w.name || !slices.Equal(got.aliases, w.aliases) || got.hidden != w.hidden {
			t.Errorf("verb %d = %q aliases %q hidden %v, want %q aliases %q hidden %v",
				i, got.name, got.aliases, got.hidden, w.name, w.aliases, w.hidden)
		}
	}
	for _, v := range topVerbs {
		if v.mark != verbOpen {
			t.Errorf("%s has mark %d, want open (%d)", v.name, v.mark, verbOpen)
		}
		if v.run == nil {
			t.Errorf("%s has no handler", v.name)
		}
		if listed := strings.Contains(usage, "\n  "+v.name+" "); listed == v.hidden {
			t.Errorf("%s: listed in the usage text = %v, hidden = %v", v.name, listed, v.hidden)
		}
	}
}

// TestExitMappingErrorPrefixAndUsageExit2WithStubHandlers runs every name and
// alias of the table with stub handlers in place of the real ones, and pins the
// exit code and the exact output for each way a run can end.
func TestExitMappingErrorPrefixAndUsageExit2WithStubHandlers(t *testing.T) {
	// stubbed is the real table with each handler replaced.
	stubbed := func(run verbFunc) []topVerb {
		table := slices.Clone(topVerbs)
		for i := range table {
			table[i].run = run
		}
		return table
	}
	exec := func(table []topVerb, argv ...string) (code int, stdout, stderr string) {
		var out, errOut bytes.Buffer
		code = dispatch(table, argv, &out, &errOut)
		return code, out.String(), errOut.String()
	}

	failing := stubbed(func([]string, io.Writer, io.Writer) (int, error) { return 0, errors.New("stub failure") })
	for _, v := range topVerbs {
		for _, spelling := range append([]string{v.name}, v.aliases...) {
			t.Run("error/"+spelling, func(t *testing.T) {
				code, stdout, stderr := exec(failing, "k3sm", spelling)
				if want := "k3sm " + v.name + ": stub failure\n"; code != 1 || stdout != "" || stderr != want {
					t.Errorf("exit %d, stdout %q, stderr %q; want exit 1, stderr %q", code, stdout, stderr, want)
				}
			})
		}
	}

	for _, wantCode := range []int{0, 1, 2, 3, 4, 6} {
		t.Run(fmt.Sprintf("own exit code/%d", wantCode), func(t *testing.T) {
			var gotArgs []string
			table := stubbed(func(args []string, stdout, stderr io.Writer) (int, error) {
				gotArgs = args
				fmt.Fprint(stdout, "to stdout")
				fmt.Fprint(stderr, "to stderr")
				return wantCode, nil
			})
			code, stdout, stderr := exec(table, "k3sm", "status", "-o", "json")
			if code != wantCode || stdout != "to stdout" || stderr != "to stderr" {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d and only the handler's output", code, stdout, stderr, wantCode)
			}
			if want := []string{"-o", "json"}; !slices.Equal(gotArgs, want) {
				t.Errorf("handler args = %q, want %q", gotArgs, want)
			}
		})
	}

	t.Run("install names a node left cordoned", func(t *testing.T) {
		cordoned := stubbed(func([]string, io.Writer, io.Writer) (int, error) { return 0, install.ErrNodeStillCordoned })
		var marker bytes.Buffer
		reportStillCordoned(install.ErrNodeStillCordoned, &marker)
		if marker.Len() == 0 {
			t.Fatal("reportStillCordoned printed nothing for its own sentinel")
		}
		want := fmt.Sprintf("k3sm install: %v\n%s", install.ErrNodeStillCordoned, marker.String())
		if code, _, stderr := exec(cordoned, "k3sm", "install"); code != 1 || stderr != want {
			t.Errorf("exit %d, stderr %q; want exit 1, stderr %q", code, stderr, want)
		}
	})

	// The usage exits run no handler at all.
	unreached := stubbed(func([]string, io.Writer, io.Writer) (int, error) {
		t.Error("a handler ran for a usage error")
		return 0, nil
	})
	usageText := fmt.Sprintf(usage, version.Get().Version)
	for _, tc := range []struct {
		name string
		argv []string
		want string
	}{
		{"no argv", nil, usageText},
		{"no verb", []string{"k3sm"}, usageText},
		{"unknown verb", []string{"k3sm", "frobnicate", "server"}, "k3sm: unknown command \"frobnicate\"\n\n" + usageText},
		{"empty verb", []string{"k3sm", ""}, "k3sm: unknown command \"\"\n\n" + usageText},
		{"verb prefix", []string{"k3sm", "serv"}, "k3sm: unknown command \"serv\"\n\n" + usageText},
	} {
		t.Run("usage/"+tc.name, func(t *testing.T) {
			if code, stdout, stderr := exec(unreached, tc.argv...); code != 2 || stdout != "" || stderr != tc.want {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2, stderr %q", code, stdout, stderr, tc.want)
			}
		})
	}
}
