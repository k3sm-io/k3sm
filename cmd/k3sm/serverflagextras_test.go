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
	"slices"
	"testing"
)

// wantExtraServerFlags names the server options this build adds. It is empty but for
// what the test files of a flag add from an init function, under the flag's build tag.
var wantExtraServerFlags []string

// TestBuildAddsItsServerFlags holds that a build with no flag adds no server option,
// and that `k3sm server` takes exactly the ones the flags of a flagged build name.
func TestBuildAddsItsServerFlags(t *testing.T) {
	extras := flag.NewFlagSet("extras", flag.ContinueOnError)
	registerExtraServerFlags(extras)
	var got []string
	extras.VisitAll(func(f *flag.Flag) { got = append(got, f.Name) })
	if want := slices.Sorted(slices.Values(wantExtraServerFlags)); !slices.Equal(got, want) {
		t.Fatalf("this build adds the server options %q, want %q", got, want)
	}

	server := flag.NewFlagSet("server", flag.ContinueOnError)
	server.SetOutput(io.Discard)
	_ = registerServerFlags(server, &serverOptions{})
	for _, name := range got {
		if server.Lookup(name) == nil {
			t.Errorf("k3sm server does not take the added option %q", name)
		}
	}
}
