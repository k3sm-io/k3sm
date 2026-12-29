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
	"slices"
	"testing"

	"k3sm.io/k3sm/pkg/aggregated"
)

// wantAggregatedAPIs names the APIs this build must serve. It is empty but for what
// the test files of a flag add from an init function, under the flag's build tag.
var wantAggregatedAPIs []string

// TestBuildRegistersItsAggregatedAPIs asserts on the packages the binary links: a
// build with no flag has no API to publish an APIService or a Service for, and no
// handler to serve.
func TestBuildRegistersItsAggregatedAPIs(t *testing.T) {
	var got []string
	for _, a := range aggregated.APIs() {
		got = append(got, a.Name)
		if a.Group == "" || a.Publish == nil || a.Handler == nil {
			t.Errorf("the %s API is registered without its group, its objects or its handler", a.Name)
		}
	}
	if !slices.Equal(got, wantAggregatedAPIs) {
		t.Fatalf("this build registers the aggregated APIs %q, want %q", got, wantAggregatedAPIs)
	}
}
