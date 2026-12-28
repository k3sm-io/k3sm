//go:build !pod_connect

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
	"testing"

	"k3sm.io/k3sm/pkg/aggregated"
)

// TestDefaultBuildRegistersNoAggregatedAPI asserts on the packages the binary
// links: with no build tag there is no API to publish an APIService or a Service
// for, and no handler to serve.
func TestDefaultBuildRegistersNoAggregatedAPI(t *testing.T) {
	if apis := aggregated.APIs(); len(apis) != 0 {
		t.Fatalf("a build without tags registers %d aggregated APIs, want none: %+v", len(apis), apis)
	}
}
