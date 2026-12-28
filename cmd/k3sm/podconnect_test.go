//go:build pod_connect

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

// TestPodConnectBuildRegistersOneAPI is the counterpart of
// TestDefaultBuildRegistersNoAggregatedAPI: the tag is what adds the API.
func TestPodConnectBuildRegistersOneAPI(t *testing.T) {
	apis := aggregated.APIs()
	if len(apis) != 1 || apis[0].Name != "connect" {
		t.Fatalf("aggregated APIs = %+v, want connect alone", apis)
	}
	if apis[0].Group == "" || apis[0].Publish == nil || apis[0].Handler == nil {
		t.Fatal("the connect API is registered without its group, its objects or its handler")
	}
}
