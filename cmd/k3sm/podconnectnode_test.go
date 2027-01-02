//go:build k3sm_flag_pod_connect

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
	"strings"
	"testing"

	discoveryv1 "k8s.io/api/discovery/v1"

	"k3sm.io/k3sm/pkg/addons"
	"k3sm.io/k3sm/pkg/aggregated"
	"k3sm.io/k3sm/pkg/certs"
)

// TestConnectAPIIsPublished holds what a flagged server registers, and that it leaves
// the Service when it stops.
func TestConnectAPIIsPublished(t *testing.T) {
	aggregated.Declare()
	f := newAggregatedFixture(t)
	stop, err := serveAggregatedAPIs(t.Context(), aggregated.APIs(), f.aggregatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	f.awaitApplied(t, "APIService")
	stop()

	var kinds []string
	for i, obj := range f.objects {
		kinds = append(kinds, obj.GetObjectKind().GroupVersionKind().Kind)
		if f.managers[i] != addons.AggregatedAPIFieldManager {
			t.Errorf("%s is applied under %q", kinds[i], f.managers[i])
		}
		if s, ok := obj.(*discoveryv1.EndpointSlice); ok {
			if len(s.Ports) != 1 || *s.Ports[0].Port != 4711 || len(s.Endpoints) != 1 || !slices.Equal(s.Endpoints[0].Addresses, []string{"100.64.0.1"}) {
				t.Errorf("slice = %+v, want the listener's address", s)
			}
		}
	}
	if want := []string{"Service", "EndpointSlice", "APIService"}; !slices.Equal(kinds, want) {
		t.Errorf("applied %q, want %q", kinds, want)
	}
	if got := f.noted(); !slices.Contains(got, "remove kube-system/k3sm-connect-mac-1") {
		t.Errorf("the server did %q, want its slice removed", got)
	}
}

// TestConnectNeedsTheSigningCA holds that a server which cannot issue the identity for
// its nodes does not start, and serves no API that could reach none.
func TestConnectNeedsTheSigningCA(t *testing.T) {
	f := newAggregatedFixture(t)
	f.hier.Signing = &certs.CA{}
	stop, err := serveAggregatedAPIs(t.Context(), aggregated.APIs(), f.aggregatedConfig)
	if err == nil || !strings.Contains(err.Error(), "issue the node client certificate") {
		t.Errorf("err = %v, want it to name the node client certificate", err)
	}
	stop()
	if got := f.noted(); !slices.Equal(got, []string{"hierarchy"}) {
		t.Errorf("the server did %q, want nothing after the hierarchy", got)
	}
}
