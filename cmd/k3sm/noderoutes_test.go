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
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"testing"

	"k3sm.io/k3sm/pkg/provider"
	"k3sm.io/k3sm/pkg/provider/vkadapter"
)

// wantNodeIdentities names the identities this build must admit to routes of its
// own. It is empty but for what the test files of a flag add from an init function,
// under the flag's build tag.
var wantNodeIdentities []string

// TestBuildAddsItsNodeRoutes holds that a build with no flag adds nothing to the
// kubelet endpoint.
func TestBuildAddsItsNodeRoutes(t *testing.T) {
	var got []string
	for _, set := range extraNodeRoutes {
		got = append(got, set.identity)
	}
	if !slices.Equal(got, wantNodeIdentities) {
		t.Fatalf("this build adds node routes for %q, want %q", got, wantNodeIdentities)
	}
}

// TestAddNodeRoutes holds that HTTP/2 is offered only beside routes of the build's
// own, and that a set whose identity cannot be admitted stops the node.
func TestAddNodeRoutes(t *testing.T) {
	set := func(identity string, paths ...string) nodeRoutes {
		return nodeRoutes{identity: identity, routes: func(vkadapter.Provider) []vkadapter.Route {
			var out []vkadapter.Route
			for _, p := range paths {
				out = append(out, vkadapter.Route{Pattern: p, Handler: http.NotFoundHandler()})
			}
			return out
		}}
	}
	for _, tc := range []struct {
		name   string
		sets   []nodeRoutes
		routes int
		err    error
	}{
		{"none", nil, 0, nil},
		{"a set with nothing to serve", []nodeRoutes{set("a")}, 0, nil},
		{"two sets", []nodeRoutes{set("a", "/a", "/b"), set("b", "/c")}, 3, nil},
		{"no identity", []nodeRoutes{set("", "/a")}, 0, provider.ErrRouteIdentity},
		{"a route of two identities", []nodeRoutes{set("a", "/a"), set("b", "/a")}, 0, provider.ErrRouteIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, routes, err := addNodeRoutes(testKubeletAuth(t), tc.sets, nil)
			if !errors.Is(err, tc.err) || len(routes) != tc.routes || (auth == nil) != (tc.err != nil) {
				t.Fatalf("addNodeRoutes = %v, %d routes, %v, want %d and %v", auth, len(routes), err, tc.routes, tc.err)
			}
			cfg := &tls.Config{MinVersion: tls.VersionTLS12}
			offerHTTP2(cfg, routes)
			if got := slices.Contains(cfg.NextProtos, "h2"); got != (tc.routes > 0) {
				t.Errorf("HTTP/2 offered = %v with %d routes", got, tc.routes)
			}
		})
	}
}
