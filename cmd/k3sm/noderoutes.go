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
	"fmt"

	"k3sm.io/k3sm/pkg/provider"
	"k3sm.io/k3sm/pkg/provider/vkadapter"
)

// nodeRoutes is a set of routes that a build adds to the node's kubelet endpoint,
// with the one client identity that may call them.
type nodeRoutes struct {
	// identity is the CommonName of the client certificate the routes admit. It is
	// admitted to nothing else there, and no other identity is admitted to them.
	identity string
	// routes returns the routes, whose patterns are exact paths. It returns none
	// for a provider that has nothing behind them.
	routes func(prov vkadapter.Provider) []vkadapter.Route
}

// extraNodeRoutes holds the routes that only some builds have. Each is appended by
// an init function under its build tag, so a build with no tag has none.
var extraNodeRoutes []nodeRoutes

// addNodeRoutes returns the routes of sets for prov, and auth with each set's
// identity admitted to its own routes alone.
func addNodeRoutes(auth *provider.KubeletEndpointAuth, sets []nodeRoutes, prov vkadapter.Provider) (*provider.KubeletEndpointAuth, []vkadapter.Route, error) {
	var all []vkadapter.Route
	for _, set := range sets {
		routes := set.routes(prov)
		if len(routes) == 0 {
			continue
		}
		paths := make([]string, 0, len(routes))
		for _, r := range routes {
			paths = append(paths, r.Pattern)
		}
		var err error
		if auth, err = auth.WithRouteIdentity(set.identity, paths...); err != nil {
			return nil, nil, fmt.Errorf("routes of %s: %w", set.identity, err)
		}
		all = append(all, routes...)
	}
	return auth, all, nil
}

// offerHTTP2 makes the kubelet endpoint offer HTTP/2 beside HTTP/1.1 when it has
// routes of a build's own, whose streams need it. cfg is otherwise unchanged, so an
// endpoint without such routes speaks HTTP/1.1 alone.
func offerHTTP2(cfg *tls.Config, own []vkadapter.Route) {
	if len(own) > 0 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
}
