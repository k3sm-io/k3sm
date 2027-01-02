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
	"crypto/tls"

	"k8s.io/client-go/kubernetes"

	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/connect"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/provider/vkadapter"
)

func init() {
	extraNodeRoutes = append(extraNodeRoutes, nodeRoutes{identity: connect.NodeClientCN, routes: sessionRoutes})
	aggregatedNodeConn = sessionNodeConn
}

// sessionNodeConn issues the identity that the session routes admit, in memory, and
// returns what reaches them with it.
func sessionNodeConn(h *certs.Hierarchy, cs kubernetes.Interface, renewed renewFunc) (conn nodeConnFunc, closeAll func(), err error) {
	client, err := renewed(func() (tls.Certificate, error) {
		return connect.IssueNodeClient(h.Signing, executor.ComponentCertValidity)
	})
	if err != nil {
		return nil, nil, err
	}
	d, err := connect.NewNodeDialer(connect.NodeDialerConfig{Nodes: cs.CoreV1().Nodes(), ClusterCA: h.Cluster.CertPEM, Client: client})
	if err != nil {
		return nil, nil, err
	}
	return d.Conn, d.Close, nil
}

// sessionRoutes returns the routes that reach the sessions of the runtime prov
// drives, and none for a provider that drives no runtime.
func sessionRoutes(prov vkadapter.Provider) []vkadapter.Route {
	rt := servableRuntime(prov)
	if rt == nil {
		return nil
	}
	h := connect.NodeHandler(rt)
	var routes []vkadapter.Route
	for _, path := range connect.NodePaths() {
		routes = append(routes, vkadapter.Route{Pattern: path, Handler: h})
	}
	return routes
}
