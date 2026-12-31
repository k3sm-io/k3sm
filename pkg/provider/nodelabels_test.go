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

package provider

import (
	"maps"
	"testing"

	corev1 "k8s.io/api/core/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/provider/vkadapter"
)

// addedNodeLabels builds a node over p and returns the labels it has beyond the ones it
// was configured with.
func addedNodeLabels(t *testing.T, p vkadapter.Provider) map[string]string {
	t.Helper()
	var configured, final map[string]string
	_, err := vkadapter.NewNode("mac-0", vkadapter.NodeConfig{
		Client:         k8sfake.NewSimpleClientset(),
		Provider:       p,
		HTTPListenAddr: "127.0.0.1:0",
		NumWorkers:     1,
		ConfigureNode:  func(nd *corev1.Node) { configured = maps.Clone(nd.Labels) },
		// Called inside NewNode with the Node that is then registered.
		NodeProvider: func(nd *corev1.Node) (vkadapter.NodeProvider, error) {
			final = maps.Clone(nd.Labels)
			return vkadapter.NewNaiveNodeProvider(), nil
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	maps.DeleteFunc(final, func(key, value string) bool {
		was, ok := configured[key]
		return ok && was == value
	})
	return final
}
