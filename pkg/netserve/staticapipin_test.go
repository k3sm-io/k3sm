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

package netserve

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/darwin-net/pkg/proxy"
)

// TestStaticPinBacksKubernetesVIPWithoutEndpointSlice proves the loopback
// single-server path end to end through the node proxy: with the static pin and
// NO EndpointSlice (the apiserver runs with --endpoint-reconciler-type=none, so
// none is published) default/kubernetes resolves to the loopback listener.
func TestStaticPinBacksKubernetesVIPWithoutEndpointSlice(t *testing.T) {
	key := proxy.PortKey{ClusterIP: "10.43.0.1", Port: 443, Protocol: "TCP"}
	s := startPinnedKubernetes(t, Config{
		WorkDir:           t.TempDir(),
		DNSVIP:            "10.43.0.10",
		ClusterDomain:     "cluster.local",
		APIServerEndpoint: "127.0.0.1:6444",
	}, key)
	if got := s.table.Backends(key)[0].Addr().String(); got != "127.0.0.1:6444" {
		t.Fatalf("default/kubernetes backend = %s, want 127.0.0.1:6444", got)
	}
}

// startPinnedKubernetes builds a Server from cfg over a client holding only a
// default/kubernetes Service at key (no EndpointSlice), runs its Service watcher
// until the test ends, and returns once the table holds exactly one backend for
// key. That backend can only be the static pin from cfg.APIServerEndpoint, the
// one path that may install a loopback address.
//
// It sets cfg.Client, and points cfg.NetdSocket at a socket that does not exist:
// the proxy installs the backends before it opens the listener, so the VIP alias
// and bind are left to fail there instead of running ifconfig on the host.
func startPinnedKubernetes(t *testing.T, cfg Config, key proxy.PortKey) *Server {
	t.Helper()
	cfg.Client = fake.NewClientset(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
		Spec: corev1.ServiceSpec{
			ClusterIP: key.ClusterIP,
			Ports:     []corev1.ServicePort{{Name: "https", Port: key.Port, Protocol: corev1.ProtocolTCP}},
		},
	})
	cfg.NetdSocket = filepath.Join(t.TempDir(), "absent.sock")
	s := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = s.watch.Run(ctx) }()

	deadline := time.Now().Add(10 * time.Second)
	for len(s.table.Backends(key)) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("default/kubernetes has no backend with the static pin and no EndpointSlice")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return s
}
