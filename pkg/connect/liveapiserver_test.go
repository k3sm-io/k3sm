//go:build e2e && k3sm_flag_pod_connect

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

package connect

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"k3sm.io/k3sm/pkg/aggregated"
	"k3sm.io/k3sm/pkg/certs"
)

// liveTimeout bounds a wait on the cluster.
const liveTimeout = 2 * time.Minute

// TestTwoAttachesThroughLiveAPIServer runs TestTwoAttachesShareOutputAndSeatMoves
// through a real kube-apiserver: its aggregation layer forwards the requests and the
// WebSocket, its front-proxy certificate is what the handler trusts, and it answers
// the access reviews. The runtime is the fake one.
//
// It needs $KUBECONFIG of a cluster administrator and has to run on the Mac whose
// kube-apiserver that names, because the handler listens on loopback.
// Set TAGS to the two tags of the build line above, separated by a comma:
//
//	CGO_ENABLED=1 go test -tags "$TAGS" -run '^TestTwoAttachesThroughLiveAPIServer$' ./pkg/connect/
func TestTwoAttachesThroughLiveAPIServer(t *testing.T) {
	kubeconfig := os.Getenv("KUBECONFIG")
	if kubeconfig == "" {
		t.Skip("$KUBECONFIG is unset")
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*liveTimeout)
	defer cancel()

	ns, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "connect-e2e-"}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cs.CoreV1().Namespaces().Delete(context.Background(), ns.Name, metav1.DeleteOptions{}); err != nil {
			t.Errorf("clean up: %v", err)
		}
	})

	rt := &fakeRuntime{}
	n := newFakeNode(t, rt, true)
	serveLive(ctx, t, cfg, cs, ns.Name, n.dialer(NodeClientCN).Conn)

	// Created last: the control plane removes a pod of a node that does not exist
	// after a while. The namespace's service account may not be there at once.
	pod := fakePod(ns.Name, "web", "n1")
	pod.UID = ""
	pod.Spec.Containers[0].Image = "native"
	poll(ctx, t, "create the pod", func(ctx context.Context) error {
		_, err := cs.CoreV1().Pods(ns.Name).Create(ctx, &pod, metav1.CreateOptions{})
		return err
	})

	// kube-apiserver does not forward a UID, so the users have none here.
	twoAttaches(t, &env{
		t: t, rt: rt,
		client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			as := impersonate(cfg, r.Header.Get("X-Test-User"))
			rt, err := rest.TransportFor(as)
			if err != nil {
				return nil, err
			}
			base, _, err := rest.DefaultServerUrlFor(as)
			if err != nil {
				return nil, err
			}
			r = r.Clone(r.Context())
			r.Header.Del("X-Test-User")
			r.Host, r.URL.Scheme, r.URL.Host = "", base.Scheme, base.Host
			r.URL.Path = strings.Replace(r.URL.Path, "/namespaces/default/", "/namespaces/"+ns.Name+"/", 1)
			return rt.RoundTrip(r)
		})},
		live: func(username string, query url.Values) MessageConn {
			t.Helper()
			c, err := NewClient(impersonate(cfg, username))
			if err != nil {
				t.Fatal(err)
			}
			o, err := parseAttachOptions(query)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := c.Attach(ctx, ns.Name, "web.main.shell", o)
			if err != nil {
				t.Fatalf("attach as %s: %v", username, err)
			}
			context.AfterFunc(ctx, func() { _ = conn.Close() })
			return conn
		},
	})
}

// impersonate returns cfg as username with every right.
func impersonate(cfg *rest.Config, username string) *rest.Config {
	cfg = rest.CopyConfig(cfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: username, Groups: []string{"system:masters"}}
	return cfg
}

// poll calls do until it gives no error.
func poll(ctx context.Context, t *testing.T, what string, do func(context.Context) error) {
	t.Helper()
	var last error
	if err := wait.PollUntilContextTimeout(ctx, time.Second, liveTimeout, true, func(ctx context.Context) (bool, error) {
		last = do(ctx)
		return last == nil, nil
	}); err != nil {
		t.Fatalf("%s: %v, last: %v", what, err, last)
	}
}

// serveLive serves the registered handler on loopback and registers it with the
// cluster, through a Service in namespace that is a name for this Mac. It returns when
// kube-apiserver reaches it.
func serveLive(ctx context.Context, t *testing.T, cfg *rest.Config, cs kubernetes.Interface, namespace string, conn func(context.Context, string) (grpc.ClientConnInterface, error)) {
	t.Helper()
	trust, err := cs.CoreV1().ConfigMaps("kube-system").Get(ctx, "extension-apiserver-authentication", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	h, err := handler(aggregated.Host{
		Client:          cs,
		Reviews:         cs,
		RequestHeaderCA: []byte(trust.Data["requestheader-client-ca-file"]),
		NodeConn:        conn,
		Log:             slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := certs.NewCA("connect-e2e")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueServing("connect-e2e", []string{ServiceName + "." + namespace + ".svc"}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A WebSocket needs HTTP/1.1. The certificate is asked for and the handler judges it.
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: guard,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	secure := tls.NewListener(lis, &tls.Config{
		Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert,
		MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
	})
	served := make(chan error, 1)
	go func() { served <- srv.Serve(secure) }()
	t.Cleanup(func() {
		_ = srv.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})

	if _, err := cs.CoreV1().Services(namespace).Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: ServiceName},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "localhost"},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// The registration is the one that publish applies, but for where it points: an
	// EndpointSlice cannot carry a loopback address.
	objs, err := objects(aggregated.Endpoint{Node: "n1", Address: netip.MustParseAddr("192.0.2.1"), Port: 1, CABundle: ca.CertPEM})
	if err != nil {
		t.Fatal(err)
	}
	registration, ok := objs[len(objs)-1].(*unstructured.Unstructured)
	if !ok {
		t.Fatalf("the last object is a %T, want the APIService", objs[len(objs)-1])
	}
	if err := unstructured.SetNestedMap(registration.Object, map[string]any{
		"name": ServiceName, "namespace": namespace, "port": int64(lis.Addr().(*net.TCPAddr).Port),
	}, "spec", "service"); err != nil {
		t.Fatal(err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	services := dyn.Resource(schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"})
	// A cluster that serves the group already refuses this, and stays as it is.
	if _, err := services.Create(ctx, registration, metav1.CreateOptions{}); err != nil {
		t.Fatalf("register the API: %v", err)
	}
	t.Cleanup(func() {
		if err := services.Delete(context.Background(), registration.GetName(), metav1.DeleteOptions{}); err != nil {
			t.Errorf("clean up: %v", err)
		}
	})
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	poll(ctx, t, "reach the handler through kube-apiserver, which must run on this Mac", func(ctx context.Context) error {
		_, err := c.List(ctx, namespace)
		return err
	})
}
