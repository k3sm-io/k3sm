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
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/test/bufconn"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/flowcontrol"

	"k3sm.io/k3sm/pkg/aggregated"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/executor"
)

// memoryListener is an in-memory listener that says it has a port.
type memoryListener struct {
	*bufconn.Listener
	closed func()
}

func (memoryListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(100, 64, 0, 1), Port: 4711} }

func (l memoryListener) Close() error {
	l.closed()
	return l.Listener.Close()
}

// aggregatedFixture is a server of aggregated APIs that touches nothing. It notes
// what it is asked for, in order.
type aggregatedFixture struct {
	aggregatedConfig
	hier       *certs.Hierarchy
	frontProxy *certs.CA
	lis        *bufconn.Listener
	applied    chan string // the kind of each object that was applied
	failListen int         // how many more times listening fails
	failApply  int         // how many more times an apply fails
	objects    []runtime.Object
	managers   []string
	mu         sync.Mutex // guards events, objects and managers
	events     []string
}

func newAggregatedFixture(t *testing.T) *aggregatedFixture {
	t.Helper()
	f := &aggregatedFixture{hier: &certs.Hierarchy{}, lis: bufconn.Listen(1 << 20), applied: make(chan string, 64)}
	for _, ca := range []**certs.CA{&f.hier.Cluster, &f.hier.Signing, &f.frontProxy} {
		var err error
		if *ca, err = certs.NewCA("test"); err != nil {
			t.Fatal(err)
		}
	}
	f.aggregatedConfig = aggregatedConfig{
		node: "mac-1", address: "100.64.0.1", dataPath: true, client: fake.NewSimpleClientset(), reviews: fake.NewSimpleClientset(),
		hierarchy: func() (*certs.Hierarchy, error) {
			f.note("hierarchy")
			return f.hier, nil
		},
		requestHeaderCA: func() ([]byte, error) { return f.frontProxy.CertPEM, nil },
		nodeConn:        aggregatedNodeConn,
		listen: func(addr string) (net.Listener, error) {
			f.note("listen " + addr)
			if f.failListen > 0 {
				f.failListen--
				return nil, errors.New("the address is not there")
			}
			return memoryListener{f.lis, func() { f.note("close") }}, nil
		},
		apply: func(_ context.Context, obj runtime.Object, manager string) error {
			if f.failApply > 0 {
				f.failApply--
				return errors.New("the cluster is not there")
			}
			kind := obj.GetObjectKind().GroupVersionKind().Kind
			f.mu.Lock()
			f.objects, f.managers = append(f.objects, obj), append(f.managers, manager)
			f.mu.Unlock()
			f.note("apply " + kind)
			f.applied <- kind
			return nil
		},
		removeSlice: func(_ context.Context, slice types.NamespacedName) error {
			f.note("remove " + slice.String())
			return nil
		},
		wait: func(ctx context.Context, d time.Duration) error {
			f.note("wait " + d.String())
			return ctx.Err()
		},
		now: time.Now,
		log: slog.New(slog.DiscardHandler),
	}
	return f
}

func (f *aggregatedFixture) note(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
}

func (f *aggregatedFixture) noted() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

// awaitApplied waits until an object of that kind was applied.
func (f *aggregatedFixture) awaitApplied(t *testing.T, kind string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second) // only a broken test waits for it
	defer cancel()
	for {
		select {
		case got := <-f.applied:
			if got == kind {
				return
			}
		case <-ctx.Done():
			t.Fatalf("no %s was applied; %q", kind, f.noted())
		}
	}
}

// fakeAggregatedAPI registers a slice and then a Service, and answers 204.
func fakeAggregatedAPI(name string) aggregated.API {
	return aggregated.API{
		Name: name, Group: name + ".test", Service: types.NamespacedName{Namespace: "kube-system", Name: name},
		Publish: func(ctx context.Context, apply aggregated.Apply, e aggregated.Endpoint) error {
			slice := &discoveryv1.EndpointSlice{TypeMeta: metav1.TypeMeta{Kind: "EndpointSlice"}, ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: name + "-" + e.Node}}
			if err := e.Check(); err != nil {
				return err
			}
			if err := apply(ctx, slice, "test"); err != nil {
				return err
			}
			return apply(ctx, &corev1.Service{TypeMeta: metav1.TypeMeta{Kind: "Service"}}, "test")
		},
		Handler: func(aggregated.Host) (http.Handler, error) {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }), nil
		},
	}
}

// TestBuildServesItsAggregatedAPIs holds that a build with no flag loads no CA, starts
// no listener, registers nothing and declares no group, and that a build with one does
// each for what wantAggregatedAPIs names.
func TestBuildServesItsAggregatedAPIs(t *testing.T) {
	if groups := aggregated.Declare(); len(groups) != len(wantAggregatedAPIs) {
		t.Errorf("this build declares the groups %q, want one for each of %q", groups, wantAggregatedAPIs)
	}
	f := newAggregatedFixture(t)
	stop, err := serveAggregatedAPIs(t.Context(), aggregated.APIs(), f.aggregatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if len(wantAggregatedAPIs) == 0 {
		stop()
		if got := f.noted(); len(got) != 0 {
			t.Errorf("a build that serves no API did %q", got)
		}
		// Nor does the server's own call read anything: it is given nothing to read.
		stop, err := startAggregatedAPIs(t.Context(), serverPlan{}, nil, "", nil)
		if err != nil || stop == nil {
			t.Fatalf("startAggregatedAPIs = %v, stop set %v, want nothing done", err, stop != nil)
		}
		stop()
		return
	}
	for range wantAggregatedAPIs {
		f.awaitApplied(t, "APIService")
	}
	stop()
	if got := f.noted(); !slices.Contains(got, "listen 100.64.0.1:0") || !slices.Contains(got, "close") {
		t.Errorf("the server did %q, want it to listen and to close", got)
	}
}

// TestAggregatedServerFailsClosed holds that the server does not start, and says why,
// without an identity that it needs, and that nothing listens or is registered then.
func TestAggregatedServerFailsClosed(t *testing.T) {
	broken := errors.New("broken")
	for _, tc := range []struct {
		name string
		edit func(f *aggregatedFixture, api *aggregated.API)
		want string
	}{
		{"no hierarchy", func(f *aggregatedFixture, _ *aggregated.API) {
			f.aggregatedConfig.hierarchy = func() (*certs.Hierarchy, error) { return nil, broken }
		}, "load the CA hierarchy"},
		{"a cluster CA that cannot sign", func(f *aggregatedFixture, _ *aggregated.API) { f.hier.Cluster.Key = nil }, "issue the serving certificate"},
		{"no request-header CA", func(f *aggregatedFixture, _ *aggregated.API) {
			f.requestHeaderCA = func() ([]byte, error) { return nil, broken }
		}, "read the request-header CA"},
		{"an empty request-header CA", func(f *aggregatedFixture, _ *aggregated.API) {
			f.requestHeaderCA = func() ([]byte, error) { return nil, nil }
		}, "read the request-header CA"},
		{"no node client certificate", func(f *aggregatedFixture, _ *aggregated.API) {
			f.nodeConn = func(*certs.Hierarchy, kubernetes.Interface, renewFunc) (nodeConnFunc, func(), error) {
				return nil, nil, broken
			}
		}, "prepare the connections to nodes"},
		{"no handler", func(_ *aggregatedFixture, api *aggregated.API) {
			api.Handler = func(aggregated.Host) (http.Handler, error) { return nil, broken }
		}, "build the handler of the one API"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, api := newAggregatedFixture(t), fakeAggregatedAPI("one")
			f.nodeConn = nil
			tc.edit(f, &api)
			stop, err := serveAggregatedAPIs(t.Context(), []aggregated.API{api}, f.aggregatedConfig)
			if err == nil || !strings.Contains(err.Error(), "aggregated APIs: "+tc.want) {
				t.Errorf("err = %v, want it to say %q", err, tc.want)
			}
			if stop == nil {
				t.Fatal("stop is nil")
			}
			stop()
			for _, event := range f.noted() {
				if event != "hierarchy" {
					t.Errorf("the server did %q after the refusal", event)
				}
			}
		})
	}
}

// TestAggregatedServerWithoutAnAddress holds that a server which no Service can lead to
// starts without the APIs, and registers nothing that would lead nowhere.
func TestAggregatedServerWithoutAnAddress(t *testing.T) {
	for name, edit := range map[string]func(*aggregatedFixture){
		"loopback":         func(f *aggregatedFixture) { f.address = "127.0.0.1" },
		"no address":       func(f *aggregatedFixture) { f.address = "" },
		"no Service proxy": func(f *aggregatedFixture) { f.dataPath = false },
	} {
		t.Run(name, func(t *testing.T) {
			f := newAggregatedFixture(t)
			edit(f)
			stop, err := serveAggregatedAPIs(t.Context(), []aggregated.API{fakeAggregatedAPI("one")}, f.aggregatedConfig)
			if err != nil {
				t.Fatal(err)
			}
			stop()
			if got := f.noted(); len(got) != 0 {
				t.Errorf("the server did %q, want nothing", got)
			}
		})
	}
}

// TestAggregatedServerOrder holds that the APIs are registered only once something
// listens, that both are tried again, and that a server leaves the Service before it
// closes its listener.
func TestAggregatedServerOrder(t *testing.T) {
	f := newAggregatedFixture(t)
	f.nodeConn, f.failListen, f.failApply = nil, 2, 1
	stop, err := serveAggregatedAPIs(t.Context(), []aggregated.API{fakeAggregatedAPI("one")}, f.aggregatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	f.awaitApplied(t, "Service")
	stop()
	want := []string{
		"hierarchy",
		"listen 100.64.0.1:0", "wait 1s", "listen 100.64.0.1:0", "wait 2s", "listen 100.64.0.1:0",
		"wait 1s", "apply EndpointSlice", "apply Service",
		"remove kube-system/one-mac-1", "close",
	}
	got := f.noted()
	if len(got) > len(want) {
		got = got[:len(want)] // net/http may close its listener more than once
	}
	if !slices.Equal(got, want) {
		t.Errorf("the server did\n%q, want\n%q", got, want)
	}
}

// TestAggregatedServerTakesTheFrontProxyAlone holds that the listener proves itself by
// the cluster CA under the Service's name and serves only a client that the
// request-header CA knows.
func TestAggregatedServerTakesTheFrontProxyAlone(t *testing.T) {
	f := newAggregatedFixture(t)
	f.nodeConn = nil
	stop, err := serveAggregatedAPIs(t.Context(), []aggregated.API{fakeAggregatedAPI("one"), fakeAggregatedAPI("two")}, f.aggregatedConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	f.awaitApplied(t, "Service")
	roots := x509.NewCertPool()
	roots.AddCert(f.hier.Cluster.Cert)
	for _, tc := range []struct {
		name string
		ca   *certs.CA // issues the client's certificate; nil sends none
		path string
		code int // 0 is a refused connection
	}{
		{"the front proxy", f.frontProxy, "/apis/one.test/v1", http.StatusNoContent},
		{"the front proxy, the other group", f.frontProxy, "/apis/two.test", http.StatusNoContent},
		{"the front proxy, no such group", f.frontProxy, "/apis/three.test", http.StatusNotFound},
		{"another CA", f.hier.Signing, "/apis/one.test/v1", 0},
		{"no certificate", nil, "/apis/one.test/v1", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{RootCAs: roots, ServerName: "two.kube-system.svc", MinVersion: tls.VersionTLS12}
			if tc.ca != nil {
				certPEM, keyPEM, err := tc.ca.IssueClient(certs.ProxyClientCN, nil, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				pair, err := tls.X509KeyPair(certPEM, keyPEM)
				if err != nil {
					t.Fatal(err)
				}
				// Whatever CAs the server names, so that the refusal is the server's.
				cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
			}
			c := &http.Client{Transport: &http.Transport{
				DisableKeepAlives: true, TLSClientConfig: cfg,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return f.lis.DialContext(ctx) },
			}}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second) // only a broken test waits for it
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://aggregated.test"+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(req)
			if tc.code == 0 {
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("answered %d, want the connection refused", resp.StatusCode)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.code {
				t.Errorf("answered %d, want %d", resp.StatusCode, tc.code)
			}
		})
	}
}

// TestAggregatedClientsHaveTheirOwnBudget holds that neither client of the aggregated
// APIs takes from the request budget of the server's own, or from the other's.
func TestAggregatedClientsHaveTheirOwnBudget(t *testing.T) {
	shared := &rest.Config{Host: "https://127.0.0.1:6443", QPS: 5, Burst: 10, RateLimiter: flowcontrol.NewFakeAlwaysRateLimiter()}
	host, reviews := aggregatedClientConfigs(shared)
	for name, tc := range map[string]struct {
		cfg   *rest.Config
		qps   float32
		burst int
	}{
		"host": {host, aggregatedQPS, aggregatedBurst}, "reviews": {reviews, reviewQPS, reviewBurst},
	} {
		if tc.cfg == shared || tc.cfg.Host != shared.Host || tc.cfg.RateLimiter != nil || tc.cfg.QPS != tc.qps || tc.cfg.Burst != tc.burst || tc.qps <= 0 {
			t.Errorf("%s has QPS %v, burst %d and limiter %v, want a budget of its own", name, tc.cfg.QPS, tc.cfg.Burst, tc.cfg.RateLimiter)
		}
	}
	if shared.QPS != 5 || shared.Burst != 10 || shared.RateLimiter == nil {
		t.Errorf("the server's own config changed: %v", shared)
	}
}

// TestAggregatedServerRenewsItsCertificate holds that a handshake late in the life of the
// serving certificate shows a new one.
func TestAggregatedServerRenewsItsCertificate(t *testing.T) {
	f := newAggregatedFixture(t)
	f.nodeConn = nil
	var ahead time.Duration
	f.now = func() time.Time { return time.Now().Add(ahead) }
	s := &aggregatedServer{cfg: f.aggregatedConfig, apis: []aggregated.API{fakeAggregatedAPI("one")}, closeNodes: noStop}
	if err := s.prepare(); err != nil {
		t.Fatal(err)
	}
	show := func() *tls.Certificate {
		t.Helper()
		c, err := s.tls.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := show()
	if show() != first {
		t.Error("a fresh certificate was replaced")
	}
	ahead = executor.ComponentCertValidity * 3 / 4
	if show() == first {
		t.Error("the certificate is not renewed after three quarters of its life")
	}
}

// TestApplyWith holds what is sent for a typed object: a forced server-side apply under
// the given manager, to the resource of its kind, without a status.
func TestApplyWith(t *testing.T) {
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	var patches []k8stesting.PatchActionImpl
	dyn.PrependReactor("patch", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		p, ok := a.(k8stesting.PatchActionImpl)
		if !ok {
			return false, nil, nil
		}
		patches = append(patches, p)
		return true, &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Service"}}, nil
	})
	apply := applyWith(dyn)
	service := &corev1.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "one"}}
	registration := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService", "metadata": map[string]any{"name": "v1.one.test"},
	}}
	for _, obj := range []runtime.Object{service, registration} {
		if err := apply(t.Context(), obj, "manager"); err != nil {
			t.Fatal(err)
		}
	}
	if len(patches) != 2 {
		t.Fatalf("%d patches, want two", len(patches))
	}
	for i, want := range []string{"/services kube-system/one", "apiregistration.k8s.io/apiservices /v1.one.test"} {
		p := patches[i]
		if got := p.GetResource().Group + "/" + p.GetResource().Resource + " " + p.GetNamespace() + "/" + p.GetName(); got != want {
			t.Errorf("patch %d is of %s, want %s", i, got, want)
		}
		if p.GetPatchType() != types.ApplyPatchType {
			t.Errorf("patch %d is a %s, want a server-side apply", i, p.GetPatchType())
		}
		var sent map[string]any
		if err := json.Unmarshal(p.GetPatch(), &sent); err != nil {
			t.Fatal(err)
		}
		if _, ok := sent["status"]; ok {
			t.Errorf("patch %d sends a status: %s", i, p.GetPatch())
		}
	}
}

// TestAggregatedGroupsAreDeclaredBeforeTheCleanUp reads the bring-up: a group that is
// not declared before the clean-up's first pass is removed by the server that serves it.
func TestAggregatedGroupsAreDeclaredBeforeTheCleanUp(t *testing.T) {
	src, err := os.ReadFile("serverphases.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := strings.Index(string(src), ".WithServedGroups(aggregated.Declare()...)")
	cleaned := strings.Index(string(src), "ar.CleanUnserved(")
	if declared < 0 || cleaned < 0 || declared > cleaned {
		t.Errorf("WithServedGroups is at %d and CleanUnserved at %d, want both and in that order", declared, cleaned)
	}
}
