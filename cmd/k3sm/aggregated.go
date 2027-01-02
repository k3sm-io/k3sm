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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"google.golang.org/grpc"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"k3sm.io/darwin-net/pkg/tcpseg"

	"k3sm.io/k3sm/pkg/aggregated"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/executor"
)

const (
	// aggregatedRetryMin and aggregatedRetryMax bound the wait before the listener
	// or the registration of the aggregated APIs is tried again.
	aggregatedRetryMin = time.Second
	aggregatedRetryMax = 30 * time.Second
	// aggregatedWithdrawTimeout bounds taking this server out of the Services
	// when it stops. kube-apiserver may be stopping too.
	aggregatedWithdrawTimeout = 2 * time.Second
	// aggregatedQPS and aggregatedBurst are the request budget of what serves the
	// aggregated APIs, and reviewQPS and reviewBurst that of their access reviews
	// alone. Users decide how much of either is used, so neither is the server's own.
	aggregatedQPS   = 50
	aggregatedBurst = 100
	reviewQPS       = 100
	reviewBurst     = 200
	// aggregatedMaxConns is how many connections the listener holds. Further ones
	// wait. Each attachment keeps one, and kube-apiserver shares the rest.
	aggregatedMaxConns = 1024
	// aggregatedHeaderTimeout bounds reading a request's header.
	aggregatedHeaderTimeout = 10 * time.Second
)

// nodeConnFunc returns a connection to the runtime of a node, for aggregated.Host.
type nodeConnFunc = func(ctx context.Context, node string) (grpc.ClientConnInterface, error)

// renewFunc issues a certificate with issue and returns what gives it out, and a new
// one in time before it expires.
type renewFunc = func(issue func() (tls.Certificate, error)) (get func() (*tls.Certificate, error), err error)

// aggregatedNodeConn builds what the aggregated APIs of this build reach nodes with,
// and what ends it. It is nil in a build with no such API: a file under a flag's build
// tag sets it from an init function.
var aggregatedNodeConn func(h *certs.Hierarchy, cs kubernetes.Interface, renewed renewFunc) (conn nodeConnFunc, closeAll func(), err error)

// aggregatedConfig is what serving aggregated APIs touches, so a test can fake it.
type aggregatedConfig struct {
	node     string // this server's node name
	address  string // the address the node advertises
	dataPath bool   // the Service proxy runs, so a cluster address leads somewhere
	client   kubernetes.Interface
	reviews  kubernetes.Interface // for access reviews alone

	hierarchy       func() (*certs.Hierarchy, error)
	requestHeaderCA func() ([]byte, error)
	nodeConn        func(h *certs.Hierarchy, cs kubernetes.Interface, renewed renewFunc) (nodeConnFunc, func(), error)
	listen          func(addr string) (net.Listener, error)
	apply           aggregated.Apply
	removeSlice     func(ctx context.Context, slice types.NamespacedName) error
	// wait returns after d, or with an error when ctx ends first.
	wait func(ctx context.Context, d time.Duration) error
	now  func() time.Time
	log  *slog.Logger
}

// startAggregatedAPIs serves the aggregated APIs of this build (pkg/aggregated) at
// address and registers them with kube-apiserver. A build with none reads, listens
// on and registers nothing. An identity that cannot be issued is an error, which
// stops the server; the listener and the registration are retried in the background
// until ctx ends. stop takes this server out of the Services and waits; it is never
// nil. Its clients are its own, built from restCfg, and it is given none.
func startAggregatedAPIs(ctx context.Context, plan serverPlan, restCfg *rest.Config, address string, logger *slog.Logger) (stop func(), err error) {
	apis := aggregated.APIs()
	if len(apis) == 0 {
		return noStop, nil
	}
	hostCfg, reviewCfg := aggregatedClientConfigs(restCfg)
	dyn, err := dynamic.NewForConfig(hostCfg)
	if err != nil {
		return noStop, fmt.Errorf("aggregated APIs: build the dynamic client: %w", err)
	}
	cs, err := kubernetes.NewForConfig(hostCfg)
	if err != nil {
		return noStop, fmt.Errorf("aggregated APIs: build the client: %w", err)
	}
	reviews, err := kubernetes.NewForConfig(reviewCfg)
	if err != nil {
		return noStop, fmt.Errorf("aggregated APIs: build the client for access reviews: %w", err)
	}
	opts := plan.opts
	return serveAggregatedAPIs(ctx, apis, aggregatedConfig{
		node: opts.nodeName, address: address, dataPath: plan.mode.DataPath(), client: cs, reviews: reviews,
		hierarchy: func() (*certs.Hierarchy, error) {
			return certs.EnsureHierarchy(opts.workDir, opts.role(), opts.posture())
		},
		requestHeaderCA: func() ([]byte, error) { return os.ReadFile(certs.RequestHeaderCACertPath(opts.workDir)) },
		nodeConn:        aggregatedNodeConn,
		listen:          listenAggregated,
		apply:           applyWith(dyn),
		removeSlice: func(ctx context.Context, slice types.NamespacedName) error {
			return cs.DiscoveryV1().EndpointSlices(slice.Namespace).Delete(ctx, slice.Name, metav1.DeleteOptions{})
		},
		wait: waitOrDone,
		now:  time.Now,
		log:  logger,
	})
}

// aggregatedClientConfigs returns copies of cfg for the API host and for its access
// reviews, each with a budget of its own. A limiter in cfg would be shared, so neither
// keeps it.
func aggregatedClientConfigs(cfg *rest.Config) (host, reviews *rest.Config) {
	host, reviews = rest.CopyConfig(cfg), rest.CopyConfig(cfg)
	host.RateLimiter, host.QPS, host.Burst = nil, aggregatedQPS, aggregatedBurst
	reviews.RateLimiter, reviews.QPS, reviews.Burst = nil, reviewQPS, reviewBurst
	return host, reviews
}

// listenAggregated listens on addr, a node address, behind the segment clamp, which
// reaches the socket through the limit.
func listenAggregated(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return tcpseg.WrapListener(limitConns(ln, aggregatedMaxConns)), nil
}

func waitOrDone(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// applyWith returns an Apply that goes through dyn. It takes over the fields that
// another manager holds: a registration names where this server is, and nobody else
// knows.
func applyWith(dyn dynamic.Interface) aggregated.Apply {
	return func(ctx context.Context, obj runtime.Object, fieldManager string) error {
		content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
		if err != nil {
			return fmt.Errorf("convert the object: %w", err)
		}
		u := &unstructured.Unstructured{Object: content}
		// What a typed object says of these is no more than that it has them.
		unstructured.RemoveNestedField(u.Object, "status")
		unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
		resource, _ := meta.UnsafeGuessKindToResource(u.GroupVersionKind())
		_, err = dyn.Resource(resource).Namespace(u.GetNamespace()).Apply(ctx, u.GetName(), u, metav1.ApplyOptions{FieldManager: fieldManager, Force: true})
		return err
	}
}

// aggregatedServer serves the aggregated APIs of one server process.
type aggregatedServer struct {
	cfg        aggregatedConfig
	apis       []aggregated.API
	endpoint   aggregated.Endpoint // its Port is the listener's
	handler    http.Handler
	tls        *tls.Config
	closeNodes func()
}

// serveAggregatedAPIs is startAggregatedAPIs for the APIs and the config it is given.
func serveAggregatedAPIs(ctx context.Context, apis []aggregated.API, cfg aggregatedConfig) (stop func(), err error) {
	if len(apis) == 0 {
		return noStop, nil
	}
	s := &aggregatedServer{cfg: cfg, apis: apis, closeNodes: noStop}
	// An address that does not parse is the zero one, which Check refuses.
	s.endpoint.Address, _ = netip.ParseAddr(cfg.address)
	s.endpoint.Node = cfg.node
	if err := s.reachable(); err != nil {
		cfg.log.Warn("this server does not serve the aggregated APIs of its build: kube-apiserver has no way to reach it", "address", cfg.address, "err", err)
		return noStop, nil
	}
	if err := s.prepare(); err != nil {
		s.closeNodes()
		return noStop, fmt.Errorf("aggregated APIs: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer s.closeNodes()
		s.run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

// errNoServiceProxy reports a server without the Service proxy, which kube-apiserver
// needs to reach a cluster address.
var errNoServiceProxy = errors.New("the Service proxy is off (--network none)")

// reachable returns an error when no Service can lead to this server.
func (s *aggregatedServer) reachable() error {
	if !s.cfg.dataPath {
		return errNoServiceProxy
	}
	if err := s.endpoint.Check(); errors.Is(err, aggregated.ErrNoEndpoint) {
		return err
	}
	return nil // what else is missing comes later
}

// prepare issues the identities and builds the handlers.
func (s *aggregatedServer) prepare() error {
	h, err := s.cfg.hierarchy()
	if err != nil {
		return fmt.Errorf("load the CA hierarchy: %w", err)
	}
	if h == nil || h.Cluster == nil || h.Cluster.Cert == nil || h.Cluster.Key == nil {
		return errors.New("issue the serving certificate: no usable cluster CA")
	}
	s.endpoint.CABundle = h.Cluster.CertPEM
	var names []string
	for _, a := range s.apis {
		names = append(names, a.Service.Name+"."+a.Service.Namespace+".svc")
	}
	serving, err := s.renewed(func() (tls.Certificate, error) {
		certPEM, keyPEM, err := h.Cluster.IssueServing(names[0], names, nil, executor.ComponentCertValidity)
		if err != nil {
			return tls.Certificate{}, err
		}
		return tls.X509KeyPair(certPEM, keyPEM)
	})
	if err != nil {
		return fmt.Errorf("issue the serving certificate: %w", err)
	}
	frontProxyCA, err := s.cfg.requestHeaderCA()
	if err != nil {
		return fmt.Errorf("read the request-header CA: %w", err)
	}
	frontProxy := x509.NewCertPool()
	if !frontProxy.AppendCertsFromPEM(frontProxyCA) {
		return errors.New("read the request-header CA: no certificate in it")
	}
	s.tls = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return serving() },
		// kube-apiserver's front proxy is the only client. Each handler checks its
		// name as well.
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  frontProxy,
		// A WebSocket needs HTTP/1.1.
		NextProtos: []string{"http/1.1"},
	}
	host := aggregated.Host{Client: s.cfg.client, Reviews: s.cfg.reviews, RequestHeaderCA: frontProxyCA, Log: s.cfg.log}
	if s.cfg.nodeConn != nil {
		conn, closeAll, err := s.cfg.nodeConn(h, s.cfg.client, s.renewed)
		if err != nil {
			return fmt.Errorf("prepare the connections to nodes: %w", err)
		}
		host.NodeConn, s.closeNodes = conn, closeAll
	}
	return s.route(host)
}

// renewed is newRenewedCert on the server's clock and log.
func (s *aggregatedServer) renewed(issue func() (tls.Certificate, error)) (get func() (*tls.Certificate, error), err error) {
	c, err := newRenewedCert(issue, s.cfg.now, s.cfg.log)
	if err != nil {
		return nil, err
	}
	return c.get, nil
}

// route builds each API's handler. One alone gets every request, so that it also
// answers what is asked of no group. Several get the paths of their groups.
func (s *aggregatedServer) route(host aggregated.Host) error {
	mux := http.NewServeMux()
	for _, a := range s.apis {
		h, err := a.Handler(host)
		if err != nil {
			return fmt.Errorf("build the handler of the %s API: %w", a.Name, err)
		}
		s.handler = h
		mux.Handle("/apis/"+a.Group, h)
		mux.Handle("/apis/"+a.Group+"/", h)
	}
	if len(s.apis) > 1 {
		s.handler = mux
	}
	return nil
}

// run listens, then registers the APIs, and when ctx ends takes this server out of
// them before it closes the listener.
func (s *aggregatedServer) run(ctx context.Context) {
	var ln net.Listener
	// The address may be added to this Mac only when the node starts, after this.
	if !s.until(ctx, "listen for the aggregated APIs", func() (err error) {
		ln, err = s.cfg.listen(net.JoinHostPort(s.endpoint.Address.String(), "0"))
		return err
	}) {
		return
	}
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: aggregatedHeaderTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          slog.NewLogLogger(s.cfg.log.Handler(), slog.LevelDebug),
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		if err := srv.Serve(tls.NewListener(ln, s.tls)); !errors.Is(err, http.ErrServerClosed) {
			s.cfg.log.Error("the aggregated APIs are no longer served; restart the server", "err", err)
		}
	}()
	defer func() {
		_ = srv.Close() // it reports only that the listener was closed before
		<-served
	}()
	port, err := listenerPort(ln)
	if err != nil {
		s.cfg.log.Error("the aggregated APIs are not registered", "err", err)
		return
	}
	s.endpoint.Port = port

	slices := map[types.NamespacedName]bool{}
	defer func() { s.withdraw(ctx, slices) }()
	apply := func(ctx context.Context, obj runtime.Object, fieldManager string) error {
		if slice, ok := obj.(*discoveryv1.EndpointSlice); ok {
			slices[types.NamespacedName{Namespace: slice.Namespace, Name: slice.Name}] = true
		}
		return s.cfg.apply(ctx, obj, fieldManager)
	}
	if !s.until(ctx, "register the aggregated APIs", func() error {
		var errs []error
		for _, a := range s.apis {
			if err := a.Publish(ctx, apply, s.endpoint); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
			}
		}
		return errors.Join(errs...)
	}) {
		return
	}
	s.cfg.log.Info("serving the aggregated APIs of this build", "address", ln.Addr().String(), "apis", len(s.apis))
	select {
	case <-ctx.Done():
	case <-served:
	}
}

func listenerPort(ln net.Listener) (int32, error) {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("the listener's address is a %T, which has no port", ln.Addr())
	}
	return int32(addr.Port), nil
}

// withdraw removes the slices that lead to this server, so that kube-apiserver does
// not ask one that is gone.
func (s *aggregatedServer) withdraw(ctx context.Context, slices map[types.NamespacedName]bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), aggregatedWithdrawTimeout)
	defer cancel()
	for slice := range slices {
		if err := s.cfg.removeSlice(ctx, slice); err != nil && !apierrors.IsNotFound(err) {
			s.cfg.log.Warn("this server's EndpointSlice of an aggregated API stays until its next start", "endpointslice", slice.String(), "err", err)
		}
	}
}

// until calls do until it gives no error, and returns false when ctx ends first. It
// logs an error once, not at each try.
func (s *aggregatedServer) until(ctx context.Context, what string, do func() error) bool {
	last := ""
	for delay := aggregatedRetryMin; ; delay = min(2*delay, aggregatedRetryMax) {
		err := do()
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		if text := err.Error(); text != last {
			last = text
			s.cfg.log.Error(what+"; it is tried again", "err", err)
		}
		if s.cfg.wait(ctx, delay) != nil {
			return false
		}
	}
}
