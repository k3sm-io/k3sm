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

package connect

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/provider"
)

// fakeNode is the kubelet endpoint of the node n1 on an in-memory listener, behind
// the endpoint's own authorization, and the Node object that leads to it.
type fakeNode struct {
	t                *testing.T
	signing, cluster *certs.CA
	lis              *bufconn.Listener

	mu      sync.Mutex // guards all below
	address string
	dialled []string
	shown   int // how often a dialer was asked for its certificate
}

// newFakeNode serves the session routes of rt, or an endpoint of a build without them.
func newFakeNode(t *testing.T, rt runtimev1.RuntimeServer, routes bool) *fakeNode {
	t.Helper()
	n := &fakeNode{t: t, address: "10.9.8.7", lis: bufconn.Listen(1 << 20)}
	for _, ca := range []**certs.CA{&n.signing, &n.cluster} {
		made, err := certs.NewCA("test-ca")
		if err != nil {
			t.Fatal(err)
		}
		*ca = made
	}
	certPEM, keyPEM, err := n.cluster.IssueServing("n1", []string{"n1"}, []net.IP{net.ParseIP("10.9.8.7"), net.ParseIP("10.9.8.8")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := provider.NewKubeletEndpointAuth(n.signing.CertPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if routes {
		if auth, err = auth.WithRouteIdentity(NodeClientCN, NodePaths()...); err != nil {
			t.Fatal(err)
		}
		h := NodeHandler(rt)
		for _, p := range NodePaths() {
			mux.Handle(p, h)
		}
	}
	cfg := auth.ServingTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}})
	if routes {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	srv := &http.Server{Handler: auth.Handler(mux), TLSConfig: cfg, ErrorLog: log.New(io.Discard, "", 0)}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(tls.NewListener(n.lis, cfg))
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-served
	})
	return n
}

// Get returns the Node object of n1.
func (n *fakeNode) Get(_ context.Context, name string, _ metav1.GetOptions) (*corev1.Node, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
	node.Status.Addresses = []corev1.NodeAddress{
		{Type: corev1.NodeHostName, Address: "n1"}, {Type: corev1.NodeInternalIP, Address: n.address},
	}
	node.Status.DaemonEndpoints.KubeletEndpoint.Port = 10250
	return node, nil
}

func (n *fakeNode) move(address string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.address = address
}

func (n *fakeNode) addresses() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.dialled)
}

// dialer returns a NodeDialer that shows the node a certificate of cn.
func (n *fakeNode) dialer(cn string) *NodeDialer {
	n.t.Helper()
	certPEM, keyPEM, err := n.signing.IssueClient(cn, nil, time.Hour)
	if err != nil {
		n.t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		n.t.Fatal(err)
	}
	d, err := NewNodeDialer(NodeDialerConfig{
		Nodes: n, ClusterCA: n.cluster.CertPEM,
		Client: func() (*tls.Certificate, error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.shown++
			return &pair, nil
		},
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			n.mu.Lock()
			n.dialled = append(n.dialled, addr)
			n.mu.Unlock()
			return n.lis.DialContext(ctx)
		},
	})
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(d.Close)
	return d
}

func (n *fakeNode) client(cn string) runtimev1.RuntimeClient {
	n.t.Helper()
	conn, err := n.dialer(cn).Conn(n.t.Context(), "n1")
	if err != nil {
		n.t.Fatal(err)
	}
	return runtimev1.NewRuntimeClient(conn)
}

// TestNodeRoutesAdmitOnlyTheConnectServer calls a node's session routes as each
// identity that the signing CA issues, and the connect server's on what is not a
// session route.
func TestNodeRoutesAdmitOnlyTheConnectServer(t *testing.T) {
	n := newFakeNode(t, &fakeRuntime{}, true)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	for cn, want := range map[string]codes.Code{
		NodeClientCN:                   codes.OK,
		certs.APIServerKubeletClientCN: codes.PermissionDenied,
		"system:node:n2":               codes.PermissionDenied,
		"k3sm-admin":                   codes.PermissionDenied,
	} {
		t.Run(cn, func(t *testing.T) {
			if _, err := n.client(cn).ListSessions(ctx, &runtimev1.ListSessionsRequest{}); status.Code(err) != want {
				t.Errorf("list = %v, want %s", err, want)
			}
		})
	}
	if _, err := n.client(NodeClientCN).GetRuntimeInfo(ctx, &runtimev1.GetRuntimeInfoRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("another method of the runtime = %v, want PermissionDenied", err)
	}
}

// TestNodeRefusesPresence holds that a node does not take a session it would not
// guard, whoever asks for it.
func TestNodeRefusesPresence(t *testing.T) {
	rt := &fakeRuntime{}
	c := newFakeNode(t, rt, true).client(NodeClientCN)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	_, err := c.OpenSession(ctx, &runtimev1.OpenSessionRequest{PodId: "p", Container: "c", Name: "s", PresenceRequired: true})
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("open = %v, want FailedPrecondition", err)
	}
	if opened, _ := rt.requests(); len(opened) != 0 {
		t.Errorf("the runtime opened %+v, want nothing", opened)
	}
}

// TestNodeWithoutRoutes holds the answers about a node whose build has no session
// routes: it holds no session, which is not the same as a node that is away.
func TestNodeWithoutRoutes(t *testing.T) {
	n := newFakeNode(t, nil, false)
	e := newEnvWith(t, &fakeRuntime{}, fakePods{fakePod("default", "web", "n1")}, nodeConns(n.dialer(NodeClientCN).Conn))
	e.refused(http.MethodPost, sessionsPath, "alice", shellBody, nil, http.StatusUnprocessableEntity, wire.ReasonKindNotSupported)
	e.refused(http.MethodGet, shellPath, "alice", "", nil, http.StatusNotFound, metav1.StatusReasonNotFound)
	e.refused(http.MethodGet, shellPath+"/attach", "alice", "", upgradeHeader, http.StatusNotFound, metav1.StatusReasonNotFound)
}

// TestNodeDialer holds that a node keeps its connection while its address stands,
// and that none is given for a node without an endpoint or after Close.
func TestNodeDialer(t *testing.T) {
	n := newFakeNode(t, &fakeRuntime{}, true)
	d := n.dialer(NodeClientCN)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	list := func() {
		t.Helper()
		conn, err := d.Conn(ctx, "n1")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runtimev1.NewRuntimeClient(conn).ListSessions(ctx, &runtimev1.ListSessionsRequest{}); err != nil {
			t.Fatalf("list: %v", err)
		}
	}
	list()
	list()
	n.move("10.9.8.8")
	list()
	if got, want := n.addresses(), []string{"10.9.8.7:10250", "10.9.8.8:10250"}; !slices.Equal(got, want) {
		t.Errorf("dialled %q, want %q", got, want)
	}
	n.move("")
	if _, err := d.Conn(ctx, "n1"); err == nil {
		t.Error("a node without an address got a connection")
	}
	n.move("10.9.8.8")
	d.Close()
	if _, err := d.Conn(ctx, "n1"); err == nil {
		t.Error("a closed dialer gave a connection")
	}
}

// TestAttachmentsHaveTheirOwnConnection holds that an attachment, which keeps a stream
// for as long as it lasts, is not on the connection that sessions are opened, listed and
// ended over. An endpoint takes only so many streams on one.
func TestAttachmentsHaveTheirOwnConnection(t *testing.T) {
	n := newFakeNode(t, &fakeRuntime{}, true)
	c := n.client(NodeClientCN)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	if _, err := c.OpenSession(ctx, &runtimev1.OpenSessionRequest{PodId: "p", Container: "c", Name: "s"}); err != nil {
		t.Fatal(err)
	}
	stream, err := c.AttachSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Start{
		Start: &runtimev1.AttachSessionStart{PodId: "p", Container: "c", Name: "s"},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListSessions(ctx, &runtimev1.ListSessionsRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := n.addresses(); len(got) != 2 {
		t.Errorf("dialled %q, want one connection for calls and one for attachments", got)
	}
}

// TestNodeDialerChecksTheNodesName holds that an endpoint whose certificate is good for
// the address but names another node is not taken for the node.
func TestNodeDialerChecksTheNodesName(t *testing.T) {
	n := newFakeNode(t, &fakeRuntime{}, true)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	for node, want := range map[string]codes.Code{"n1": codes.OK, "n2": codes.Unavailable} {
		conn, err := n.dialer(NodeClientCN).Conn(ctx, node)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runtimev1.NewRuntimeClient(conn).ListSessions(ctx, &runtimev1.ListSessionsRequest{}); status.Code(err) != want {
			t.Errorf("list on %s = %v, want %s", node, err, want)
		}
	}
}

// TestNodeDialerAsksForItsCertificate holds that each new connection shows the
// certificate of the moment, so that a renewed one comes into use.
func TestNodeDialerAsksForItsCertificate(t *testing.T) {
	n := newFakeNode(t, &fakeRuntime{}, true)
	d := n.dialer(NodeClientCN)
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	for i, address := range []string{"10.9.8.7", "10.9.8.8"} {
		n.move(address)
		conn, err := d.Conn(ctx, "n1")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runtimev1.NewRuntimeClient(conn).ListSessions(ctx, &runtimev1.ListSessionsRequest{}); err != nil {
			t.Fatal(err)
		}
		n.mu.Lock()
		shown := n.shown
		n.mu.Unlock()
		if shown != i+1 {
			t.Errorf("after %d connections the certificate was asked for %d times", i+1, shown)
		}
	}
}

// TestIssueNodeClient holds that the certificate names the identity and no group,
// because kube-apiserver trusts its issuer too.
func TestIssueNodeClient(t *testing.T) {
	ca, err := certs.NewCA("test-ca")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := IssueNodeClient(ca, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if s := pair.Leaf.Subject; s.CommonName != NodeClientCN || len(s.Organization) != 0 {
		t.Errorf("subject = %v, want %s without a group", s, NodeClientCN)
	}
}
