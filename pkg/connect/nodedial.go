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
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"k3sm.io/darwin-net/pkg/tcpseg"

	"k3sm.io/k3sm/pkg/certs"
)

const (
	// nodeRedial is the longest wait before a node that could not be reached is
	// dialled again.
	nodeRedial = 5 * time.Second
	// nodeKeepalive is how long a connection with an open stream may be silent
	// before the node is asked for a sign of life, and nodeKeepaliveTimeout how
	// long it has to give one.
	nodeKeepalive        = 30 * time.Second
	nodeKeepaliveTimeout = 10 * time.Second
)

// IssueNodeClient mints the client certificate of NodeClientCN from the cluster's
// signing CA, the one that every node's kubelet endpoint checks a client against.
func IssueNodeClient(signing *certs.CA, validFor time.Duration) (tls.Certificate, error) {
	if signing == nil || signing.Cert == nil || signing.Key == nil {
		return tls.Certificate{}, errors.New("connect: issue the node client certificate: no usable signing CA")
	}
	certPEM, keyPEM, err := signing.IssueClient(NodeClientCN, nil, validFor)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("connect: issue the node client certificate: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("connect: load the node client certificate: %w", err)
	}
	return pair, nil
}

// NodeGetter reads Nodes. A clientset's CoreV1().Nodes() is one.
type NodeGetter interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*corev1.Node, error)
}

// NodeDialerConfig is what a NodeDialer needs. Dial may be nil, for TCP.
type NodeDialerConfig struct {
	Nodes NodeGetter
	// ClusterCA is the PEM of the CA that issues the nodes' kubelet serving
	// certificates.
	ClusterCA []byte
	// Client returns the certificate of NodeClientCN. It is asked at each handshake,
	// so that a renewed certificate is used from then on.
	Client func() (*tls.Certificate, error)
	Dial   func(ctx context.Context, addr string) (net.Conn, error)
}

// NodeDialer connects to the session routes of nodes, at the address and the port
// that each Node object gives for its kubelet endpoint. It keeps one connection for
// each node for attachments and one for all other calls, and is safe for concurrent use.
type NodeDialer struct {
	nodes NodeGetter
	tls   *tls.Config
	dial  func(ctx context.Context, addr string) (net.Conn, error)

	mu     sync.Mutex // guards conns and closed
	conns  map[string]*nodeConn
	closed bool
}

// NewNodeDialer returns a NodeDialer. It fails without a node client, a cluster CA
// or a client certificate.
func NewNodeDialer(cfg NodeDialerConfig) (*NodeDialer, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.ClusterCA) {
		return nil, errors.New("connect: no cluster CA certificate to check nodes against")
	}
	if cfg.Nodes == nil || cfg.Client == nil {
		return nil, errors.New("connect: a node dialer needs a client of nodes and a client certificate")
	}
	d := &NodeDialer{
		nodes: cfg.Nodes,
		dial:  cfg.Dial,
		conns: map[string]*nodeConn{},
		tls: &tls.Config{
			MinVersion:           tls.VersionTLS12,
			RootCAs:              roots,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cfg.Client() },
			NextProtos:           []string{"h2"},
		},
	}
	if d.dial == nil {
		d.dial = func(ctx context.Context, addr string) (net.Conn, error) {
			return (&tcpseg.Dialer{}).DialContext(ctx, "tcp", addr)
		}
	}
	return d, nil
}

// errDialerClosed reports a connection asked of a NodeDialer after Close.
var errDialerClosed = errors.New("connect: the node dialer is closed")

// Conn returns a connection to the session routes of a node. It does not wait for
// the node to answer. A call over it to a node whose build has no session routes
// fails as unimplemented.
func (d *NodeDialer) Conn(ctx context.Context, node string) (grpc.ClientConnInterface, error) {
	n, err := d.nodes.Get(ctx, node, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			d.forget(node)
		}
		return nil, fmt.Errorf("connect: read node %s: %w", node, err)
	}
	addr, err := kubeletAddress(n)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, errDialerClosed
	}
	old := d.conns[node]
	if old != nil && old.addr == addr {
		return old, nil
	}
	c, err := d.connect(node, addr)
	if err != nil {
		return nil, fmt.Errorf("connect: node %s: %w", node, err)
	}
	d.conns[node] = c
	if old != nil {
		_ = old.Close() // the node is not at that address any more
	}
	return c, nil
}

// Close ends every connection, and the streams on them.
func (d *NodeDialer) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	for _, c := range d.conns {
		_ = c.Close() // it reports only that the connection was closed before
	}
	clear(d.conns)
}

func (d *NodeDialer) forget(node string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c := d.conns[node]; c != nil {
		_ = c.Close() // as in Close
		delete(d.conns, node)
	}
}

// kubeletAddress returns where a node's kubelet endpoint listens, as the node
// registered it.
func kubeletAddress(n *corev1.Node) (string, error) {
	port := n.Status.DaemonEndpoints.KubeletEndpoint.Port
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("connect: node %s names no kubelet port", n.Name)
	}
	for _, a := range n.Status.Addresses {
		if a.Type != corev1.NodeInternalIP {
			continue
		}
		if ip, err := netip.ParseAddr(a.Address); err == nil {
			return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
		}
	}
	return "", fmt.Errorf("connect: node %s has no internal address", n.Name)
}

// connect returns a connection to a node at addr, which is dialled at its first call.
func (d *NodeDialer) connect(node, addr string) (*nodeConn, error) {
	// The certificate has to name the node as well as the address, which is only what
	// the Node object says: a node that took another's address is not that node.
	cfg := d.tls.Clone()
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("connect: the node shows no certificate")
		}
		return state.PeerCertificates[0].VerifyHostname(node)
	}
	calls, err := d.link(cfg, addr)
	if err != nil {
		return nil, err
	}
	streams, err := d.link(cfg, addr)
	if err != nil {
		_ = calls.Close() // it was never used
		return nil, err
	}
	return &nodeConn{addr: addr, calls: calls, streams: streams}, nil
}

// link returns one HTTP/2 connection to addr.
func (d *NodeDialer) link(cfg *tls.Config, addr string) (*nodeLink, error) {
	plain := &atomic.Bool{}
	cc, err := grpc.NewClient("passthrough:///"+addr,
		grpc.WithTransportCredentials(nodeCredentials{TransportCredentials: credentials.NewTLS(cfg), config: cfg, plain: plain}),
		grpc.WithContextDialer(func(ctx context.Context, target string) (net.Conn, error) {
			conn, err := d.dial(ctx, target)
			if err != nil {
				plain.Store(false) // what is there now is not known
			}
			return conn, err
		}),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.2, MaxDelay: nodeRedial},
			MinConnectTimeout: nodeTimeout,
		}),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: nodeKeepalive, Timeout: nodeKeepaliveTimeout}),
	)
	if err != nil {
		return nil, err
	}
	return &nodeLink{ClientConn: cc, plain: plain}, nil
}

// nodeConn is the connections to one node's kubelet endpoint. An endpoint limits the
// streams of a connection, and an attachment keeps one for as long as it lasts, so the
// calls that open, list and end sessions have a connection that no attachment is on.
type nodeConn struct {
	addr           string
	calls, streams *nodeLink
}

// Invoke makes a unary call.
func (c *nodeConn) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	return c.calls.explain(c.calls.Invoke(ctx, method, args, reply, opts...))
}

// NewStream opens the stream of an attachment, the only kind there is.
func (c *nodeConn) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	s, err := c.streams.NewStream(ctx, desc, method, opts...)
	if err != nil {
		return nil, c.streams.explain(err)
	}
	return s, nil
}

// Close ends both connections.
func (c *nodeConn) Close() error { return errors.Join(c.calls.Close(), c.streams.Close()) }

// nodeLink is one connection to a kubelet endpoint.
type nodeLink struct {
	*grpc.ClientConn
	// plain is set while the endpoint is one that speaks no HTTP/2. Only an
	// endpoint with session routes offers it, so such a node holds no session.
	plain *atomic.Bool
}

// explain returns err, but for the one of a node without the routes.
func (l *nodeLink) explain(err error) error {
	if status.Code(err) == codes.Unavailable && l.plain.Load() {
		return status.Error(codes.Unimplemented, "the node's build has no session routes")
	}
	return err
}

// errNoHTTP2 reports a kubelet endpoint that speaks no HTTP/2.
var errNoHTTP2 = errors.New("connect: the kubelet endpoint does not offer HTTP/2")

// nodeCredentials is gRPC's TLS, but for noting whether the endpoint offers HTTP/2.
// gRPC's own refuses an endpoint that does not with an error that has no type.
type nodeCredentials struct {
	credentials.TransportCredentials
	config *tls.Config
	plain  *atomic.Bool
}

// ClientHandshake completes the handshake with the endpoint at authority.
func (c nodeCredentials) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	host, _, err := net.SplitHostPort(authority)
	if err != nil {
		return nil, nil, fmt.Errorf("connect: authority %q: %w", authority, err)
	}
	cfg := c.config.Clone()
	cfg.ServerName = host
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close() // the handshake's error says more
		return nil, nil, err
	}
	state := conn.ConnectionState()
	plain := state.NegotiatedProtocol != "h2"
	c.plain.Store(plain)
	if plain {
		_ = conn.Close() // nothing was sent over it
		return nil, nil, errNoHTTP2
	}
	return conn, credentials.TLSInfo{
		State:          state,
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
	}, nil
}

// Clone returns a copy that notes what it finds in the same place.
func (c nodeCredentials) Clone() credentials.TransportCredentials {
	c.TransportCredentials = c.TransportCredentials.Clone()
	return c
}
