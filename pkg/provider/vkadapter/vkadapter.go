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

// Package vkadapter is the SINGLE seam through which k3sm touches the
// github.com/virtual-kubelet/virtual-kubelet module. Every other package in this
// repo imports vkadapter, never virtual-kubelet directly, so the VK coupling is
// confined to this one package directory (enforced by
// provider.TestVKImportsConfinedToAdapter). See docs/vk-exit.md for the ceiling
// this achieves (import-confinement) and what a true VK swap still costs.
//
// The re-exports are deliberately TYPE ALIASES (=), not fresh wrapper types: the
// VK type IDENTITY must be preserved. The provider's streaming verbs (exec/attach)
// hand VK's own AttachIO/ContainerLogOpts to the VK PodHandler over the kubelet
// HTTP API; a structurally-identical-but-distinct wrapper type would not satisfy
// that contract. Confinement here means "one import site", not "decoupled".
//
// The one owned type is Node: the adapter assembles the node from VK's node
// package constructors itself (node.go), because nodeutil's builder starts
// cluster-wide Secret, ConfigMap and Service informers a node identity is not
// granted.
package vkadapter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"

	dto "github.com/prometheus/client_model/go"

	"github.com/virtual-kubelet/virtual-kubelet/errdefs"
	vknode "github.com/virtual-kubelet/virtual-kubelet/node"
	"github.com/virtual-kubelet/virtual-kubelet/node/api"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/record"
	statsv1alpha1 "k8s.io/kubelet/pkg/apis/stats/v1alpha1"
)

// The VK provider/node contract types, re-exported as aliases so consumers name
// vkadapter.X in their signatures while keeping VK's exact type identity.
type (
	// PodLifecycleHandler is the create/update/delete/get pod contract.
	PodLifecycleHandler = vknode.PodLifecycleHandler
	// PodNotifier is the async pod-status callback registration contract.
	PodNotifier = vknode.PodNotifier
	// NodeProvider is the node-status/heartbeat contract (nil ⇒ NaiveNodeProvider).
	NodeProvider = vknode.NodeProvider
	// NaiveNodeProvider is VK's node provider that accepts pushed status updates
	// (UpdateStatus). A k3sm node provider embeds one rather than reimplementing the
	// notify plumbing.
	NaiveNodeProvider = vknode.NaiveNodeProviderV2
	// AttachIO is the exec/attach stdio+resize stream VK hands the streaming verbs.
	AttachIO = api.AttachIO
	// ContainerLogOpts is the kubectl-logs options (tail, follow, …) VK passes through.
	ContainerLogOpts = api.ContainerLogOpts
	// TermSize is a tty resize event delivered over an AttachIO Resize channel.
	TermSize = api.TermSize
)

// Provider is the full Virtual Kubelet provider contract (pod lifecycle, logs,
// exec/attach/port-forward, stats/metrics) the VK node drives. Its method set
// matches virtual-kubelet v1.14.0 nodeutil/provider.go (Apache-2.0), so any
// value satisfying one satisfies the other; the streaming verbs keep VK's own
// AttachIO and ContainerLogOpts types.
type Provider interface {
	PodLifecycleHandler

	// GetContainerLogs returns the logs of the named container of a pod.
	GetContainerLogs(ctx context.Context, namespace, podName, containerName string, opts ContainerLogOpts) (io.ReadCloser, error)
	// RunInContainer executes cmd in the named container, copying the stdio of
	// attach to and from it.
	RunInContainer(ctx context.Context, namespace, podName, containerName string, cmd []string, attach AttachIO) error
	// AttachToContainer attaches the stdio of attach to the running process of the
	// named container.
	AttachToContainer(ctx context.Context, namespace, podName, containerName string, attach AttachIO) error
	// GetStatsSummary returns the node's stats summary, running pods included.
	GetStatsSummary(ctx context.Context) (*statsv1alpha1.Summary, error)
	// GetMetricsResource returns the node's resource metrics, running pods included.
	GetMetricsResource(ctx context.Context) ([]*dto.MetricFamily, error)
	// PortForward forwards stream to port on the pod.
	PortForward(ctx context.Context, namespace, pod string, port int32, stream io.ReadWriteCloser) error
}

// NodeLabeler is implemented by a Provider that has labels of its own for the node it
// runs. NewNode sets them after ConfigureNode, and calls NodeLabels once.
type NodeLabeler interface {
	NodeLabels() map[string]string
}

// NewNaiveNodeProvider returns a NaiveNodeProvider ready to accept UpdateStatus
// calls. It MUST be built through this constructor: the zero value has no notify
// channel, so UpdateStatus on it blocks forever.
func NewNaiveNodeProvider() *NaiveNodeProvider { return vknode.NewNaiveNodeProvider() }

// NotFound returns VK's own not-found error carrying msg. It MUST delegate to
// errdefs so the returned value implements the errdefs NotFound() bool interface —
// VK's PodController reconcile keys "pod is gone" detection on errdefs.IsNotFound,
// so a k3sm-local sentinel or fmt.Errorf substitute would silently break it.
func NotFound(msg string) error { return errdefs.NotFound(msg) }

// NotFoundf returns VK's own not-found error, formatted. See NotFound.
func NotFoundf(format string, args ...any) error { return errdefs.NotFoundf(format, args...) }

// IsNotFound reports whether err (or anything it wraps) is VK's not-found error,
// via the errdefs NotFound() bool interface. It is the exact predicate VK's own
// reconcile loop uses, so provider code and VK agree on "gone".
func IsNotFound(err error) bool { return errdefs.IsNotFound(err) }

// NodeConfig is the k3sm-shaped input to NewNode: the apiserver client, the
// provider, the kubelet HTTP API listen/worker settings, an optional serving-TLS
// config, a callback that stamps the registering Node object, and the by-name
// object reader the node's Secret/ConfigMap listers answer through.
type NodeConfig struct {
	// Client is the apiserver client the VK node registers and syncs through:
	// the pod informer, pod status writes and events.
	Client kubernetes.Interface
	// HeartbeatClient, when non-nil, is the client the node's two liveness
	// writes go through: the node-status update and the Lease renewal. nil uses
	// Client.
	//
	// It exists so those two writes can run on a client of their own, with a
	// per-request timeout shorter than the node-monitor grace period and its own
	// connection, while Client keeps the longer timeout its watches need. A
	// heartbeat that shares a connection with every informer shares that
	// connection's failures too.
	HeartbeatClient kubernetes.Interface
	// Log receives Virtual Kubelet's own log lines (through the adapter in
	// vklog.go), tagged with the node name. nil uses slog.Default().
	Log *slog.Logger
	// Provider is the pod-execution provider the node drives.
	Provider Provider
	// HTTPListenAddr is the address the kubelet HTTP API (logs/exec) listens on.
	HTTPListenAddr string
	// NumWorkers is the pod controller worker count.
	NumWorkers int
	// TLSConfig, when non-nil, serves the kubelet HTTP API over TLS AND attaches the
	// provider routes (logs/exec/attach/port-forward); nil is the plain-HTTP path
	// with no provider routes.
	//
	// When it is set it MUST verify every client certificate presented against a
	// non-nil ClientCAs: tls.RequireAndVerifyClientCert, or
	// tls.VerifyClientCertIfGiven only when TokenRoutes names the routes the
	// authorizer admits without one. NewNode refuses otherwise. See
	// validateProviderRouteAuth.
	TLSConfig *tls.Config
	// TokenRoutes declares the request paths AuthorizeHandler may admit WITHOUT a
	// client certificate, on a delegated bearer token. It must be a subset of the
	// fixed read-only metrics routes TokenRouteSubresource knows, and it must be
	// non-empty exactly when TLSConfig.ClientAuth is tls.VerifyClientCertIfGiven:
	// the relaxed handshake is accepted only together with a declaration that
	// confines it, and a declaration on a listener that requires a certificate is
	// an incoherent config. Exec, attach, port-forward and logs can never appear
	// here.
	TokenRoutes []string
	// AuthorizeHandler wraps the provider-route handler with the kubelet endpoint's
	// authorization predicate (provider.KubeletEndpointAuth.Handler). It is REQUIRED
	// whenever TLSConfig is set and ignored otherwise, because the only wiring that
	// serves the routes is the TLS one.
	AuthorizeHandler func(http.Handler) http.Handler
	// ConfigureNode stamps the registering Node object (labels, capacity, taints)
	// at bring-up. NewNode calls it synchronously, before it returns.
	ConfigureNode func(*corev1.Node)
	// NodeProvider, when non-nil, builds the node-status/heartbeat provider from the
	// registering Node object — called AFTER ConfigureNode has stamped it, so the
	// builder sees the node exactly as it will be registered and can copy the fields
	// it must preserve.
	//
	// Leaving it nil selects VK's NaiveNodeProvider (auto-Ready + lease heartbeat)
	// and, with it, VK's built-in ready callback. Supplying one REPLACES that
	// callback entirely: VK constructs it only for a nil node provider, so a
	// non-nil provider owns the Ready condition outright and must publish it.
	NodeProvider func(*corev1.Node) (NodeProvider, error)
	// ExtraRoutes are k3sm-owned handlers registered on the kubelet HTTP API's
	// mux alongside the Virtual Kubelet provider routes. They are served under
	// exactly the same conditions those are — only when TLSConfig is set, and
	// only behind AuthorizeHandler — so an extra route can never be a way to
	// reach the node on the plain-HTTP path or without a verified client
	// certificate.
	//
	// This field is the ONE sanctioned seam for a route VK's own router does not
	// provide. It exists because VK registers its logs handler at the "/"
	// catch-all with an options struct that cannot express `tailLines=0` (see
	// provider.toPodLogOptions), and k3sm serves the kubelet's real
	// /containerLogs contract instead. net/http routes by the most specific
	// pattern, not by registration order, so a subtree pattern like
	// "/containerLogs/" wins over "/" deterministically — which is why a route
	// here overrides a VK route without any ordering rule for a future edit to
	// get wrong.
	ExtraRoutes []Route
	// Objects, when non-nil, answers a by-name Secret or ConfigMap read made
	// through the listers the node hands Virtual Kubelet. Nothing on k3sm's path
	// makes one today (VK's only reader is its downward-API resolution, which
	// the node disables); the seam exists so a future reader gets a by-name
	// answer instead of a cluster-wide informer. nil makes such a read return
	// an error.
	Objects ObjectGetter
	// WrapPodEvents, when non-nil, wraps the recorder Virtual Kubelet's pod
	// controller records its own pod Events through (ProviderCreateSuccess,
	// BackOff and the rest). The node passes the provider's Event spacer so both
	// Event streams are serialised against one clock.
	WrapPodEvents func(record.EventRecorder) record.EventRecorder
}

// Route is one extra handler registered on the kubelet HTTP API mux.
type Route struct {
	// Pattern is the net/http ServeMux pattern (e.g. "/containerLogs/").
	Pattern string
	// Handler serves it.
	Handler http.Handler
}

// providerRoutesEnabled reports whether NewNode serves the kubelet HTTP provider
// routes (logs/exec/attach/port-forward). It is TRUE only when TLS is configured,
// so the interactive exec/attach surface — which reaches the root-owned runtime —
// is never exposed on the plain-HTTP path. This is the invariant the security
// regression test pins; keep NewNode's route wiring routed through it.
func providerRoutesEnabled(cfg NodeConfig) bool { return cfg.TLSConfig != nil }

// tokenRouteSubresource maps every kubelet endpoint path that may be admitted on a
// delegated bearer token to the nodes subresource a SubjectAccessReview checks for
// it. It is the whole set, and it is read-only node metrics only:
// /metrics/resource, which metrics-server scrapes, and the /stats/summary
// Summary API, each with the trailing-slash form Virtual Kubelet also
// registers. The mapping is upstream kubelet's (/stats/* is
// nodes/stats, /metrics/* is nodes/metrics).
var tokenRouteSubresource = map[string]string{
	"/metrics/resource":  "metrics",
	"/metrics/resource/": "metrics",
	"/stats/summary":     "stats",
	"/stats/summary/":    "stats",
}

// TokenRouteSubresource reports whether path may ever be admitted on a delegated
// bearer token and, if so, which nodes subresource authorizes it. It is an exact
// match on the decoded path: a prefix, a dot-segment or any other route is not a
// token route.
func TokenRouteSubresource(path string) (string, bool) {
	sub, ok := tokenRouteSubresource[path]
	return sub, ok
}

// TokenRoutes returns every path TokenRouteSubresource admits, sorted. A caller
// that serves the bearer path passes it as NodeConfig.TokenRoutes.
func TokenRoutes() []string {
	out := make([]string, 0, len(tokenRouteSubresource))
	for p := range tokenRouteSubresource {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// validateProviderRouteAuth is the fail-closed structural gate on the kubelet
// endpoint's authentication: when the provider routes are served, the listener
// must verify every client certificate it is shown AND an authorization predicate
// must be wrapped around the routes. A NodeConfig that misses any of it is a
// construction ERROR, not a degraded mode.
//
// It is stated here, in the one constructor, rather than trusted to each caller,
// because the earlier posture — nodeutil.NoAuth() over a tls.NoClientCert
// listener — was reachable by simply not thinking about it: every field involved
// had a usable zero value. Requiring the facts together means a regression on ANY
// of them (an authorizer dropped, ClientAuth relaxed to NoClientCert,
// RequestClientCert or RequireAnyClientCert, a nil CA pool) refuses to start the
// node instead of quietly re-opening exec to the LAN.
//
// The one relaxation is tls.VerifyClientCertIfGiven, which lets a request with no
// certificate reach the authorizer so it can be judged on a bearer token. It is
// accepted only with a non-empty TokenRoutes drawn from TokenRouteSubresource's
// fixed read-only set, so the config itself states that the cert-less path is
// confined to resource metrics. A presented certificate is still verified at the
// handshake in both modes.
func validateProviderRouteAuth(cfg NodeConfig) error {
	if cfg.AuthorizeHandler == nil {
		return errors.New("vkadapter: NodeConfig.AuthorizeHandler is required when TLSConfig is set (the kubelet provider routes — logs/exec/attach/port-forward — are never served unauthorized)")
	}
	switch cfg.TLSConfig.ClientAuth {
	case tls.RequireAndVerifyClientCert:
		if len(cfg.TokenRoutes) != 0 {
			return fmt.Errorf("vkadapter: NodeConfig.TokenRoutes %v is set on a listener that requires a client certificate (token routes need tls.VerifyClientCertIfGiven)", cfg.TokenRoutes)
		}
	case tls.VerifyClientCertIfGiven:
		if len(cfg.TokenRoutes) == 0 {
			return errors.New("vkadapter: NodeConfig.TLSConfig.ClientAuth is tls.VerifyClientCertIfGiven but TokenRoutes is empty (a listener that admits a request without a certificate must declare the read-only routes that path is confined to; otherwise use tls.RequireAndVerifyClientCert)")
		}
		for _, p := range cfg.TokenRoutes {
			if _, ok := TokenRouteSubresource(p); !ok {
				return fmt.Errorf("vkadapter: NodeConfig.TokenRoutes entry %q is not a read-only metrics route (allowed: /metrics/resource, /stats/summary)", p)
			}
		}
	default:
		return fmt.Errorf("vkadapter: NodeConfig.TLSConfig.ClientAuth is %v, want tls.RequireAndVerifyClientCert, or tls.VerifyClientCertIfGiven with TokenRoutes (the kubelet endpoint verifies every client certificate it is shown)", cfg.TLSConfig.ClientAuth)
	}
	if cfg.TLSConfig.ClientCAs == nil {
		return errors.New("vkadapter: NodeConfig.TLSConfig.ClientCAs is nil, so no client certificate could verify (the kubelet endpoint anchors on the cluster's client-identity CA)")
	}
	return nil
}
