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
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/record"

	"k3sm.io/darwin-net/pkg/dns"
	"k3sm.io/darwin-net/pkg/netd"
	"k3sm.io/darwin-net/pkg/podnet"
	"k3sm.io/runtimed/pkg/hostshare"
	"k3sm.io/runtimed/pkg/image"

	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/clustermirror"
	"k3sm.io/k3sm/pkg/hostnet"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/interconnect"
	"k3sm.io/k3sm/pkg/mlx/operator"
	"k3sm.io/k3sm/pkg/policy"
	"k3sm.io/k3sm/pkg/ports"
	"k3sm.io/k3sm/pkg/provider"
	"k3sm.io/k3sm/pkg/provider/vkadapter"
	"k3sm.io/k3sm/pkg/runtimeclass"
	"k3sm.io/k3sm/pkg/shadow"
	"k3sm.io/k3sm/pkg/status"
	"k3sm.io/k3sm/pkg/version"
)

// The pod runtime selector values (`--runtime`).
const (
	// runtimeHostProcess is the native-process runtime: rootless dev, no
	// image pull, no Seatbelt isolation, podIP ≈ nodeIP (its documented shape).
	runtimeHostProcess = "hostprocess"
	// runtimeRuntimed is the image runtime (OCI pull → clonefile → ad-hoc-sign →
	// Seatbelt confine) with per-pod /32 pod IPs via the podnet adapter.
	runtimeRuntimed = "runtimed"
)

// defaultRuntime is the pod runtime every k3sm command selects when --runtime
// is not given: runtimed (the HostProcess
// os/exec path is rejected for per-pod IP: no bind discipline, two same-node
// pods collide on shared lo0). It requires the runtimed posture (root, or the
// one-time `sudo k3sm install` netd helper); a posture miss REFUSES to start
// (runtimePreflight) — never a silent degrade. `--runtime hostprocess` is the
// explicit rootless-dev opt-out.
const defaultRuntime = runtimeRuntimed

// addRuntimeFlag registers the shared --runtime flag: the ONE place the default
// pod runtime is declared, used by `k3sm node`, `k3sm agent`, and `k3sm server`.
func addRuntimeFlag(fs *flag.FlagSet, p *string) {
	fs.StringVar(p, "runtime", defaultRuntime,
		"pod runtime: runtimed (image runtime; the default — needs root or the one-time 'sudo k3sm install' netd helper) or hostprocess (explicit rootless-dev opt-out: native processes, podIP≈nodeIP)")
}

// resolveRuntime maps an empty --runtime to the shared default.
func resolveRuntime(name string) string {
	if name == "" {
		return defaultRuntime
	}
	return name
}

// compile-time check that the VK adapter satisfies the full VK provider contract.
var _ vkadapter.Provider = (*provider.VKProvider)(nil)

// nodeOptions configures a Virtual Kubelet node bring-up. It is shared by the
// standalone `k3sm node` command and the in-process node `k3sm server` runs.
type nodeOptions struct {
	// kubeconfig and restConfig are the node's client: exactly one is set, and
	// nodeClientConfig refuses both and neither. `k3sm agent` and `k3sm node` name a
	// kubeconfig file; `k3sm server` hands its in-process node an in-memory
	// system:node config (serverNodeRESTConfig) and no file at all.
	kubeconfig string
	restConfig *rest.Config
	nodeName   string
	// listen is the standalone `k3sm node`'s --listen: the kubelet API address
	// the operator chose. `k3sm server` and `k3sm agent` leave it empty and set
	// kubeletPort instead, so the address is derived (resolveKubeletEndpoint) and
	// is never the wildcard.
	listen string
	// kubeletPort is the kubelet API port of a `k3sm server` or `k3sm agent`
	// node. Non-zero makes startNode derive the listen address from the node's
	// own address, the same value it registers as NodeInternalIP.
	kubeletPort int
	podRoot     string
	// budgetDir is the node's protected budget state directory (budgetDirFor):
	// `k3sm server` and `k3sm agent` set it; empty (the standalone `k3sm node`)
	// keeps no budget history.
	budgetDir string
	// logs is the container-log flag group (--pod-logs-dir and the four rotation
	// knobs), carried through every bring-up path so `k3sm server`, `k3sm agent`
	// and `k3sm node` configure the node's logs identically.
	logs   containerLogOptions
	nodeIP string
	// serviceCIDR is the cluster Service CIDR, the second range netd admits an lo0
	// alias in and so the second range checkNodeAliasAddr accepts a node address
	// in. Every bring-up sets it from the one cluster value (install.DefaultServiceCIDR,
	// which the apiserver's --service-cluster-ip-range and netd's --service-cidr
	// default to; no k3sm command configures another). Empty admits the pod CIDR only.
	serviceCIDR string
	runtime     string // "runtimed" (default) or "hostprocess" — see defaultRuntime
	dnsShim     string // getaddrinfo DNS shim dylib path (runtimed only)
	pathShim    string // path-rebase DYLD shim dylib path (runtimed only)
	dnsVIP      string // cluster DNS VIP the per-pod Seatbelt egress is scoped to (runtimed)
	domain      string // cluster DNS domain the in-pod shim search list is built from (runtimed)
	serveTLS    bool   // serve the kubelet HTTP API over TLS (logs/exec over the proxy)

	// kubeletClientCAPEM is the cluster's CLIENT-IDENTITY CA (the signing CA)
	// certificate, in PEM. It is the anchor the kubelet HTTP endpoint (:10250 —
	// logs, exec, attach, port-forward, stats) verifies the apiserver's client
	// certificate against, and it is REQUIRED whenever serveTLS is set: the routes
	// are never served without mutual TLS. `k3sm server` reads it off the
	// work dir's PKI, `k3sm agent` receives it in its join response, and standalone
	// `k3sm node --serve-tls` takes it from --kubelet-client-ca.
	kubeletClientCAPEM []byte

	// kubeletServingCertPEM / kubeletServingKeyPEM are this node's kubelet SERVING
	// keypair — the cert :10250 presents — issued by the cluster CA, in PEM. They are
	// the half of the endpoint's TLS that its CLIENTS verify: a mesh server runs
	// with --kubelet-certificate-authority=<cluster CA>, so a serving cert that does
	// not chain to it is refused with "x509: certificate signed by unknown authority"
	// and kubectl logs/exec is broken cluster-wide; metrics-server verifies it against
	// kube-root-ca.crt, the cluster CA, on every topology.
	//
	// EMPTY is the standalone `k3sm node`/dev default only: kubeletServingTLS
	// self-signs (see certs.SelfSignedServing), which is correct exactly where there
	// is no server and so no cluster CA. `k3sm agent` fills them from the join
	// response and `k3sm server` (every topology) from its own local mint, so every
	// node of a server's cluster presents a leaf from the cluster CA.
	//
	// Both or neither: exactly one set is a hard error (kubeletServingTLS refuses),
	// mirroring the pairing discipline the client-CA anchor above already carries. The
	// pair is held in MEMORY only and re-derived on every start — no key file, so
	// nothing here widens the on-disk key material a node keeps.
	kubeletServingCertPEM []byte
	kubeletServingKeyPEM  []byte

	// kubeletClientCAPath is the standalone `k3sm node --kubelet-client-ca` file
	// path kubeletClientCAPEM is read from. Only runNode sets it (`k3sm server`
	// reads the anchor off its work dir, `k3sm agent` off its join response), so
	// it is empty on every other bring-up.
	kubeletClientCAPath string

	// podCIDR is this node's pod /24 the runtimed podnet adapter allocates /32s
	// from — the SAME CIDR the mesh AllowedIPs carry: an enrolled worker's
	// assigned res.PodCIDR, this server's --mesh-ip /24 on a mesh control-plane
	// node (serverSelfPodCIDR), the index-0 default on a single node
	// (defaultNodePodCIDR). Never a second IPAM source.
	podCIDR string
	// meshIP is this node's mesh address: a joined worker's enrolled res.MeshIP,
	// a mesh server's --mesh-ip. Empty off the mesh, where the node's address in
	// its own range is the range's mesh-egress .1 (nodePodRange derives it). It
	// only cross-checks the pod range the Node publishes as spec.podCIDR.
	meshIP string
	// netMode is the resolved host-network backend the podnet adapter's lo0
	// alias plumbing and the runtimed preflight follow (helper vs direct vs
	// none). The zero value is BackendNone (no datapath — no adapter, podIP ≈
	// nodeIP); the commands always set it from their resolved --network mode.
	netMode hostnet.Mode
	// standalone marks bring-up via the naked `k3sm node` command (runNode is the
	// ONLY constructor that sets it true). `k3sm node` stands up no cluster-DNS
	// resolver of its own — only `k3sm server`/`k3sm agent` call netserve.New
	// before reaching this shared bring-up (grep `netserve.New` across cmd/k3sm) —
	// so runtimedConfig uses this flag to guard the K3SM_DNS_* env injection off.
	// Left unset (the zero value, false), a standalone node would inject env
	// pointing at a VIP with nothing listening, blackholing every pod's
	// cluster-DNS lookup for ~2s per search candidate before falling through to
	// the host resolver.
	standalone bool

	// transportOverrides is the Service-proxy seam the provider publishes a vm
	// pod's LIVE TRANSPORT address through — the node-local datapath's netserve
	// Server, which forwards to the proxy's routing table. Built by
	// nodeTransportOverrides, so the two bring-ups that host a datapath
	// (`k3sm server`, `k3sm agent`) share one decision about when there is a proxy
	// to feed. nil (the standalone `k3sm node`, `--network none`) runs the feed
	// inert: every backend is dialed at its published address, exactly as a
	// host-process pod's is.
	transportOverrides provider.TransportOverrideSink

	// imageMirrors supplies the peer ingest registries runtimed's puller falls
	// back to when this node's own registry misses a node-relative
	// `localhost:<port>/…` reference — the image was pushed on a different Mac.
	// It is set by startNode from the node's own apiserver client (every bring-up
	// that has one gets it), never by a caller, and nil restores the single-node
	// behavior in which no fallback can run.
	imageMirrors image.MirrorSource

	// clusterRegistries names the NON-LOOPBACK spellings of this node's own ingest
	// registry — its per-node Service authority and the VIP behind it. A reference
	// carrying one of them is node-relative in exactly the sense a
	// `localhost:<port>/…` reference is: it resolves against content this cluster
	// ingested, so it earns the same plain-HTTP transport and the same peer-mirror
	// fallback. It is set by `k3sm server` from the registry bring-up, which is the
	// only component that knows the node name, the cluster domain and the assigned
	// VIP; empty everywhere else leaves runtimed's loopback-only classification
	// exactly as it was.
	clusterRegistries []string

	// localRegistryHost names this node's own ingest registry as a reference spells
	// it ("localhost:<port>"), which makes a bare "app:v1" — a reference that names
	// no registry at all — resolve here before it normalises to Docker Hub. It is
	// set by `k3sm server` when the registry actually started serving; empty
	// leaves bare-name resolution stock. runtimed REFUSES a value that is neither
	// a loopback spelling nor one of clusterRegistries, so the two travel together.
	localRegistryHost string

	// flatRegistry is where runtimed fetches the cluster's one registry name
	// (flatRegistryHost) from: the server's own registry on loopback on
	// `k3sm server`, the server's mesh address over TLS on `k3sm agent`. The zero
	// value (a standalone `k3sm node`, a server with no registry) maps nothing.
	flatRegistry flatRegistryEndpoint

	// guestFromClusterStore makes this node fetch its guest boot pair from the
	// cluster registry flatRegistry names, never from the release host. `k3sm
	// agent` sets it: its server publishes the pair there (onGuestArtifacts).
	// With no cluster registry mapped there is no fallback: the vm capability
	// is withheld and the reason logged.
	guestFromClusterStore bool
	// registryStoreRoot is the root of the registry store this machine serves,
	// set by `k3sm server` when its registry started; the runtime's puller
	// clones a blob already there instead of fetching it. Empty on an agent
	// and a standalone `k3sm node`, which fetch every blob.
	registryStoreRoot string

	// deniedLocalPorts are loopback-only TCP ports every pod's SBPL denies
	// connect() to — this node's EFFECTIVE kine (etcd shim) port, so a networked
	// native pod sharing the node's _k3sm uid cannot dial the plaintext
	// control-plane datastore. `k3sm server` sets it from the resolved
	// executor kine port; a standalone `k3sm node`/`k3sm agent` runs no kine on
	// this node and sets nothing.
	deniedLocalPorts []int
	// boundedLocalPorts are the further local TCP ports denied only to the pods of a
	// bounded namespace: this node's own control-plane listeners
	// (serverBoundedLocalPorts, agentBoundedLocalPorts). Empty on a standalone
	// `k3sm node` and in a build without that feature.
	boundedLocalPorts []int

	// interconnectMetrics is the process's interconnect metrics, served on the
	// kubelet endpoint at interconnect.MetricsPath. `k3sm server` shares the
	// resolver's value; nil (agent, `k3sm node`) makes startNode create its own.
	interconnectMetrics *interconnect.Metrics

	// attachRuntimeInfo, when non-nil, is called ONCE with the node's in-process
	// runtime as soon as it is built, so a consumer started EARLIER in the same
	// process can read runtime-info facts off the SAME runtime this node drives.
	//
	// `k3sm server` sets it (the MLX operator it starts before the node needs the
	// node's GPU facts for its pre-render fit check); every other bring-up leaves
	// it nil and publishes nothing, which is why the hook is one optional callback
	// rather than a return value — the standalone `k3sm node` and `k3sm agent`
	// paths keep their exact current shape. It is never called on the hostprocess
	// runtime, which has no runtimed to ask.
	attachRuntimeInfo func(operator.RuntimeInfoSource)

	// onGuestArtifacts, when non-nil, is called ONCE with this node's guest boot
	// pair after the runtimed path has ensured it. `k3sm server` sets it to
	// publish the pair to its own registry, where workers fetch it; nothing
	// else sets it. It is not called when the ensure failed.
	onGuestArtifacts func(provider.EnsuredGuestArtifacts)

	// onExitBegin, when non-nil, is called ONCE at the very start of this node's
	// teardown — before the embedded runtime close, on both of startNode's exit
	// paths and on the early returns the deferred close covers.
	//
	// It is the seam a caller with teardown work of its OWN uses to run that work
	// CONCURRENTLY with the node's, instead of queueing it behind the close inside
	// launchd's single ExitTimeOut. It must START work and return, never block: the
	// caller waits for its own work itself, after startNode returns (see
	// controlPlaneStopper, and exitoverlap.go for why the two stages may overlap).
	//
	// `k3sm server` is the only bring-up that sets one — its control-plane stop is
	// the other long stage of a stopping daemon. `k3sm agent`, `k3sm dev` and the
	// standalone `k3sm node` leave it nil, which is exactly the behaviour they had
	// before the hook existed.
	onExitBegin func()
	// lan is the daemon's LAN switch; the node's svclb hoster attaches to it
	// (startLBHoster). Nil (the standalone `k3sm node`) binds on every
	// interface and attaches nothing.
	lan *lanSwitch
	// lbPrivilegedPorts is the daemon's --lb-privileged-ports (validated): the
	// LoadBalancer ports below 1024 the svclb hoster binds through the netd
	// helper. Nil (the standalone `k3sm node`) brokers none.
	lbPrivilegedPorts []uint16
	// ingressPorts are the ingress host's listener ports on a server (0
	// dropped): the hoster reserves them, so a tenant LoadBalancer Service on
	// one is refused deterministically rather than racing the ingress host.
	// Nil on a worker, which runs no ingress host.
	ingressPorts []int32
	// statusDir is the user-readable status directory (status.Dir of the
	// role's work dir) the node publishes its budget record into for `k3sm
	// status`. `k3sm server` and `k3sm agent` set it; empty (the standalone
	// `k3sm node`) records no budget.
	statusDir string
	// dataRoot is the data root, the parent of the role's work dir, whose server
	// and agent directories the Seatbelt profile denies wherever the pod root is.
	// `k3sm server` and `k3sm agent` set it; empty (the standalone `k3sm node`)
	// names none.
	dataRoot string
	// stateDir is the role's work dir itself, the real home of its control-plane
	// state whatever its leaf, which the Seatbelt profile denies beside the data
	// root's server and agent directories. `k3sm server` and `k3sm agent` set it;
	// empty (the standalone `k3sm node`) names none.
	stateDir string
	// updateRoot is the managed update's directory under the data root
	// (updateRootFor). `k3sm server` and `k3sm agent` set it; empty (the
	// standalone `k3sm node`) runs no update watcher.
	updateRoot string
	// updateReleaseBase is the daemon's --update-release-base (validated), the
	// extra host the update watcher's pin admits; empty is GitHub's only.
	updateReleaseBase string
	// updateClusterCAPEM is the cluster CA a managed update's signer must
	// chain to: the server's own, or the one a worker's credential pins. Empty
	// runs no update watcher.
	updateClusterCAPEM []byte
	// adminTokenMarker is the admin token rotation marker in this control
	// plane's work dir (install.AdminTokenRotatedMarkerPath), which the node
	// publishes on its Node once Ready (startAdminTokenRotationReport). Only
	// `k3sm server` sets it; a worker has no server work dir.
	adminTokenMarker string
}

// nodeKubeletListen is the standalone `k3sm node` --listen default
// (loopback-scoped), built from ports.KubeletAPIPort.
var nodeKubeletListen = loopbackNodeIP + ":" + strconv.Itoa(ports.KubeletAPIPort)

// errKubeletAddress is the NAMED refusal to serve the kubelet API of a
// `k3sm server` or `k3sm agent` node: the address it must bind (its own
// InternalIP) is not a usable IP, or is not on any interface of this Mac when
// the node starts. There is no wildcard fallback: binding every interface is
// exactly what puts the kubelet API on an untrusted network.
var errKubeletAddress = errors.New("kubelet API address unavailable")

// kubeletEndpoint is where a node's kubelet API is: the address its listener
// binds and the address the node registers as NodeInternalIP (the one the
// apiserver dials with --kubelet-preferred-address-types=InternalIP).
type kubeletEndpoint struct {
	listen     string
	internalIP string
}

// resolveKubeletEndpoint is the ONE derivation of the kubelet API's address on a
// `k3sm server` or `k3sm agent` node (opts.kubeletPort set): the listener binds
// exactly the address the node registers as its InternalIP, which is
// proxyableNodeIP, which is advertisedNodeIP. Per posture that is:
//
//   - a joined node (an agent, or a server with --mesh-ip): its mesh address, from
//     the control plane's assignment, never an asserted --node-ip (agentInternalIP,
//     meshNodeIP);
//   - a single node on the pod network: the pod range's .1, which the pod network
//     aliases on lo0 for the node (derivedNodeAdvertiseIP);
//   - a single node with no pod network (`--network none`, the rootless `k3sm
//     dev` tier) and the loopback --node-ip default: 127.0.0.1;
//   - an explicit --node-ip: that address.
//
// The address must be on an interface of this Mac when the node starts (the pod
// network has aliased it by then); if it is not, the result is errKubeletAddress
// and the node refuses to start. It is never the wildcard and never a LAN
// address the operator did not name, so on an untrusted network the kubelet
// API answers only on loopback, the lo0 node address and the mesh.
//
// The standalone `k3sm node` (kubeletPort 0) keeps its operator-chosen --listen.
func resolveKubeletEndpoint(opts nodeOptions) (kubeletEndpoint, error) {
	ip := proxyableNodeIP(opts)
	if opts.kubeletPort == 0 {
		return kubeletEndpoint{listen: opts.listen, internalIP: ip}, nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.IsUnspecified() {
		return kubeletEndpoint{}, fmt.Errorf("%w: the node address %q is not a usable IP, and the kubelet API never binds the wildcard", errKubeletAddress, ip)
	}
	addr = addr.Unmap()
	present, err := localAddressPresent(addr)
	if err != nil {
		return kubeletEndpoint{}, fmt.Errorf("%w: list this Mac's addresses to find %s: %v", errKubeletAddress, addr, err)
	}
	if !present {
		return kubeletEndpoint{}, fmt.Errorf("%w: %s, the address this node registers as its InternalIP, is on no interface of this Mac, so the kubelet API (logs, exec, metrics) cannot bind it; a joined node needs its mesh up (it is absent under --network none), and a single node needs the pod network to alias it on lo0", errKubeletAddress, addr)
	}
	return kubeletEndpoint{
		listen:     kubeletListenOn(addr.String(), opts.kubeletPort),
		internalIP: addr.String(),
	}, nil
}

// kubeletListenOn is the kubelet API listen address for a node address and a
// port: the host part is always the node's address, never empty.
func kubeletListenOn(ip string, port int) string {
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

// localInterfaceAddrs reports every address on this host's interfaces, lo0's
// aliases and the mesh utun included. It is a package var so the presence check
// is unit-testable: a test cannot add or remove an address on the machine
// running it.
var localInterfaceAddrs = func() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// localAddressPresent reports whether addr is on one of this host's interfaces.
func localAddressPresent(addr netip.Addr) (bool, error) {
	addrs, err := localInterfaceAddrs()
	if err != nil {
		return false, err
	}
	return slices.Contains(addrs, addr), nil
}

// kubeletEndpointPort is the INVERSE of the kubelet listen derivation: the port number the
// node advertises in .status.daemonEndpoints.kubeletEndpoint, read back off the very
// address its kubelet HTTP API listener binds. That endpoint is what the apiserver
// node-proxy dials for `kubectl logs`/`exec`/`top node`, so advertising anything but
// the bound port hands every client a connection refusal — which is precisely what a
// per-instance allocation (`k3sm server --kubelet-port`, and the `k3sm dev` port
// window that drives it) produced while this was the fixed ports.KubeletAPIPort
// constant: the node came up healthy on its own port and its diagnostics endpoints
// were unreachable.
//
// An unparseable or out-of-range value falls back to the shared default rather than
// advertising 0, which no client can dial at all: the fallback is only ever reached
// by a listen address the process would also have failed to bind, so it degrades to
// the historical answer instead of publishing a nonsense one.
func kubeletEndpointPort(listen string) int32 {
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return int32(ports.KubeletAPIPort)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return int32(ports.KubeletAPIPort)
	}
	return int32(port)
}

// registerNodeFlags binds the standalone `k3sm node`'s flags onto fs.
//
// Extracted for the same reason registerAgentFlags and registerServerFlags are:
// the registered surface is assertable without a live bring-up, which is the only
// way to write the NEGATIVE assertion that the dev-only guest-artifact directory
// override never appears on a daemon command (TestGuestArtifactsDirOverrideIsDevOnly).
func registerNodeFlags(fs *flag.FlagSet, opts *nodeOptions) {
	fs.StringVar(&opts.kubeconfig, "kubeconfig", os.Getenv("KUBECONFIG"), "path to a kubeconfig for the cluster")
	fs.StringVar(&opts.nodeName, "node-name", defaultNodeName(), "node name to register")
	fs.StringVar(&opts.listen, "listen", nodeKubeletListen, "address for the kubelet HTTP API (logs/exec)")
	fs.StringVar(&opts.podRoot, "pod-root", filepath.Join(os.TempDir(), "k3sm-pods"), "runtimed on-disk root (image cache + pod dirs); the standalone dev default is under the temp dir, which macOS may purge — set it to keep data across a purge")
	registerContainerLogFlags(fs, &opts.logs)
	fs.StringVar(&opts.nodeIP, "node-ip", "127.0.0.1", "node/pod IP to advertise")
	addRuntimeFlag(fs, &opts.runtime)
	fs.StringVar(&opts.dnsShim, "dns-shim", "", "getaddrinfo DNS shim dylib path (runtimed runtime only)")
	fs.StringVar(&opts.pathShim, "path-shim", "", "path-rebase DYLD shim dylib path (runtimed runtime only)")
	// Default "" (NOT dns.DefaultDNSVIP): the standalone node binds no resolver on
	// any VIP, so defaulting this to the real cluster DNS VIP would silently inject
	// K3SM_DNS_* pointing at a dead address. See standaloneDNSGuard.
	fs.StringVar(&opts.dnsVIP, "dns-vip", "", "cluster DNS VIP the per-pod Seatbelt egress is scoped to (runtimed runtime only; standalone `k3sm node` binds no resolver — leave unset, see the startup log)")
	fs.StringVar(&opts.domain, "cluster-domain", dns.DefaultClusterDomain, "cluster DNS domain the in-pod getaddrinfo shim search list is built from (runtimed runtime only)")
	fs.BoolVar(&opts.serveTLS, "serve-tls", false, "serve the kubelet HTTP API over TLS so kubectl logs/exec work via the apiserver proxy")
	// Standalone `k3sm node` has no PKI of its own, so the anchor its
	// :10250 verifies the apiserver's client cert against can only be named by
	// the operator. Registered here rather than in runNode so the whole
	// standalone flag surface stays assertable from one function.
	fs.StringVar(&opts.kubeletClientCAPath, "kubelet-client-ca", "", "PEM CA certificate the kubelet HTTP API verifies the apiserver's client cert against (required with --serve-tls; the cluster's signing CA, e.g. /var/lib/k3sm/server/tls/signing-ca.crt)")
}

// runNode registers this Mac as a Virtual Kubelet node and runs pods via the
// selected runtime (the host-process runtime, or the runtimed image runtime).
func runNode(args []string) error {
	fs := flag.NewFlagSet("node", flag.ExitOnError)
	opts := nodeOptions{}
	registerNodeFlags(fs, &opts)
	_ = fs.Parse(args)
	opts.standalone = true
	opts.serviceCIDR = install.DefaultServiceCIDR

	// The kubelet endpoint is never served open. `k3sm server` and `k3sm agent`
	// obtain this anchor from the cluster itself; a standalone node is pointed at
	// somebody else's cluster by --kubeconfig, so only the operator knows where that
	// cluster's client CA is — and being unable to name it is a refusal, not a
	// reason to drop back to an unauthenticated listener.
	if opts.serveTLS {
		if opts.kubeletClientCAPath == "" {
			return fmt.Errorf("--serve-tls requires --kubelet-client-ca: the kubelet HTTP API (logs/exec/attach/port-forward) authenticates the apiserver by client certificate and is never served unauthenticated")
		}
		caPEM, err := os.ReadFile(opts.kubeletClientCAPath)
		if err != nil {
			return fmt.Errorf("read --kubelet-client-ca: %w", err)
		}
		opts.kubeletClientCAPEM = caPEM
	}

	// Fail fast on an explicit --dns-vip (this process has nothing bound on
	// it) rather than silently injecting a dead VIP; otherwise log once that
	// cluster DNS is unavailable here so the guard's absence of K3SM_DNS_* env
	// isn't mistaken for a bug. Checked before the --kubeconfig requirement below
	// so a misconfigured flag is reported without needing a live cluster.
	if err := standaloneDNSGuard(opts, slog.Default()); err != nil {
		return err
	}

	if opts.kubeconfig == "" {
		return fmt.Errorf("--kubeconfig (or $KUBECONFIG) is required")
	}

	// The standalone node has no --network flag: resolve the auto posture (root
	// → direct lo0 ops, unprivileged → the netd helper). Whether that posture is
	// actually usable is checked by the runtimed preflight in startNode — an
	// unprivileged dev box without the helper is told to `sudo k3sm install` or
	// pass --runtime hostprocess.
	mode, err := hostnet.Resolve(hostnet.NetworkAuto)
	if err != nil {
		return err
	}
	opts.netMode = mode
	// Single/standalone node: the index-0 /24, the first server's conventional
	// range (a mesh server's is the /24 its own --mesh-ip names instead).
	opts.podCIDR = defaultNodePodCIDR()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return startNode(ctx, opts)
}

// standaloneDNSGuard is the guard against the standalone-node dead-VIP
// blackhole: `k3sm node --runtime runtimed` threads --dns-vip/--cluster-domain
// into runtimedConfig, which otherwise injects the K3SM_DNS_* env the DYLD
// getaddrinfo shim reads — but this command starts no resolver on that VIP
// (only server.go/agent.go call netserve.New before reaching the shared
// startNode/buildProvider/runtimedConfig path). A pod's shim would then dial a
// dead VIP: a silent ~2s-per-search-candidate timeout instead of an immediate
// defer to the host resolver.
//
// Standalone `k3sm node` is dev-only, so the injection is guarded off rather
// than given a standalone resolver. An explicit --dns-vip — a request this
// process cannot honor — fails fast with a clear error (better than a silent
// blackhole); an unset one (the flag's "" default) just logs that
// cluster DNS is unavailable here, and runtimedConfig (opts.standalone) leaves
// the injection inputs empty so no K3SM_DNS_* env reaches any pod.
//
// A no-op for --runtime hostprocess: that path never calls runtimedConfig, so
// --dns-vip is already inert there (its own flag help already scopes it to
// "runtimed runtime only").
func standaloneDNSGuard(opts nodeOptions, log *slog.Logger) error {
	if resolveRuntime(opts.runtime) != runtimeRuntimed {
		return nil
	}
	if opts.dnsVIP != "" {
		return fmt.Errorf("--dns-vip %q requested, but standalone `k3sm node` binds no cluster-DNS resolver in this process (only `k3sm server`/`k3sm agent` do) — drop --dns-vip, or run `k3sm server`/`k3sm agent` for cluster DNS instead of blackholing pod lookups against a dead VIP", opts.dnsVIP)
	}
	log.Info("standalone node: no cluster-DNS resolver runs in this process; pods will NOT receive K3SM_DNS_* env and fall back to the host resolver (run `k3sm server` or `k3sm agent` for cluster DNS)")
	return nil
}

// defaultNodePodCIDR is the single-node pod /24 and the first server's
// conventional range: node index 0 of the cluster pod CIDR (100.64.0.0/24),
// which the worker allocator never hands out (workers get index 1+), and the
// same value netserve's routing-table locality defaults to. A mesh server uses
// the /24 its own --mesh-ip names (serverSelfPodCIDR) and an enrolled worker its
// assigned res.PodCIDR; there is deliberately no second IPAM source.
func defaultNodePodCIDR() string {
	cidr, err := podnet.NodeCIDR(podnet.ClusterPodCIDR, 0)
	if err != nil {
		// Unreachable with the pinned package constants; returning "" makes the
		// adapter construction fail fast rather than inventing a literal here.
		return ""
	}
	return cidr.String()
}

// loopbackNodeIP is the --node-ip default. On the runtimed datapath it is
// rewritten to a globally-unicast address (see nodeInternalIP) because the
// apiserver node-proxy rejects a loopback NodeInternalIP — its isProxyableHostname
// runs net.IP.IsGlobalUnicast(), which loopback fails — with HTTP 400, breaking
// `kubectl top node` (GET /nodes/<n>/proxy/stats/summary). Off the datapath
// (`k3sm dev` rootless) it stays 127.0.0.1 and node-proxy answers 400; logs and
// exec still work (see proxyableNodeIP).
const loopbackNodeIP = "127.0.0.1"

// isLoopbackDefault reports whether nodeIP is the shipped --node-ip default, i.e.
// the operator did not choose an address. It is the ONE value predicate its call
// sites share (serverprovision.go's mesh rewrite, meshNodeIP, and node.go's advertise
// derivation, which the LB/ingress config reaches through advertisedNodeIP) — a
// flag.Visit-style "was it set?" predicate would diverge from it the moment a
// caller passes 127.0.0.1 explicitly, and a bare "127.0.0.1" literal (which one
// site carried) diverges from the const the moment the default moves.
//
// The predicate is shared; the DECISIONS keyed on it are NOT. A mesh server
// rewrites the loopback default to --mesh-ip; a datapath node derives the pod
// /24's mesh-egress .1. They must stay separate, and the derivation must run
// STRICTLY AFTER the mesh rewrite (see advertisedNodeIP): applied first, a mesh
// server would advertise 100.64.0.1 while its peers know it by its mesh IP.
func isLoopbackDefault(nodeIP string) bool {
	return nodeIP == loopbackNodeIP
}

// derivedNodeAdvertiseIP returns the address DERIVED for this node (the pod /24's
// reserved mesh-egress .1), or "" when no derivation applies — because the node
// runs no datapath, because the operator chose an explicit --node-ip (or the mesh
// rewrite already replaced the loopback default with --mesh-ip), or because the
// podCIDR does not yield one.
//
// The address the node advertises, and that the podnet adapter's startup
// reconcile aliases on lo0, is decided in this order: the loopback default
// becomes --mesh-ip on a mesh server (meshNodeIP); a loopback default that is
// left becomes this derived .1 on a datapath node; anything else is the explicit
// --node-ip as given. Whatever results, checkNodeAliasAddr refuses it before the
// node starts unless it lies in the node's pod CIDR or the Service CIDR, the two
// ranges netd will alias. This function is distinct from advertisedNodeIP only
// for ensureAdvertisedNodeAlias, which pre-plumbs the DERIVED address alone ahead
// of the LB/ingress controllers and leaves an explicit or mesh address to the
// reconcile.
func derivedNodeAdvertiseIP(opts nodeOptions) string {
	if !opts.netMode.DataPath() || !isLoopbackDefault(opts.nodeIP) {
		return ""
	}
	return nodeInternalIP(opts.podCIDR)
}

// advertisedNodeIP is the address this node advertises: the derived mesh-egress
// .1 when the derivation applies, else opts.nodeIP verbatim (an explicit
// --node-ip, or the --mesh-ip the server already substituted). It is the SINGLE
// function both startNode (which stamps it on the Node object, the kubelet
// serving-cert SANs and the podnet adapter) and lbHostingConfigs (which publishes
// it as EXTERNAL-IP) call, so the two cannot disagree about what this node is.
func advertisedNodeIP(opts nodeOptions) string {
	if ip := derivedNodeAdvertiseIP(opts); ip != "" {
		return ip
	}
	return opts.nodeIP
}

// proxyableNodeIP returns the address the node REGISTERS as its NodeInternalIP —
// the one address the apiserver node-proxy dials, and the one the kubelet API
// listener binds (resolveKubeletEndpoint). It is advertisedNodeIP and nothing
// else: there is no second source, so the listener, the Node object and the
// kubelet serving certificate cannot name different addresses.
//
// On the pod network that is a globally-unicast address (the lo0-aliased pod
// range .1, or the mesh address), which passes the upstream node-proxy
// predicate (isProxyableHostname: net.IP.IsGlobalUnicast). With no pod network
// and the loopback --node-ip default it is 127.0.0.1: `kubectl logs` and `exec`
// work, and GET /api/v1/nodes/<n>/proxy/... answers HTTP 400 "address not
// allowed", because the only other candidate is a LAN address, and serving the
// kubelet API on a LAN address is what this derivation exists not to do.
//
// Reaching the port is not the same as being able to use it: the provider
// routes (logs, exec, attach, port-forward) require the apiserver's client
// certificate, verified against the cluster's client-identity CA
// (provider.KubeletEndpointAuth).
func proxyableNodeIP(opts nodeOptions) string {
	return advertisedNodeIP(opts)
}

// nodeInternalIP derives the globally-unicast address the VK node advertises as
// its NodeInternalIP from the node's pod /24: the reserved mesh-egress /32 (.1,
// podnet.MeshEgressIP). That address is RFC-6598 unicast (IsGlobalUnicast()==true
// → passes the apiserver node-proxy's isProxyableHostname), deterministic across
// restarts, never handed to a pod, and reachable on the same Mac once aliased on
// lo0 (the podnet adapter's ReconcileStartup plumbs that alias). It is DECOUPLED
// from the apiserver bind/advertise-address (executor.Config.NodeIP stays
// loopback, so the in-pod kubernetes endpoint is unaffected). Returns "" on a bad
// podCIDR so the caller keeps the loopback default rather than inventing an
// address.
func nodeInternalIP(podCIDR string) string {
	prefix, err := netip.ParsePrefix(podCIDR)
	if err != nil {
		return ""
	}
	ip, err := podnet.MeshEgressIP(prefix)
	if err != nil {
		return ""
	}
	return ip.String()
}

// nodePodRange is the pod range this node publishes on its Node object: the
// /24 its podnet adapter allocates pod /32s from (opts.podCIDR, the one IPAM
// source), cross-checked against the node's mesh address. It publishes nothing
// when the node allocates no pod addresses (hostprocess, --network none), where
// pods share the node's address and no range describes them.
func nodePodRange(opts nodeOptions, allocates bool, log *slog.Logger) provider.NodePodRange {
	if !allocates {
		return provider.NodePodRange{}
	}
	meshIP := opts.meshIP
	if meshIP == "" {
		meshIP = nodeInternalIP(opts.podCIDR)
	}
	return provider.NewNodePodRange(opts.podCIDR, meshIP, log)
}

// errRuntimedPosture is the NAMED refuse-to-start error of the default runtime:
// the runtimed runtime's pod network needs root or the
// netd helper, and neither is present. k3sm never silently degrades to
// hostprocess — the operator either installs the posture or opts out.
var errRuntimedPosture = errors.New("runtimed runtime posture missing")

// probeNetdHelper is the runtimed-preflight probe seam (the same reachability
// probe `--network auto` uses: a bounded dial of the netd helper socket when
// the helper backend is selected; a no-op for direct/root). A package var so
// the preflight is unit-tested with a fake.
var probeNetdHelper = func(ctx context.Context, mode hostnet.Mode) error { return mode.Probe(ctx) }

// runtimePreflight fail-fasts BEFORE the node registers when the selected
// runtime is runtimed but the posture its pod network needs is absent — an
// unprivileged process with no reachable netd helper. It NEVER auto-degrades:
// the named error tells the operator to run `sudo k3sm install` or pass
// `--runtime hostprocess` (the explicit rootless-dev opt-out). hostprocess
// bypasses it entirely; `--network none` (an explicit control-plane-only/CI
// backend) needs no helper — the runtimed runtime then runs without a per-pod
// datapath (podIP ≈ nodeIP).
func runtimePreflight(ctx context.Context, opts nodeOptions) error {
	if resolveRuntime(opts.runtime) != runtimeRuntimed {
		return nil
	}
	if !opts.netMode.DataPath() {
		return nil
	}
	if err := probeNetdHelper(ctx, opts.netMode); err != nil {
		return fmt.Errorf("%w: %v — run 'sudo k3sm install' (the one-time privileged step that lays down the io.k3sm.netd helper), or pass --runtime hostprocess for an explicit rootless dev node", errRuntimedPosture, err)
	}
	return nil
}

// nodeAPIRequestTimeout bounds every apiserver round-trip the node's client
// makes (rest.Config.Timeout → the http.Client the clientset dials with).
// Without it a stalled request — a half-open socket to the loopback apiserver, a
// TLS handshake against a listener that accepted but never answered — blocks its
// caller forever with nothing logged, because clientcmd.BuildConfigFromFlags
// leaves Timeout at its zero value ("no timeout").
//
// Picked against three real numbers:
//   - a healthy registration round-trip against the loopback apiserver takes
//     MILLISECONDS to low seconds, so 90s is orders of magnitude of headroom —
//     a slow-but-healthy start (cold page-in, a busy machine, a control plane
//     still settling) cannot trip it, which matters because a too-tight bound
//     would turn a healthy start into a failure and be worse than the hang;
//   - the apiserver's own --request-timeout default is 60s, so any non-watch
//     request the server is legitimately still serving is ended by the SERVER
//     first (a legible 504) — 90s never pre-empts it;
//   - the sibling nodeStartupTimeout is 5m, so a wedged round-trip surfaces at
//     90s with room to spare inside the startup bound rather than silently
//     consuming it.
//
// Accepted cost: rest.Config.Timeout applies to watches too, so the node's
// informers re-establish their watch every 90s instead of the reflector's
// 5–10m. That is a cheap re-watch from the last resourceVersion (no relist) on
// a loopback apiserver watching one node's pods.
const nodeAPIRequestTimeout = 90 * time.Second

// nodeRESTConfig loads the node's kubeconfig through agentRESTConfig and applies
// nodeAPIRequestTimeout and the kubelet's client-side request budget. It exists as a named seam so the
// values on the config the node's clientset is built from are unit-testable —
// startNode itself needs a live apiserver.
//
// The budget is QPS 50 / Burst 100, the upstream kubelet's kubeAPIQPS and
// kubeAPIBurst defaults, which is the fidelity target: the node
// stands in for a kubelet and should pace itself like one. BuildConfigFromFlags
// leaves both fields at zero, which client-go turns into 5/10 — one bucket the
// node's status writes, informers, leases, events, and volume reads all share,
// so three pod creates drain the burst and throttle everything behind them.
//
// The budget is deliberately UNIFORM across the embedded-server node and a
// standalone worker: upstream single-node control planes run a stock kubelet
// with the stock budget, the loopback path the embedded node dials (see
// nodeAPIRequestTimeout) makes a burst cheap locally, and kine's WAL absorbs
// the writes, so a smaller embedded-only budget would buy nothing but a second
// code path.
func nodeRESTConfig(kubeconfig string) (*rest.Config, error) {
	cfg, err := agentRESTConfig(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	applyNodeClientBudget(cfg)
	return cfg, nil
}

// applyNodeClientBudget sets nodeAPIRequestTimeout and the kubelet's QPS/Burst on
// cfg. It is the one place those values live, shared by the kubeconfig-loaded
// client (nodeRESTConfig) and the server node's in-memory one
// (serverNodeRESTConfig), so the two paths cannot pace themselves differently.
func applyNodeClientBudget(cfg *rest.Config) {
	cfg.Timeout = nodeAPIRequestTimeout
	cfg.QPS = 50
	cfg.Burst = 100
}

// errNodeClientAmbiguous / errNodeClientMissing are nodeClientConfig's refusals.
// Both-set is an error rather than a precedence rule: a caller that sets both has
// two identities in mind, and silently picking one is how a node ends up running
// as the wrong one.
var (
	errNodeClientAmbiguous = errors.New("node client: both an in-memory client config and a kubeconfig path are set; exactly one must be")
	errNodeClientMissing   = errors.New("node client: neither an in-memory client config nor a kubeconfig path is set")
)

// nodeClientConfig is the ONLY place startNode gets its client config from.
// opts.restConfig (the server's in-memory system:node identity) is used as given,
// and the kubeconfig path is then never opened; opts.kubeconfig (agent, `k3sm
// node`) is loaded through nodeRESTConfig. Exactly one must be set.
func nodeClientConfig(opts nodeOptions) (*rest.Config, error) {
	switch {
	case opts.restConfig != nil && opts.kubeconfig != "":
		return nil, errNodeClientAmbiguous
	case opts.restConfig != nil:
		return opts.restConfig, nil
	case opts.kubeconfig != "":
		return nodeRESTConfig(opts.kubeconfig)
	default:
		return nil, errNodeClientMissing
	}
}

// startNode builds the client, selects the runtime, registers the VK node, and
// blocks until ctx ends or the node exits. The server calls it directly with an
// in-memory system:node client config (nodeOptions.restConfig); the agent and
// `k3sm node` pass a kubeconfig path. nodeClientConfig chooses between the two.
func startNode(ctx context.Context, opts nodeOptions) error {
	// Posture guard: refuse to start (named error, actionable message) when
	// the default runtimed runtime's posture is missing — BEFORE anything
	// registers against the cluster. Never a silent hostprocess fallback.
	if err := runtimePreflight(ctx, opts); err != nil {
		return err
	}

	// The container-log posture, checked before this node registers anything: an
	// invalid rotation policy is a typo the operator should hear about now, and a
	// missing or unwritable log directory means every pod on this node would run
	// with nowhere to write its output and `kubectl logs` would answer "no log
	// file" forever. Both are refusals rather than degradations, and the second
	// names the command that fixes it.
	if err := opts.logs.validate(); err != nil {
		return err
	}
	if err := opts.logs.ensureWritable(); err != nil {
		return err
	}

	// Advertise a globally-unicast NodeInternalIP on the runtimed datapath so the
	// apiserver node-proxy accepts /nodes/<n>/proxy/stats/summary (kubectl top
	// node): a loopback InternalIP fails isProxyableHostname (IsGlobalUnicast) →
	// HTTP 400. Derive the node's reserved mesh-egress .1 (never a pod IP); the
	// podnet adapter's startup reconcile aliases it on lo0 so the same-host proxy
	// dial reaches the :10250 listener. This mutates only the by-value node opts —
	// executor.Config.NodeIP (the apiserver bind) stays loopback, so the in-pod
	// kubernetes endpoint is unaffected — and flows to the node's advertised
	// address, its kubelet serving-cert SANs, and the adapter's node alias. An
	// explicit --node-ip (e.g. --mesh-ip, already globally-unicast) is honored.
	opts.nodeIP = advertisedNodeIP(opts)

	restCfg, err := nodeClientConfig(opts)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return fmt.Errorf("build client: %w", err)
	}
	// The node-status update and the Lease renewal get a client of their own:
	// a short request bound, its own connection and an HTTP/2 health check, so
	// a connection that went half-open on a Wi-Fi roam is detected and redialled
	// inside the node-monitor grace period. See heartbeatRESTConfig.
	heartbeatCS, err := nodeHeartbeatClient(opts, restCfg)
	if err != nil {
		return err
	}

	// Event sink for node-emitted pod lifecycle Events (Pulled/Created/Started/
	// Killing) so `kubectl describe pod` shows them. The broadcaster starts a
	// goroutine that drains to the apiserver Events API; defer its Shutdown to node
	// teardown so it does not leak.
	eventBroadcaster := record.NewBroadcaster()
	eventBroadcaster.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: cs.CoreV1().Events("")})
	defer timedTeardownStep(slog.Default(), "event-broadcaster", eventBroadcaster.Shutdown)
	// One spacer per node: the providers and Virtual Kubelet's pod controller
	// record through it, so both Event streams share one clock.
	spacer := provider.NewEventSpacer(eventBroadcaster.NewRecorder(scheme.Scheme, corev1.EventSource{Component: "k3sm", Host: opts.nodeName}))
	recorder, _ := nodeEventRecorders(spacer, nil)

	// Cluster image mirrors (the peer ingest registries this node may fall back
	// to). Started HERE, off the node's own client, so every bring-up that has an
	// apiserver gets it from one place — and BEFORE the provider, because the
	// provider construction is what threads the source into runtimed's puller.
	//
	// Start does not block on the informer's first sync: a node must not wait on
	// an apiserver round trip to learn about mirrors it may never need, and until
	// the cache is warm the source answers "no candidates", which is exactly the
	// single-node behavior. It cannot fail bring-up — see clustermirror's doc.
	mirrors := clustermirror.New(clustermirror.Config{
		NodeName: opts.nodeName,
		Client:   cs,
		Logger:   slog.Default(),
	})
	mirrors.Start(ctx)
	opts.imageMirrors = mirrors

	if opts.interconnectMetrics == nil {
		opts.interconnectMetrics = interconnect.NewMetrics()
	}

	prov, netAdapter, runtimeLabel, caps, err := buildProvider(ctx, opts, cs, recorder)
	if err != nil {
		return err
	}

	// Startup reconcile — MUST run here, in-process, before the node serves.
	// The embedded runtimed runtime is driven by direct RPC (provider.NewRuntimed),
	// never runtime.Server.Serve, so runtimed's own once-before-serve reconcile never
	// fires on this path. Run the adapter's reconcile directly: it sweeps stale lo0
	// aliases a prior `launchctl kickstart -k` left behind AND plumbs the node's own
	// mesh-egress /32 on lo0 so the apiserver node-proxy dial to NodeInternalIP:10250
	// (kubectl top node / logs / exec) reaches the :10250 listener. Fail closed,
	// matching runtimed's sticky-once contract. nil for hostprocess / --network none.
	//
	// Its SIBLING — the startup POD reap, stranded on this path for the same reason —
	// is not here: it lives inside provider.NewRuntimed (called from buildProvider
	// above), so it cannot be omitted by a caller and runs before any CreatePod is
	// served. It DEGRADES rather than failing closed; see the comment at that call.
	// NewRuntimed re-attaches the pods that survived a daemon restart before that
	// reap, re-reserving each one's address on this adapter, so the sweep below
	// keeps those pods' aliases (it keeps every address the network has bound).
	if netAdapter != nil {
		if err := netAdapter.ReconcileStartup(ctx); err != nil {
			return fmt.Errorf("pod network startup reconcile: %w", err)
		}
	}

	// Serve runtimed's gRPC control socket off the SAME in-process runtime this
	// node drives, so `k3sm image ls|df|prune|load|import` — clients of runtimed's
	// Images service — work on a stock install, where no standalone k3sm-runtimed
	// daemon exists and nothing was serving that socket.
	//
	// AFTER the reconcile above, and that ordering is load-bearing in one
	// direction only: runtime.Server.Serve re-enters the same reconcile through
	// Runtime.reconcileNetworkStartup, and the adapter's own exactly-once makes
	// that second call replay this call's verdict instead of running a second full
	// stale-alias sweep over a node whose pods are by then live. See
	// PodNetAdapter.ReconcileStartup for why a second pass would be destructive.
	// Serve's other two startup legs are already once-guarded upstream: the pod
	// reap ran inside NewRuntimed (runtimed's sticky once), and the image GC is
	// started by Serve because nothing else on this path ever starts it.
	//
	// Never fatal, and torn down before this function returns — the deferred stop
	// closes the listener (unlinking the socket) ahead of the event broadcaster's
	// shutdown deferred above it.
	stopControlSocket := startRuntimedControlSocket(ctx, prov, opts.podRoot, slog.Default())
	defer stopControlSocket()

	// Stop the embedded runtime when this node exits — the same graceful stop the
	// STANDALONE k3sm-runtimed daemon runs once its Serve returns (runtimed
	// cmd/k3sm-runtimed). This node drives its runtime by direct RPC
	// (provider.NewRuntimed) and never through runtime.Server.Serve, so nothing on
	// this path called Close at all, and the runtime's supervision outlived the
	// node it served.
	//
	// It stops NO pod, and that is the runtime's own contract rather than an
	// omission here: Close cancels supervision and deliberately leaves the pod
	// processes running, native pods' and vm pods' k3sm-vmhost helpers alike, so
	// they survive a daemon restart and the next start re-attaches them (or its
	// startup reap reconciles them) the way a kubelet restart stops no container
	// (runtimed pkg/runtime/close.go). Pods stop on a deletion, and at `k3sm
	// stop` and `k3sm uninstall`, whose teardown runs once this daemon is gone
	// (pkg/install teardownWorkloads).
	//
	// ORDERING, and it is why this defer is registered AFTER the control
	// socket's: defers are LIFO, so this one runs FIRST. It is a STAGE of a fixed
	// budget: every teardown a k3sm daemon runs happens inside the plist's single
	// ExitTimeOut, which pkg/install derives from this close's own bound plus the
	// socket, the control-plane stop and the mesh teardown. A blown ExitTimeOut is
	// answered with SIGKILL of the daemon, which on the server orphans kine and the
	// apiserver mid-stop, so the budget that covers it is derived rather than
	// guessed.
	//
	// The closure is idempotent, so this defer and awaitNodeExit's call below
	// (which is what runs it on the two normal exit paths) cannot double-stop; the
	// defer is what covers the paths that return before the node is ever ready.
	// The eviction loop acts THROUGH the runtime (it tears pods down), so it is
	// stopped, and waited for, before the runtime closes, on every exit path:
	// the ctx path, the run-loop-error path, and the early returns. It is
	// created here so the closure below can name it; it starts gated and only
	// runs once the node is Ready (open, below).
	eviction := newGatedLoop(ctx)
	closeRuntime := stopEmbeddedRuntime(prov, slog.Default())
	flushBudgetHistory := stopBudgetHistory(prov, slog.Default())
	stopRuntime := func() {
		eviction.stop(provider.EvictionStopTimeout)
		// After the eviction loop, so its last count is in the final flush.
		flushBudgetHistory()
		closeRuntime()
	}
	// nodeExited closes once BOTH of this node's loops have returned — the Virtual
	// Kubelet run loop and the node-status loop, which are what is still writing to
	// the apiserver when a signal arrives. It is declared HERE, ahead of the
	// teardown wiring below, and assigned where those loops start; a path that
	// returns before they ever do leaves it nil, which the wrapper reads as "nothing
	// to drain". Both the write and the read happen on startNode's own goroutine.
	var nodeExited <-chan struct{}
	// The close above is the same closure, deferred in the same place, run by
	// awaitNodeExit on the same two paths. The wrapper
	// only prefixes it with opts.onExitBegin, so a caller with its own teardown
	// (`k3sm server`, whose control-plane stop is the other long stage of a stopping
	// daemon) gets that stage started while the runtime closes and overlaps
	// the two instead of paying their sum inside one ExitTimeOut — but not before
	// this node's loops have drained (or nodeDrainGrace has passed), so the
	// apiserver does not go away under a run loop still publishing status. nil on
	// every other bring-up, where this returns stopRuntime unchanged. See
	// exitoverlap.go.
	stopRuntime = teardownWithConcurrentExit(opts.onExitBegin, func() <-chan struct{} { return nodeExited }, nodeDrainGrace, stopRuntime)
	defer stopRuntime()

	// Where the kubelet API listens and what the node registers as its InternalIP:
	// one derivation, one value (resolveKubeletEndpoint). Resolved HERE, after the
	// startup reconcile above has aliased the node's address on lo0 and with the
	// runtime's teardown already deferred, so a refusal stops the node cleanly.
	ep, err := resolveKubeletEndpoint(opts)
	if err != nil {
		return err
	}
	opts.listen = ep.listen
	internalIP := ep.internalIP

	// The kubelet HTTP API's TLS + auth posture. Both halves are built together and
	// handed to the adapter together, because serving the provider routes
	// (logs/exec/attach/port-forward) without either one is a wide-open endpoint; the
	// adapter refuses a NodeConfig that carries only one of them.
	var servingTLS *tls.Config
	var authorizeKubelet func(http.Handler) http.Handler
	var tokenRoutes []string
	var ownRoutes []vkadapter.Route
	if opts.serveTLS {
		certAuth, aerr := provider.NewKubeletEndpointAuth(opts.kubeletClientCAPEM, slog.Default())
		if aerr != nil {
			return fmt.Errorf("kubelet endpoint auth: %w", aerr)
		}
		// Delegated bearer-token admission on the read-only metrics routes only
		// (metrics-server's scrape): TokenReview + SubjectAccessReview through the
		// node's own system:node client, which the Node authorizer already lets
		// create both reviews. Every other route still admits the apiserver's
		// client certificate and nothing else.
		delegated, derr := provider.NewDelegatedAuth(opts.nodeName, cs.AuthenticationV1().TokenReviews(), cs.AuthorizationV1().SubjectAccessReviews())
		if derr != nil {
			return fmt.Errorf("kubelet endpoint delegated auth: %w", derr)
		}
		auth, aerr := certAuth.WithDelegatedAuth(delegated)
		if aerr != nil {
			return fmt.Errorf("kubelet endpoint auth: %w", aerr)
		}
		auth, ownRoutes, aerr = addNodeRoutes(auth, extraNodeRoutes, prov)
		if aerr != nil {
			return fmt.Errorf("kubelet endpoint auth: %w", aerr)
		}
		tokenRoutes = auth.TokenRoutes()
		servingTLS, err = kubeletServingTLS(auth, opts.kubeletServingCertPEM, opts.kubeletServingKeyPEM, opts.nodeName, opts.nodeIP, internalIP)
		if err != nil {
			return fmt.Errorf("kubelet serving tls: %w", err)
		}
		offerHTTP2(servingTLS, ownRoutes)
		authorizeKubelet = auth.Handler
	}

	// Build the VK node through the adapter: it encapsulates the kubelet HTTP API
	// wiring (logs/exec only serve when BOTH a TLS config and a handler are set, so
	// the apiserver→node proxy reaches /containerLogs) and the
	// nil-NodeProvider → NaiveNodeProvider (auto-Ready + lease heartbeat) path.
	// nodeStatus is assigned by the NodeProvider callback below, which VK invokes
	// SYNCHRONOUSLY inside NewNode — so it is set before NewNode returns and the
	// status loop can be started right after, with no handshake.
	var nodeStatus *provider.NodeStatusProvider
	// The sleep reporter holds this Mac's PreventSystemSleep assertion while the
	// node runs and reports sleep and wake as the Sleeping condition and Events,
	// so a NotReady during sleep has a reason on the Node.
	sleepReporter, err := provider.NewSleepReporter(provider.SleepReporterConfig{
		NodeName: opts.nodeName,
		Recorder: recorder,
		Log:      slog.Default(),
	})
	if err != nil {
		return fmt.Errorf("sleep reporter: %w", err)
	}
	// The by-name Secret/ConfigMap reader behind the node's Virtual Kubelet
	// listers: the provider's own pod-reference manager when it has one (the
	// runtimed provider), else none, and such a read then fails loudly.
	var objects vkadapter.ObjectGetter
	if s, ok := prov.(provider.ObjectSource); ok {
		objects = s.Objects()
	}
	// The pod range this node publishes as spec.podCIDR(s): stamped on the Node a
	// fresh registration creates, and patched once after Ready onto an existing
	// Node that carries none.
	podRange := nodePodRange(opts, netAdapter != nil, slog.Default())
	n, err := vkadapter.NewNode(opts.nodeName, vkadapter.NodeConfig{
		Client:           cs,
		HeartbeatClient:  heartbeatCS, // nil on the server's in-process node: cs carries the heartbeat there
		Log:              slog.Default(),
		Provider:         prov,
		HTTPListenAddr:   opts.listen,
		NumWorkers:       4,
		TLSConfig:        servingTLS,       // nil = plain HTTP (dev path); set = kubelet-serving TLS, every presented client cert verified
		AuthorizeHandler: authorizeKubelet, // nil iff TLSConfig is nil — the adapter enforces the pairing
		TokenRoutes:      tokenRoutes,      // the read-only metrics routes the bearer path is confined to; nil with TLSConfig
		ConfigureNode: func(nd *corev1.Node) {
			configureNode(nd, opts.nodeName, internalIP, opts.listen, caps)
			podRange.Stamp(nd)
		},
		// The kubelet's own /containerLogs surface, on a subtree pattern that
		// beats Virtual Kubelet's "/" catch-all. VK's logs route flattens
		// tailLines and limitBytes into ints, which cannot express `--tail=0` or
		// distinguish it from "no tail at all"; this handler decodes
		// v1.PodLogOptions the way a kubelet does and reads the file with the
		// pointer intact. Empty when the runtime keeps no CRI log tree (the
		// hostprocess node), in which case VK's route stands. The interconnect
		// metrics ride the same authenticated endpoint at
		// interconnect.MetricsPath.
		ExtraRoutes: slices.Concat(containerLogRoutes(prov), interconnectRoutes(opts.interconnectMetrics), ownRoutes),
		Objects:     objects,
		// Virtual Kubelet's own pod Events share the providers' spacer.
		WrapPodEvents: func(vk record.EventRecorder) record.EventRecorder {
			_, vkRec := nodeEventRecorders(spacer, vk)
			return vkRec
		},
		// Replace VK's auto-Ready naive node provider with the real one: it samples
		// this Mac for memory/disk/PID pressure and debounces the runtime's health
		// into Ready. It receives the node AFTER configureNode stamped it, and
		// republishes that exact object every interval with only the conditions
		// changed — VK assigns the published Status wholesale, so anything not
		// carried through would be erased from the registered node.
		NodeProvider: func(nd *corev1.Node) (vkadapter.NodeProvider, error) {
			nsp, nerr := provider.NewNodeStatusProvider(provider.NodeStatusConfig{
				Node:           nd,
				DataRoot:       opts.podRoot,
				RuntimeHealthy: runtimeHealthProbe(prov),
				Images:         nodeImageInventory(prov),
				PodProcesses:   nodePodProcessCounter(prov),
				Sleep:          sleepReporter,
				Log:            slog.Default(),
			})
			if nerr != nil {
				return nil, nerr
			}
			nodeStatus = nsp
			return nsp, nil
		},
	})
	if err != nil {
		return fmt.Errorf("new node: %w", err)
	}

	// This node's svclb hoster. Started BEFORE the Virtual Kubelet run loop and
	// the status loop: its synchronous reset of the node's bound report then
	// lands ahead of this process's first Ready, so a report a previous process
	// left on the Node never vouches for listeners this one has not opened.
	// Stopped (listeners drained) on every return path.
	stopLBHoster := startLBHoster(ctx, opts, cs, slog.Default())
	defer timedTeardownStep(slog.Default(), "svclb-hoster", stopLBHoster)

	errc := make(chan error, 1)
	// Every loop reports its return through nodeLoops, which is what closes the
	// nodeExited signal declared above: the exit hook waits on it (bounded) so a
	// caller's teardown — `k3sm server` stopping its control plane — does not take
	// the apiserver away while this node is still writing to it.
	var nodeLoops sync.WaitGroup
	nodeLoops.Add(3)
	go func() { defer nodeLoops.Done(); errc <- n.Run(ctx) }()
	// The status loop's first publication is what marks the node Ready (supplying a
	// node provider disables VK's own ready callback), so it must run for the whole
	// life of the node, not only after startup succeeds. Its first UpdateStatus
	// blocks until VK registers the notify callback, so starting it here is safe.
	go func() { defer nodeLoops.Done(); _ = nodeStatus.Run(ctx) }()
	// The sleep assertion is held for the life of the node and released when
	// ctx ends: on leave and on stop alike.
	go func() { defer nodeLoops.Done(); _ = sleepReporter.Run(ctx) }()
	// The node-pressure eviction manager is counted in nodeLoops from here, but
	// held until the node is Ready (eviction.open, below): only then has Virtual
	// Kubelet's pod informer synced, so the provider's pod set is the cluster's.
	// Counting it now rather than adding it later keeps the WaitGroup's Add ahead
	// of every Wait.
	eviction.start(&nodeLoops, func(ctx context.Context) {
		runEvictionManager(ctx, prov, provider.EvictionConfig{
			Status:   nodeStatus,
			Recorder: recorder,
			NodeName: opts.nodeName,
			Log:      slog.Default(),
		})
	})
	loopsDone := make(chan struct{})
	go func() { nodeLoops.Wait(); close(loopsDone) }()
	nodeExited = loopsDone

	// The heartbeat watchdog: it reports, in this daemon's log, a node whose
	// status posts or Lease renewals have stopped landing, whatever the reason.
	// It runs from here, with its own stop, so every return path ends it.
	watchCtx, stopWatch := context.WithCancel(ctx)
	watchDone := make(chan struct{})
	hbWatch := &heartbeatWatch{node: opts.nodeName, started: time.Now(), log: slog.Default()}
	go func() { defer close(watchDone); hbWatch.run(watchCtx, n.Heartbeat) }()
	defer timedTeardownStep(slog.Default(), "heartbeat-watch", func() { stopWatch(); <-watchDone })

	// The budget record `k3sm status` reports, rewritten from the status
	// provider's latest sample. Like the watchdog it has its own stop, so every
	// return path ends it.
	if opts.statusDir != "" && nodeStatus != nil {
		budgetCtx, stopBudget := context.WithCancel(ctx)
		budgetDone := make(chan struct{})
		go func() {
			defer close(budgetDone)
			runBudgetRecorder(budgetCtx, nodeStatus, opts.statusDir, status.BudgetRecordInterval, slog.Default())
		}()
		defer timedTeardownStep(slog.Default(), "budget-record", func() { stopBudget(); <-budgetDone })
	}

	if err := awaitNodeReady(ctx, n.Ready(), errc, nodeStartupTimeout, opts.nodeName, opts.listen); err != nil {
		return err
	}
	// A Node registered before it carried a pod range (an earlier release, or a
	// Node that survived a restart) gets it here, once: Virtual Kubelet's
	// registration of an existing Node writes status only. A failure is logged
	// and not retried; the next start tries again.
	if err := podRange.Publish(ctx, cs.CoreV1().Nodes(), opts.nodeName); err != nil {
		slog.Default().Warn("could not publish this node's pod range as spec.podCIDR; the next start retries", "node", opts.nodeName, "err", err)
	}
	// Container-log rotation and garbage collection start HERE, after the node is
	// ready — which is after Virtual Kubelet's pod informer has synced, so the
	// provider's view of this node's pods is the cluster's. Starting the GC any
	// earlier would let it read an empty pod set as "every pod is gone" and delete
	// the whole log tree on every restart.
	startContainerLogMaintenance(ctx, prov)
	// The eviction manager starts at the same point and for the same reason as
	// the log GC: it acts on the provider's pod set, which is not the cluster's
	// until the node is ready.
	eviction.open()
	// The interconnect reporter and desired handler start once the Node exists,
	// because both act on this node's own Node annotations. They are stopped
	// before the runtime closes (defers are LIFO).
	stopInterconnect := startInterconnectNode(ctx, opts, cs, restCfg, recorder, opts.interconnectMetrics, slog.Default())
	defer timedTeardownStep(slog.Default(), "node-interconnect", stopInterconnect)
	// The managed update watcher acts on this node's own Node annotations too,
	// so it starts at the same point, after the provider registered; its Done
	// also waits for the runtime-health probe.
	stopUpdate := startNodeUpdate(ctx, opts, cs, runtimeHealthProbe(prov), slog.Default())
	defer timedTeardownStep(slog.Default(), "node-update-watcher", stopUpdate)
	// A control plane whose last install minted a new admin token tells the
	// update controller so through its Node, at the same point and for the
	// same reason: the controller reads it only from a node that is Ready.
	stopRotationReport := startAdminTokenRotationReport(ctx, opts, cs, slog.Default())
	defer timedTeardownStep(slog.Default(), "admin-token-rotation-report", stopRotationReport)
	// The budget publisher writes this node's own Node annotation too, and reads
	// the relayed policy from it, so it starts at the same point.
	stopBudgetPublisher := startBudgetPublisher(ctx, opts, cs, nodeStatus, slog.Default())
	defer timedTeardownStep(slog.Default(), "budget-publisher", stopBudgetPublisher)
	slog.Default().Info(fmt.Sprintf("k3sm node %q ready (runtime=%s listen=%s pod-root=%s pod-logs-dir=%s)", opts.nodeName, runtimeLabel, opts.listen, opts.podRoot, opts.logs.dir))

	return awaitNodeExit(ctx, errc, stopRuntime)
}

// awaitNodeExit blocks until the node's context ends or its Virtual Kubelet run
// loop returns, and stops the embedded runtime on BOTH of those paths before it
// returns — the ctx path is a `launchctl bootout`/SIGTERM, the errc path is the
// run loop failing under a node that is otherwise still up, and a vm guest
// orphaned by the second is exactly as stranded as one orphaned by the first.
//
// It is a named seam for the reason nodeRESTConfig is one: startNode itself needs
// a live apiserver, so the two-exit-path property is only assertable in a unit
// test if the wait is a function. stopRuntime is idempotent, so startNode may
// (and does) also defer it for the paths that return before this is reached.
func awaitNodeExit(ctx context.Context, errc <-chan error, stopRuntime func()) error {
	defer stopRuntime()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return err
	}
}

// embeddedRuntimeCloser is the narrow shutdown seam node teardown needs from the
// in-process runtime the provider drives. It is declared HERE, at the consumer,
// for the same reason runtimeHealthReporter is — and as an INTERFACE rather than
// the concrete *runtimed.Runtime that controlSocketSource hands back, because the
// concrete type drives real pod processes and cannot stand in a unit test.
type embeddedRuntimeCloser interface {
	// Close stops the supervision the runtime owns, leaving every pod process
	// running, vm host helpers included. It derives its own bound
	// internally (a caller must NOT nest it in a timeout off the node's already
	// cancelled context) and is idempotent.
	Close() error
}

// embeddedRuntime returns the in-process runtimed runtime prov drives, as the
// narrow Close seam — or nil when it drives none, which is the HostProcess
// runtime: it owns no runtimed runtime, so there is nothing to close.
func embeddedRuntime(prov vkadapter.Provider) embeddedRuntimeCloser {
	// A provider exposing the seam DIRECTLY wins. No production provider does —
	// they hand the concrete runtime back through ServableRuntime — so this branch
	// is exactly how a test double stands in for a runtime a unit test cannot boot.
	if c, ok := prov.(embeddedRuntimeCloser); ok {
		return c
	}
	if rt := servableRuntime(prov); rt != nil {
		return rt
	}
	return nil
}

// stopEmbeddedRuntime returns the teardown closure that stops the runtime prov
// drives. The closure is never nil, so `defer stop()` is unconditional, and it is
// idempotent, so the node may both defer it and call it on its exit path.
//
// It takes NO context, deliberately. Close derives its own bound (the runtime's
// close grace) from the wall clock; threading the node's context in would hand
// it a context that is already cancelled on the commonest shutdown path
// (SIGTERM), and the wait for supervision to stop would end before it began.
func stopEmbeddedRuntime(prov vkadapter.Provider, log *slog.Logger) func() {
	rt := embeddedRuntime(prov)
	if rt == nil {
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			start := time.Now()
			err := rt.Close()
			if err != nil {
				// Never fatal: the process is exiting either way, and the pods it
				// supervised are re-attached or reaped at the next start.
				log.Warn("the embedded runtime did not stop its pod supervision cleanly at node exit",
					"elapsed", time.Since(start), "err", err)
				return
			}
			log.Info("stopped the embedded runtime at node exit (pod processes and vm helpers left running for the next start)",
				"elapsed", time.Since(start))
		})
	}
}

// budgetHistoryStopper is the node-exit seam that flushes and stops the
// provider's budget history writer, waiting a bounded time (the provider owns
// the bound). Declared at this consumer, like embeddedRuntimeCloser.
type budgetHistoryStopper interface {
	StopBudgetHistory() bool
}

// stopBudgetHistory returns the idempotent teardown closure that flushes and
// stops prov's budget history writer, so a node exiting right after its
// context ends (a `launchctl kickstart -k`) still persists its last counts. A
// provider without the seam gets a no-op.
func stopBudgetHistory(prov vkadapter.Provider, log *slog.Logger) func() {
	s, ok := prov.(budgetHistoryStopper)
	if !ok {
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if !s.StopBudgetHistory() {
				log.Warn("the budget history did not finish its final flush before node exit; its latest counts may be lost")
			}
		})
	}
}

// runtimeHealthReporter is the optional provider capability the node-status loop
// reads for the Ready condition. It is declared at this consumer so the node
// command depends on the one method it needs, not on a concrete provider type.
type runtimeHealthReporter interface {
	RuntimeHealthy(ctx context.Context) bool
}

// runtimeHealthProbe returns prov's runtime-health probe, or nil when prov
// exposes none. A nil result tells the status provider that Ready must never be
// contradicted — the host-process runtime has no health surface, and a node
// must not be marked NotReady on a question its runtime cannot answer.
func runtimeHealthProbe(prov vkadapter.Provider) func(context.Context) bool {
	h, ok := prov.(runtimeHealthReporter)
	if !ok {
		return nil
	}
	return h.RuntimeHealthy
}

// imageInventorySource is the optional provider capability the node-status loop
// reads for Node.status.images, declared at this consumer like
// runtimeHealthReporter.
type imageInventorySource interface {
	ImageInventory() (provider.ImageInventory, bool)
}

// nodeImageInventory returns prov's image inventory, or nil when its runtime
// keeps no image store; a nil inventory publishes no images.
func nodeImageInventory(prov vkadapter.Provider) provider.ImageInventory {
	s, ok := prov.(imageInventorySource)
	if !ok {
		return nil
	}
	inv, ok := s.ImageInventory()
	if !ok {
		return nil
	}
	return inv
}

// podProcessCounterSource is the optional provider capability the node-status
// loop reads for PIDPressure's per-uid leg, declared at this consumer like
// imageInventorySource.
type podProcessCounterSource interface {
	PodProcessCounter() (provider.PodProcessCounter, bool)
}

// nodePodProcessCounter returns prov's pod process counter, or nil when its
// runtime keeps no process ledger; a nil counter leaves PIDPressure with the
// systemwide leg only.
func nodePodProcessCounter(prov vkadapter.Provider) provider.PodProcessCounter {
	s, ok := prov.(podProcessCounterSource)
	if !ok {
		return nil
	}
	c, ok := s.PodProcessCounter()
	if !ok {
		return nil
	}
	return c
}

// evictionManagerRunner is the optional provider capability that runs the
// node-pressure eviction manager. It is declared at this consumer, like
// containerLogMaintainer.
type evictionManagerRunner interface {
	RunEvictionManager(ctx context.Context, cfg provider.EvictionConfig)
}

// runEvictionManager runs prov's eviction manager until ctx ends, or returns at
// once when prov has none (the hostprocess runtime).
func runEvictionManager(ctx context.Context, prov any, cfg provider.EvictionConfig) {
	if m, ok := prov.(evictionManagerRunner); ok {
		m.RunEvictionManager(ctx, cfg)
	}
}

// nodeStartupTimeout bounds startNode's wait for the VK node to signal readiness.
//
// Picked against two measured numbers and deliberately far from both: a healthy
// bring-up on the test Macs signals Ready in SECONDS (provider construction plus
// the first Node registration), while the 2026-08-27 wedge was still sitting in
// this wait at THREE MINUTES with the VK run loop alive and no Node object ever
// created. 5m is ~2 orders of magnitude past the healthy path — a slow but
// healthy start (cold page-in, a retried apiserver dial, a busy machine) cannot
// trip it — and still turns the wedge into a bounded, reported failure instead
// of a process that blocks forever and logs nothing.
const nodeStartupTimeout = 5 * time.Minute

// errNodeStartupTimeout is returned by awaitNodeReady when the Virtual Kubelet
// node signals neither readiness nor exit before the deadline. It does NOT
// diagnose why registration failed — only that it never completed.
var errNodeStartupTimeout = errors.New("node startup timed out")

// awaitNodeReady waits for a Virtual Kubelet node to finish starting: it returns
// nil once ready closes, the wrapped run-loop error if errc fires first,
// ctx.Err() on cancellation, and errNodeStartupTimeout when neither channel
// fires within timeout.
//
// It is factored out of startNode purely so the deadline is unit-testable —
// startNode builds a real apiserver client and a real VK node, so the wait
// itself is otherwise unreachable from a unit test.
//
// nodeName and listen are carried only for the diagnostic. The timeout message
// must let an operator reading nothing but the log tell "VK never signalled
// Ready" (this error) apart from "VK returned an error" (the wrapped errc case),
// because the observed failure logged neither: the node stayed absent from
// `kubectl get node` and every pod reported Unschedulable with no further clue.
func awaitNodeReady(ctx context.Context, ready <-chan struct{}, errc <-chan error, timeout time.Duration, nodeName, listen string) error {
	t := time.NewTimer(timeout)
	defer t.Stop()

	select {
	case <-ready:
		return nil
	case err := <-errc:
		return fmt.Errorf("node exited during startup: %w", err)
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return fmt.Errorf("%w after %s: virtual-kubelet %q signalled neither ready nor exit "+
			"(its Ready channel never closed and its Run loop has not returned, so no Node object "+
			"reached the apiserver; listen=%s) — pods will report Unschedulable until a node registers",
			errNodeStartupTimeout, timeout, nodeName, listen)
	}
}

// buildProvider selects and constructs the VK provider for the requested
// runtime. runtimed is the default (defaultRuntime — the image runtime: OCI
// pull → clonefile → ad-hoc-sign → Seatbelt confine, per-pod /32 pod IPs via
// the injected podnet adapter), wrapped in the VK adapter; hostprocess is the
// explicit rootless-dev opt-out (native processes, no isolation, podIP ≈
// nodeIP — its documented shape). cs is the apiserver
// client the runtimed provider resolves volumes/env/imagePullSecrets with.
// recorder is the EventRecorder both provider paths emit pod
// lifecycle Events to: the HostProcess path emits Pulled/Created/Started/Killing,
// the runtimed path emits the BackOff crash-loop Event.
//
// It also reports the node's runtimed-advertised capabilities — the source of every k3sm.io/* capability
// node label (k3sm.io/virtualization and k3sm.io/rosetta{,-linux}).
//
// The capabilities travel as ONE provider.NodeCapabilities struct, never as adjacent
// positional bools: three same-typed bools in a signature make a transposition
// compile cleanly and mislabel the node fail-OPEN (advertising a capability it lacks),
// which is exactly the failure the fail-closed probe exists to prevent. They come from
// ONE GetRuntimeInfo RPC (provider.Capabilities) so the label set is internally
// coherent.
//
// The in-process host-process runtime has no vm backend and no Rosetta probe, so a node
// running it returns the ZERO value — correct AND fail-closed by construction (nothing
// advertised), with no per-capability false to keep in sync.
func buildProvider(ctx context.Context, opts nodeOptions, cs kubernetes.Interface, recorder record.EventRecorder) (vkadapter.Provider, *provider.PodNetAdapter, string, provider.NodeCapabilities, error) {
	switch resolveRuntime(opts.runtime) {
	case runtimeHostProcess:
		return provider.NewHostProcess(opts.nodeName, opts.podRoot, opts.nodeIP, recorder), nil, runtimeHostProcess, provider.NodeCapabilities{}, nil
	case runtimeRuntimed:
		cfg := runtimedConfig(opts, cs)
		// The runtimed path emits the Warning BackOff Event for a throttled
		// container re-exec, so `kubectl describe pod` on a crash-looping pod
		// shows the crash loop in its Events table.
		cfg.Recorder = recorder
		// The pod interconnect opt-in: the root helper's alias verbs and this
		// node's desired annotation (zero on a node without the helper).
		cfg.Interconnect = providerInterconnect(ctx, opts, cs)
		// Guest boot artifacts, ensured HERE — at daemon start, before the
		// runtime that boots from them exists — and never lazily on a pod's first
		// CreateVM. Doing it here is the whole posture: a hundred-megabyte fetch on
		// the critical path of a scheduled pod would turn a slow network into a pod
		// that times out with no useful reason, and would leave the node advertising
		// a capability it had not yet earned.
		//
		// It CANNOT fail this function. Ensure decides the degradation itself and
		// returns only a boolean (see GuestArtifactSource.Ensure): a node with an
		// unminted pin, no network, or a rotted cache still runs every native pod it
		// has, advertises VMArtifactsAvailable=false, and fails vm pods closed. Do
		// NOT "harden" this into a startup error — it is the same rule the startup
		// pod reap follows, and for the same reason.
		//
		// A worker is the exception to "before": its pair comes only from the
		// cluster store, which is the runtime's own, so NewRuntimed ensures it
		// once the runtime exists (RuntimedConfig.GuestStore) under the same
		// never-fail contract, and never from the release host.
		if opts.guestFromClusterStore {
			cfg.GuestStore = &provider.GuestArtifactSource{}
		}
		if !cfg.GuestFromClusterStore() {
			if art, ok := (provider.GuestArtifactSource{}).Ensure(ctx, cfg.Root, slog.Default()); ok {
				cfg.GuestArtifacts = &art
				if opts.onGuestArtifacts != nil {
					opts.onGuestArtifacts(art)
				}
			}
		}
		adapter, err := buildPodNetAdapter(opts)
		if err != nil {
			return nil, nil, "", provider.NodeCapabilities{}, err
		}
		if adapter != nil {
			cfg.Network = adapter
		}
		rt, err := provider.NewRuntimed(ctx, cfg)
		if err != nil {
			return nil, nil, "", provider.NodeCapabilities{}, fmt.Errorf("build runtimed provider: %w", err)
		}
		// Return the adapter so startNode can run its startup reconcile IN-PROCESS:
		// the embedded runtimed runtime is driven by direct RPC (NewRuntimed), never
		// runtime.Server.Serve, so runtimed's once-before-serve reconcileNetworkStartup
		// never fires on this path. Dropping the adapter here would strand both the
		// stale-alias sweep and the node's own lo0 alias (kubectl top node / node-proxy).
		//
		// Capabilities is probed ONCE, here at bring-up: runtimed evaluates every
		// capability probe once in its own constructor, so re-probing per reconcile
		// would report the same immutable answer. The operator consequence — a host
		// that GAINS or LOSES Rosetta needs `launchctl kickstart -k system/io.k3sm.server`
		// before the label tracks it — is documented in docs/user/vm-runtimeclass.md
		// and the loss-direction ceiling in docs/user/limitations.md.

		// Hand the runtime to a consumer that was started before this node existed
		// (the server's MLX operator — see nodeOptions.attachRuntimeInfo). It is
		// published, not re-probed: the operator reads its GPU facts off the SAME
		// in-process runtime, so there is no second connection and no second
		// observation to disagree with the capability read below.
		if opts.attachRuntimeInfo != nil {
			opts.attachRuntimeInfo(rt)
		}
		return provider.NewVKProvider(rt, opts.nodeName), adapter, runtimeRuntimed, rt.Capabilities(ctx), nil
	default:
		return nil, nil, "", provider.NodeCapabilities{}, fmt.Errorf("unknown --runtime %q (want %s or %s)", opts.runtime, runtimeRuntimed, runtimeHostProcess)
	}
}

// buildPodNetwork constructs a podnet.Network over the node's /24 with the alias
// backend the resolved host-network mode selects (the netd helper when
// unprivileged, the direct root-gated manager otherwise). It is the ONE place
// those podnet.Options are assembled, so a future option cannot reach one call
// site and miss the other.
//
// TWO call sites construct one (they are the same in this process):
//
//   - buildPodNetAdapter, below — the node's ALLOCATING Network. darwin-net stays
//     the sole node-/24 allocator, and this is the instance that holds that
//     allocator's state.
//   - ensureAdvertisedNodeAlias (lbhosting.go, run from server step 4g in
//     serverphases.go) — a stateless throwaway used ONLY for EnsureNodeAlias,
//     which touches the alias manager and nothing else:
//     the node's .1 lies outside the allocator's [.2,.254] range, so no IPAM state
//     is read or written and the two instances cannot disagree about any pod's IP.
//
// The safety of a second instance rests on that ONE property (alias-only use), not
// on call ordering: podnet's mutex is per-Network, so two instances serialize
// nothing between them. Today the call sites are strictly sequential within
// runServer (step 4g completes before step 5 builds the adapter) and the alias
// operation is idempotent besides, but do NOT rely on that — if a second
// construction ever needs Setup/Teardown/SweepStale, share the allocating instance
// instead of building another.
func buildPodNetwork(opts nodeOptions, log *slog.Logger) (*podnet.Network, error) {
	if opts.podCIDR == "" {
		return nil, fmt.Errorf("pod network needs the node podCIDR (the enrolled /24) and none was configured")
	}
	prefix, err := netip.ParsePrefix(opts.podCIDR)
	if err != nil {
		return nil, fmt.Errorf("parse node podCIDR %q: %w", opts.podCIDR, err)
	}
	popts := []podnet.Option{podnet.WithLogger(log)}
	if opts.netMode.UsesHelper() {
		popts = append(popts, podnet.WithNetdHelper(opts.netMode.Socket))
	}
	nw, err := podnet.New(prefix, popts...)
	if err != nil {
		return nil, fmt.Errorf("build pod network for %s: %w", opts.podCIDR, err)
	}
	return nw, nil
}

// buildPodNetAdapter constructs the node's one ALLOCATING podnet.Network (see
// buildPodNetwork) and wraps it in the provider adapter that bridges it into
// runtimed's PodNetwork + startup-reconcile seams. It returns nil (no
// adapter — runtimed keeps podIP ≈ nodeIP) only for the EXPLICIT no-datapath
// backend (`--network none`, control-plane-only/CI); a missing podCIDR with a
// datapath is a fail-fast error, never a fallback.
func buildPodNetAdapter(opts nodeOptions) (*provider.PodNetAdapter, error) {
	if !opts.netMode.DataPath() {
		return nil, nil
	}
	nw, err := buildPodNetwork(opts, slog.Default())
	if err != nil {
		return nil, err
	}
	return newNodePodNetAdapter(nw, opts)
}

// newNodePodNetAdapter wraps ipam in the provider adapter whose startup reconcile
// aliases opts.nodeIP on lo0, after refusing a node address the pod network must
// not alias (checkNodeAliasAddr). It is the seam between the node's addressing
// and the one alias request it makes, split from buildPodNetAdapter so a test can
// drive it over a recording IPAM instead of a real lo0.
func newNodePodNetAdapter(ipam provider.PodIPAM, opts nodeOptions) (*provider.PodNetAdapter, error) {
	if err := checkNodeAliasAddr(opts.nodeIP, opts.podCIDR, opts.serviceCIDR); err != nil {
		return nil, err
	}
	return provider.NewPodNetAdapter(ipam, opts.nodeIP, slog.Default()), nil
}

// errNodeAliasOutsidePodNetwork names a node address the pod network would be
// asked to alias on lo0 although it lies outside both this node's pod CIDR and
// the cluster Service CIDR.
var errNodeAliasOutsidePodNetwork = errors.New("node address cannot be aliased on lo0")

// checkNodeAliasAddr refuses, before anything on the node starts, a node address
// the podnet adapter's startup reconcile would alias on lo0 but must not.
//
// Its predicate MIRRORS netd's alias policy (darwin-net pkg/netd validateAliasIP):
// an IPv4 unicast host that is inside BOTH the cluster pod aggregate and this
// node's pod CIDR, or inside the configured Service CIDR (when one is set). A
// change to either side must change the other; TestCheckNodeAliasAddr carries
// netd's own policy-test rows. The reason to check it here is the failure shape
// when it is not: the reconcile asks netd, netd refuses, the daemon exits,
// launchd restarts it, and every restart reaps the node's pods before failing the
// same way. A LAN address is the usual culprit (an HA server's etcd peer address
// passed as --node-ip); it is already on an interface, and aliasing it on lo0
// would shadow the route that actually carries it.
//
// A loopback or unparseable address is the reconcile's own skip, and passes.
func checkNodeAliasAddr(nodeIP, podCIDR, serviceCIDR string) error {
	ip, err := netip.ParseAddr(nodeIP)
	if err != nil || ip.IsLoopback() {
		return nil
	}
	ip = ip.Unmap()
	if ip.Is4() && !ip.IsMulticast() && !ip.IsUnspecified() {
		if p, err := netip.ParsePrefix(podCIDR); err == nil && podnet.ClusterPodCIDR.Contains(ip) && p.Contains(ip) {
			return nil
		}
		if p, err := netip.ParsePrefix(serviceCIDR); err == nil && p.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s is not an IPv4 unicast host inside this node's pod CIDR %s (cluster aggregate %s) or the Service CIDR %q, so netd refuses it and the node would fail its pod-network startup reconcile at every start. --node-ip is the node's advertised address; on a mesh server leave it unset (the node advertises --mesh-ip), and give an embedded-etcd server's LAN address as --etcd-peer-ip",
		errNodeAliasOutsidePodNetwork, ip, podCIDR, podnet.ClusterPodCIDR, serviceCIDR)
}

// resolvePathShim returns the path-rebase DYLD shim dylib installed beside the
// k3sm binary (/Library/k3sm/<PathShimName> in the packaged layout), or "" when
// absent — so a from-source/dev run without the staged shim leaves absolute mount
// paths reaching the host (the pre-shim behavior) rather than failing to inject.
func resolvePathShim() string {
	return resolveSiblingDylib(install.PathShimName)
}

// resolveDNSShim returns the getaddrinfo DNS shim dylib installed beside the k3sm
// binary, or "" when absent (a from-source/dev run without it leaves pods on the
// system resolver — cluster names NXDOMAIN, but bring-up proceeds).
func resolveDNSShim() string {
	return resolveSiblingDylib(install.DNSShimName)
}

// resolveShadowDir returns the shadow binary directory beside the running k3sm
// executable (<InstallDir>/shadow for an installed node) when it is a real
// directory, else "". runtimed verifies each copy's ownership before it execs
// one; this only decides whether the node has a set at all.
func resolveShadowDir() string {
	dir, err := install.ExecutableDir()
	if err != nil {
		return ""
	}
	return shadowDirIn(dir)
}

// shadowDirIn is resolveShadowDir over dir, the symlink-resolved directory of
// the running executable (install.ExecutableDir). The result names the real
// directory, inside versions/<v>/ on a versioned install, never a path through
// current: Seatbelt matches resolved paths, so a grant on a symlinked path
// would match nothing. A shadow entry that is itself a symlink is refused.
//
// The result is a resolved path only because of two things this function does
// not check itself: dir must already be resolved (the caller passes
// install.ExecutableDir, never a path through current or a compat link), and
// os.Lstat must refuse a shadow entry that is a symlink, since a symlinked
// entry would carry an unresolved path into a Seatbelt grant. Lstat reports a
// symlink as not a directory, so that entry yields "".
func shadowDirIn(dir string) string {
	p := filepath.Join(dir, shadow.DirName)
	if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
		return ""
	}
	return p
}

// firstNonEmpty returns the first non-empty string, or "".
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// resolveSiblingDylib returns the absolute path of name next to the running k3sm
// executable when it exists as a file, else "" (graceful: a missing pod-support
// dylib disables its feature rather than failing the node).
func resolveSiblingDylib(name string) string {
	dir, err := install.ExecutableDir()
	if err != nil {
		return ""
	}
	return siblingDylibIn(dir, name)
}

// siblingDylibIn is resolveSiblingDylib over dir, the symlink-resolved
// directory of the running executable. The path a pod is started with
// therefore names the version directory the daemon runs from, so a later flip
// of current does not change which file the pod's processes load.
func siblingDylibIn(dir, name string) string {
	p := filepath.Join(dir, name)
	if fi, err := os.Stat(p); err != nil || fi.IsDir() {
		return ""
	}
	return p
}

// budgetDirFor is the budget state directory of a node whose work dir is
// workDir: <workDir>/budget, inside the protected server or agent tree. It is
// distinct from the pod-readable page directory under the data root.
func budgetDirFor(workDir string) string {
	return filepath.Join(workDir, "budget")
}

// runtimedConfig builds the runtimed runtime configuration from the node options:
// the on-disk root, the DNS shim, the apiserver client, the helper-socket deny,
// and the per-pod Seatbelt egress VIPs. ResolverVIP is the cluster DNS VIP (the
// --dns-vip flag, defaulting to the cluster DNS VIP — never runtimed's legacy
// 10.96.0.10) and APIServerVIP is the kubernetes Service ClusterIP derived from
// the cluster service CIDR; runtimed threads both into its per-pod sandbox.Posture
// so a confined pod's DNS + in-pod client-go reach the node-local resolver / API
// VIP. ClusterDomain (the --cluster-domain flag) is the in-pod shim search
// suffix the provider injects as K3SM_DNS_* env so cluster Service names resolve; it
// MUST match the resolver's served zone. It is pure (no I/O) so the VIP + domain
// wiring is unit-tested directly.
//
// opts.standalone (set ONLY by runNode) skips the empty-dnsVIP default-fill
// below, leaving ResolverVIP "". dns.PodDNSConfig then builds a DNSConfig with an
// empty ClusterDNSIP, which Validate() rejects — the SAME "dnsCfg not usable"
// path pkg/provider's injectPodDNSEnv already documents for a cluster-first pod
// (dns.ConfigToEnvChecked returns an error, no K3SM_DNS_* env is appended, the
// shim defers to the host resolver) — rather than
// inventing a second no-DNS fallback. server.go/agent.go never set opts.standalone,
// so their nodeOptions are unaffected and keep injecting exactly as before.
func runtimedConfig(opts nodeOptions, cs kubernetes.Interface) provider.RuntimedConfig {
	resolverVIP := opts.dnsVIP
	if resolverVIP == "" && !opts.standalone {
		resolverVIP = dns.DefaultDNSVIP
	}
	// Cluster DNS domain the in-pod shim search list is built from. PREFER the
	// threaded --cluster-domain (the SAME value the per-node resolver serves) so
	// a custom domain's unqualified Service lookups are not NXDOMAIN;
	// fall back to the canonical default only when unset.
	clusterDomain := opts.domain
	if clusterDomain == "" {
		clusterDomain = dns.DefaultClusterDomain
	}
	return provider.RuntimedConfig{
		NodeName: opts.nodeName,
		NodeIP:   opts.nodeIP,
		Root:     opts.podRoot,
		// The directory the node publishes its status records into, one value
		// with the writers, so the deny names what they write.
		StatusRecordDir: opts.statusDir,
		// The root of the control-plane state, so the denies name what the role
		// writes when the pod root is somewhere else.
		DataRoot: opts.dataRoot,
		// The role's own work dir, so a leaf other than server or agent is denied.
		StateDir: opts.stateDir,
		// The persisted eviction, OOM and restart history, under the node's
		// own work dir and outside every pod-readable tree.
		BudgetDir: opts.budgetDir,
		// Prefer an explicit --dns-shim; else resolve the staged shim next to the
		// binary (the packaged server plist passes no --dns-shim). Empty leaves pods
		// on the system resolver.
		DyldShim: firstNonEmpty(opts.dnsShim, resolveDNSShim()),
		// Prefer an explicit --path-shim; else resolve the staged shim next to the
		// binary. `k3sm dev` re-execs a `go build` binary whose siblings are a
		// temp dir, so the sibling lookup finds nothing there and the flag is the
		// ONLY way the dev cluster gets absolute volume mounts.
		PathShim: firstNonEmpty(opts.pathShim, resolvePathShim()),
		// The shadow binary set `sudo k3sm install` makes beside the binary; a
		// dev or from-source run has none and keeps the host binaries.
		ShadowBinDir: resolveShadowDir(),
		// The node admin's host-share allowlist (sudo k3sm share); a missing
		// file shares nothing.
		HostSharesFile: hostshare.DefaultFile,
		ResolverVIP:    resolverVIP,
		ClusterDomain:  clusterDomain,
		// The container-log tree and its rotation policy — the kubelet's own
		// defaults unless the operator said otherwise.
		PodLogsDir:                  opts.logs.dir,
		ContainerLogsDir:            opts.logs.containerLogsDir(),
		ContainerLogMaxSize:         opts.logs.maxSize,
		ContainerLogMaxFiles:        opts.logs.maxFiles,
		ContainerLogMaxWorkers:      opts.logs.maxWorkers,
		ContainerLogMonitorInterval: opts.logs.monitorInterval,
		APIServerVIP:                apiServerVIP(),
		Client:                      cs,
		// Fence every pod off the root helper socket at the sandbox: pods share the
		// _k3sm uid with the legitimate helper client, so the SBPL must deny
		// connect() to the privileged daemon. Denied regardless of run-as-root vs
		// helper mode (a pod must never drive netd).
		DeniedUnixSocketPaths: []string{netd.DefaultSocketPath},
		// Fence every pod off the node's kine port at the sandbox, for the same
		// reason: kine listens in plaintext on loopback and pods share the node's
		// uid. Empty on a bring-up that runs no kine on this node (a standalone
		// `k3sm node` or `k3sm agent`).
		DeniedLocalPorts: opts.deniedLocalPorts,
		// The node's other control-plane ports, denied to the pods of a bounded
		// namespace alone.
		BoundedLocalPorts: opts.boundedLocalPorts,
		// The Service proxy's transport-override seam. A vm pod
		// publishes the /32 its guest was allocated, and the guest's macOS-assigned
		// vmnet lease is what actually carries bytes; the provider is the only
		// component holding both, so it feeds the map. nil here (no datapath) leaves
		// the feed inert.
		TransportOverrides: opts.transportOverrides,
		// The cluster-mirror seam: the peer registries runtimed's puller consults
		// when this node's own ingest registry misses a node-relative reference.
		// nil (a bring-up with no apiserver client) leaves the puller with no
		// fallback, which is the single-node behavior.
		ImageMirrors: opts.imageMirrors,
		// The node's own registry under its cluster names, so a pull spelled with
		// the Service address is brokered identically to one spelled on loopback.
		ClusterRegistries: opts.clusterRegistries,
		// The same registry under the name a bare reference resolves against.
		LocalRegistryHost: opts.localRegistryHost,
		// The cluster's one registry name, mapped to where this node reaches it.
		FlatRegistry: opts.flatRegistry.mapping(),
		// This server's own registry store, offered blob by blob before a fetch.
		RegistryStoreRoot: opts.registryStoreRoot,
		// Wire the process default logger so the runtimed provider is not SILENT: it
		// otherwise falls back to a DiscardHandler, dropping pod-lifecycle + cluster-DNS
		// wiring logs the operator needs (server.log had no provider lines at all).
		Logger: slog.Default(),
	}
}

// apiServerVIP returns the in-cluster kubernetes Service ClusterIP — the FIRST
// host of the cluster service CIDR (10.43.0.1 for 10.43.0.0/16), which the
// apiserver assigns to the default/kubernetes Service (it serves
// --service-cluster-ip-range over that CIDR). A confined pod's in-cluster
// client-go dials it, so the per-pod Seatbelt egress must allow it. Derived from
// the single service-CIDR const, falling back to the documented VIP if it ever
// fails to parse.
func apiServerVIP() string {
	if p, err := netip.ParsePrefix(install.DefaultServiceCIDR); err == nil {
		return p.Masked().Addr().Next().String()
	}
	return "10.43.0.1"
}

// defaultMemBytes is the memory capacity advertised when the host memory read
// fails or returns an implausible value. It preserves the prior hardcoded 8 GiB
// so the node still registers on a sysctl hiccup: a failed HOST-FACT read falls
// back, it does not fail the node (a logged fallback, not a missing-config abort).
const defaultMemBytes uint64 = 8 * 1024 * 1024 * 1024

// hostMemBytes reports the host's total physical RAM in bytes from the hw.memsize
// sysctl (a uint64 — the full physical memory size, NOT the 32-bit-truncated
// hw.physmem nor the carveout-subtracted hw.memsize_usable). It is a package var
// so tests inject a fake host value without hitting a real syscall, keeping
// nodeCapacity hermetic; production reads the live sysctl via golang.org/x/sys/unix.
var hostMemBytes = func() (uint64, error) { return unix.SysctlUint64("hw.memsize") }

// hostArchFacts is the raw host-architecture evidence nodeArch derives the node's
// reported architecture from. It is a STRUCT, not a bare string, because no single
// reading is truthful on its own — measured on Apple Silicon natively and from a
// process spawned under `arch -x86_64`:
//
//	hw.machine              arm64 native / x86_64 translated  -> LIES under translation
//	uname -m                arm64 native / x86_64 translated  -> LIES under translation
//	hw.optional.arm64       1     native / 1     translated   -> TRUTHFUL (hardware)
//	sysctl.proc_translated  0     native / 1     translated   -> is THIS process translated
//
// runtime.GOARCH is deliberately absent from this struct: it is the arch the BINARY
// was BUILT for, never the node's. See nodeArch for why both obvious answers are wrong.
type hostArchFacts struct {
	// arm64Capable is hw.optional.arm64 — the HARDWARE can execute arm64. It reads 1
	// on every Apple Silicon Mac including from inside a translated process, which is
	// exactly what makes it the truth source. The sysctl does not exist on an Intel
	// Mac (ENOENT), which reads as a truthful false.
	arm64Capable bool
	// machine is hw.machine — the machine AS SEEN BY THIS PROCESS: "arm64" natively,
	// "x86_64" when this process itself runs translated. A cross-check only, never
	// the primary source.
	machine string
	// procTranslated is sysctl.proc_translated — whether THIS process runs under
	// Rosetta, i.e. whether machine above is a translated view rather than the host's.
	procTranslated bool
}

// readHostArchFacts probes the three host-architecture sysctls. It is a package var so
// tests inject host facts — including a non-arm64 host, which cannot be reproduced on
// an Apple Silicon developer machine — without hitting a real syscall, keeping nodeArch
// hermetic; production reads the live sysctls via golang.org/x/sys/unix.
var readHostArchFacts = func() (hostArchFacts, error) {
	machine, err := unix.Sysctl("hw.machine")
	if err != nil {
		return hostArchFacts{}, fmt.Errorf("sysctl hw.machine: %w", err)
	}
	return hostArchFacts{
		arm64Capable:   sysctlFlag("hw.optional.arm64"),
		machine:        machine,
		procTranslated: sysctlFlag("sysctl.proc_translated"),
	}, nil
}

// sysctlFlag reports whether a boolean-valued (4-byte int) sysctl is present and
// non-zero. A MISSING key is a truthful false, not an error: neither hw.optional.arm64
// nor sysctl.proc_translated exists on an Intel Mac, where "not arm64-capable" and
// "not translated" are precisely the right answers.
func sysctlFlag(name string) bool {
	v, err := unix.SysctlUint32(name)
	return err == nil && v != 0
}

// defaultNodeArch is the architecture advertised when the host-fact probe fails or
// returns something unrecognized. Like defaultMemBytes above it is a logged FALLBACK,
// not an assertion: k3sm ships darwin/arm64-only (doctor hard-fails a non-arm64 host
// at install time), so the supported-platform value is the least-wrong answer, and
// omitting kubernetes.io/arch entirely would strand every pod that selects on it.
const defaultNodeArch = "arm64"

// nodeArch derives the architecture the node reports — as both the kubernetes.io/arch
// label and NodeInfo.Architecture — from host facts. It is pure (no syscall) so it is
// unit-tested directly, and returns "" when the facts are unrecognizable so the caller
// can log and fall back.
//
// The hardware capability (hw.optional.arm64) is the truth source. Both obvious
// alternatives are wrong:
//
//   - runtime.GOARCH reports the arch the BINARY was built for. A Go toolchain that is
//     itself amd64-under-Rosetta (a real, observed configuration: `go env GOARCH` says
//     amd64 on an arm64 Mac) then produces a binary that labels an Apple Silicon node
//     kubernetes.io/arch=amd64, attracting amd64-only workloads to a node whose native
//     arch is arm64. The bug is invisible on a correctly-configured host.
//   - a bare hw.machine is correct only while the reading process happens to be native;
//     it flips to x86_64 the moment the daemon itself runs translated.
//
// procTranslated is a second arm64 witness rather than a correction term: Rosetta 2
// translation exists only on Apple Silicon, so a translated reader proves arm64
// hardware even if the capability read came back false.
func nodeArch(f hostArchFacts) string {
	if f.arm64Capable || f.procTranslated {
		return "arm64"
	}
	switch f.machine {
	case "arm64", "arm64e":
		return "arm64"
	case "x86_64", "x86_64h":
		return "amd64"
	default:
		return ""
	}
}

// hostNodeArch reads the host-arch seam and derives the reported node architecture,
// logging and falling back to defaultNodeArch on a failed or unrecognized probe (a
// host-fact hiccup must not keep the node from registering).
func hostNodeArch() string {
	facts, err := readHostArchFacts()
	if err == nil {
		if arch := nodeArch(facts); arch != "" {
			return arch
		}
	}
	slog.Warn("host architecture probe failed or unrecognized; advertising the default node architecture",
		"error", err,
		"machine", facts.machine,
		"arm64_capable", facts.arm64Capable,
		"proc_translated", facts.procTranslated,
		"default_arch", defaultNodeArch)
	return defaultNodeArch
}

// nodeCapacity builds the node Capacity ResourceList from real host facts: numCPU
// logical CPUs, memBytes total physical RAM (hw.memsize), and maxPods. It is pure
// and side-effect-free (no syscall) so it is unit-tested directly. Memory uses
// BinarySI so it renders as e.g. "64Gi". The caller validates memBytes (rejecting
// an implausible 0 or > math.MaxInt64 read, which would convert to a negative
// quantity) and supplies the documented fallback before calling.
func nodeCapacity(numCPU int, memBytes uint64, maxPods int64) corev1.ResourceList {
	return corev1.ResourceList{
		corev1.ResourceCPU:    *resource.NewQuantity(int64(numCPU), resource.DecimalSI),
		corev1.ResourceMemory: *resource.NewQuantity(int64(memBytes), resource.BinarySI),
		corev1.ResourcePods:   *resource.NewQuantity(maxPods, resource.DecimalSI),
	}
}

// defaultMemReserveBytes is the FLOOR of the node memory hold-back: 2Gi of
// system-reserved headroom for the CO-LOCATED control plane. apiserver, scheduler,
// KCM, kine/SQLite, runtimed, and the node-agent all run in the single io.k3sm.server
// launchd job, with a combined real working set of roughly 1.2-2.3Gi — so 2Gi is a
// conservative floor, refinable by measuring the true RSS. It DOMINATES
// the 10% term on small/8Gi hosts (10% of 8Gi = 800Mi < 2Gi); the 10% term scales the
// apiserver watch-cache up on larger Macs. See memReserveBytes.
const defaultMemReserveBytes int64 = 2 * 1024 * 1024 * 1024

// minAllocatableMemBytes is the positive floor nodeAllocatable clamps post-reserve
// memory to. On a pathologically tiny host a reserve >= capacity would otherwise
// advertise a zero/negative Allocatable, stranding every pod Pending forever; clamping
// to 512Mi keeps the node schedulable. The carve-out is a best-effort SCHEDULING
// hold-back, not a hard guarantee, so flooring (rather than refusing to register) is
// the correct degradation.
const minAllocatableMemBytes int64 = 512 * 1024 * 1024

// memReserveBytes sizes the node memory system-reserved hold-back as
// max(defaultMemReserveBytes, 10% of capacity): a 2Gi floor that dominates on small/
// 8Gi hosts, scaling to 10% of capacity on larger Macs (where the apiserver watch-cache
// grows). The reserve is what nodeAllocatable holds back from Allocatable so the
// scheduler cannot commit 100% of RAM to pod requests and starve the co-located control
// plane. It is pure (no I/O) so it is unit-tested directly.
func memReserveBytes(capacityMemBytes int64) int64 {
	return max(defaultMemReserveBytes, capacityMemBytes/10)
}

// nodeAllocatable derives the node Allocatable ResourceList from capacity by holding
// back memReserveBytes of MEMORY for the co-located control plane; cpu and pods pass
// through unchanged (the reserve is memory-only — CPU is best-effort QoS on darwin, not
// CFS millicores). It DeepCopies capacity first and is NOT an alias: corev1.ResourceList
// is a Go map (a reference), so out := capacity would share the backing map and the
// out[memory] write below — like any resource.Quantity mutation — would shrink the
// caller's n.Status.Capacity too. Post-reserve memory is clamped to minAllocatableMemBytes
// so a reserve >= capacity on a tiny host never advertises a zero/negative Allocatable
// (which would strand every pod Pending). It is pure and side-effect-free (the input
// capacity is left unmodified) so it is unit-tested directly.
func nodeAllocatable(capacity corev1.ResourceList, memReserveBytes int64) corev1.ResourceList {
	out := capacity.DeepCopy()
	allocMem := capacity.Memory().Value() - memReserveBytes
	if allocMem < minAllocatableMemBytes {
		allocMem = minAllocatableMemBytes
	}
	out[corev1.ResourceMemory] = *resource.NewQuantity(allocMem, resource.BinarySI)
	return out
}

// configureNode stamps the registering Node object with darwin identity,
// capacity (real host CPU count and hw.memsize memory, with a documented
// fallback), the runtimed-probed k3sm.io/* capability labels, and the provider taint
// (the load-bearing placement guard) so stray non-darwin pods cannot land here.
//
// caps is the ONE fail-closed capability snapshot buildProvider probed from runtimed;
// its zero value advertises nothing — including its GPU facts, which additionally
// drive the mlx.k3sm.io/gpu extended resource on Capacity/Allocatable.
//
// listen is the SAME kubelet HTTP API listen address handed to the VK adapter, not a
// second copy of the port: the advertised daemon endpoint is derived from it here
// (kubeletEndpointPort) so the node cannot name a port its listener does not answer
// on. Passing the address rather than a pre-extracted port is deliberate — one
// derivation, at the one place both facts are in scope.
func configureNode(n *corev1.Node, name, ip, listen string, caps provider.NodeCapabilities) {
	labels := nodeLabels(n)
	labels["kubernetes.io/os"] = "darwin"
	// The reported architecture is DERIVED from host facts through the readHostArchFacts
	// seam (see nodeArch), never from runtime.GOARCH and never from a bare hw.machine —
	// both of which report amd64/x86_64 on an Apple Silicon Mac under conditions that are
	// invisible on a correctly-configured host. One derivation feeds BOTH this label and
	// NodeInfo.Architecture below, so the two can never disagree.
	arch := hostNodeArch()
	labels["kubernetes.io/arch"] = arch
	labels["kubernetes.io/hostname"] = name
	labels["k3sm.io/native"] = "true"
	labels["type"] = "k3sm"

	// Remove kubernetes.io/role, which is NOT ours: the vendored virtual-kubelet
	// library hard-codes role=agent into the default Node object nodeutil.NewNode
	// builds, vkadapter's defaultNodeSpec copies that object verbatim, and this
	// function runs AFTER that defaulting (NodeConfig.ConfigureNode), so the key is
	// already present on n before the first line above.
	//
	// It has to go because a JOINED WORKER registers as system:node:<name>, and the
	// NodeRestriction admission plugin lets that identity set only kubelet-settable
	// labels — the kubelet.kubernetes.io/ and node.kubernetes.io/ namespaces plus a
	// fixed list (hostname, os, arch, the topology and instance-type keys); every
	// other kubernetes.io/k8s.io-namespaced key is forbidden on create AND on update
	// (upstream plugin/pkg/admission/noderestriction/admission.go, over
	// k8s.io/kubelet/pkg/apis/well_known_labels.go). role is
	// not on that list, so leaving it here makes the apiserver reject the worker's
	// Node create outright — and, since the label set rides every status patch, its
	// heartbeat too. The in-process server node never noticed: it acts as
	// system:masters, which NodeRestriction does not apply to.
	//
	// Deleting is the whole fix; granting the node authority to set the label would
	// be a privilege widening (a node that can label itself can steer privileged
	// workloads to itself, which is exactly what the plugin exists to prevent).
	delete(labels, "kubernetes.io/role")

	// Well-known topology labels, GA keys only (the upstream scheduler reads these; the
	// deprecated failure-domain.beta.kubernetes.io aliases are cruft). zone is set to THIS
	// node's name — == kubernetes.io/hostname by construction (same `name`): a DELIBERATE
	// per-node failure domain, since each Mac is a genuine independent one. A zone
	// topologySpread with whenUnsatisfiable: DoNotSchedule thus degrades to host-spread
	// (fail-open) instead of stranding pods Pending on a missing label, and never FALSELY
	// claims co-located Macs share a failure domain (which a shared static zone would).
	// region is one static value all nodes agree on — k3sm has no cloud-region concept.
	labels[corev1.LabelTopologyZone] = name
	labels[corev1.LabelTopologyRegion] = defaultNodeRegion

	// vm RuntimeClass node-capability gate: advertise the
	// Virtualization.framework backend via the k3sm.io/virtualization label ONLY when
	// this node can run it, so the vm RuntimeClass nodeSelector pins vm pods to a
	// capable node. caps.VMBackend is the runtimed VMBackendAvailable probe
	// (buildProvider, fail-closed on any error); a false value leaves the label absent
	// so a vm pod stays Unschedulable — the fail-closed posture for a non-VZ cluster.
	applyVirtualizationLabel(n, caps.VMBackend)

	// Rosetta translation-capability labels, same fail-closed presence-only
	// discipline as the virtualization label above.
	applyRosettaLabels(n, caps)

	// Guest boot artifacts: present only when THIS daemon start ensured and
	// digest-verified the pinned kernel + initramfs. Same presence-only discipline;
	// see LabelVMArtifacts for why it is advertised but not selected on.
	applyVMArtifactsLabel(n, caps.VMArtifacts)

	n.Status.NodeInfo.OperatingSystem = "darwin"
	// Architecture is the machine's NATIVE ISA (the same derived value as the
	// kubernetes.io/arch label above) and stays arm64 on a Rosetta-capable Apple
	// Silicon node: a translated-payload capability is advertised ONLY through the
	// k3sm.io/rosetta{,-linux} labels, never by making this (or kubernetes.io/arch)
	// report a foreign arch to every generic client.
	n.Status.NodeInfo.Architecture = arch
	n.Status.NodeInfo.KubeletVersion = version.Get().NodeVersion()
	// declaredFeatures comes from the one computed set. It is nil today (the field is
	// absent, never an explicit empty list), and the status loop republishes a deep
	// copy of this object, so every status write carries the same set.
	n.Status.DeclaredFeatures = provider.DeclaredFeatures(caps)

	// Advertise REAL host memory (hw.memsize) as node capacity. A failed read, or
	// an implausible value (0, or one above math.MaxInt64 that would convert to a
	// negative quantity), is a host-fact hiccup — not a misconfiguration: log it
	// and fall back to the documented default so the node still registers.
	memBytes, err := hostMemBytes()
	if err != nil || memBytes == 0 || memBytes > math.MaxInt64 {
		slog.Warn("host memory read failed or implausible; advertising default node memory capacity",
			"error", err, "raw_bytes", memBytes, "default_bytes", defaultMemBytes)
		memBytes = defaultMemBytes
	}
	n.Status.Capacity = nodeCapacity(runtime.NumCPU(), memBytes, 110)
	// System-reserved memory carve-out: hold back max(2Gi, 10% of capacity) from
	// Allocatable for the CO-LOCATED control plane, so the scheduler cannot commit 100%
	// of RAM to pod requests and starve apiserver/scheduler/KCM/kine/runtimed/node-agent
	// (all in the one io.k3sm.server job). Capacity stays the true hw.memsize; cpu/pods
	// pass through unchanged. This is a SCHEDULING-ONLY hold-back — no kubepods cgroup
	// enforces it at runtime, so it lowers (not eliminates) the chance macOS kills the
	// largest process (the control plane) under memory pressure. At runtime runtimed
	// marks pod processes for the pressure kill instead, so a pod, not the control
	// plane, is the first candidate. See nodeAllocatable / DESIGN §5a.
	capMem := n.Status.Capacity.Memory().Value()
	reserve := memReserveBytes(capMem)
	n.Status.Allocatable = nodeAllocatable(n.Status.Capacity, reserve)
	reserveTerm := "floor" // the 2Gi default dominated (small host)
	if reserve > defaultMemReserveBytes {
		reserveTerm = "pct" // 10% of capacity dominated (large host)
	}
	slog.Info("node memory system-reserved carve-out for the co-located control plane",
		"capacity_mem_bytes", capMem,
		"reserve_bytes", reserve,
		"allocatable_mem_bytes", n.Status.Allocatable.Memory().Value(),
		"reserve_term", reserveTerm)
	// GPU advertisement: the mlx.k3sm.io/gpu and k3sm.io/gpu extended resources in
	// Capacity AND Allocatable plus their chip/memory labels, fail-closed off runtimed's
	// GPUFacts and REMOVED on capability loss (see applyGPUAdvertisement). It runs
	// AFTER both resource lists are built, deliberately: nodeAllocatable DeepCopies
	// Capacity, so advertising earlier would have the GPU reach Allocatable by copy
	// rather than by decision — and the removal direction would then have to know
	// about that coupling to undo it from both.
	applyGPUAdvertisement(n, caps.GPU)

	n.Status.Addresses = []corev1.NodeAddress{
		{Type: corev1.NodeInternalIP, Address: ip},
		{Type: corev1.NodeHostName, Address: name},
	}
	// The ADVERTISED kubelet endpoint is derived from the address the listener
	// actually binds — never the fixed default — so a per-instance allocation
	// (`--kubelet-port`) stays dialable by the apiserver node-proxy.
	n.Status.DaemonEndpoints.KubeletEndpoint.Port = kubeletEndpointPort(listen)

	// Provider taint: the load-bearing placement guard. Only pods that tolerate
	// k3sm.io/provider:NoSchedule (the darwin workloads the server provisions a
	// toleration for) schedule here, so stray Linux pods cannot land on this node.
	// The os=darwin ValidatingAdmissionPolicy is the intent guard on top of it.
	n.Spec.Taints = upsertTaint(n.Spec.Taints, corev1.Taint{
		Key:    policy.ProviderTaintKey,
		Effect: corev1.TaintEffectNoSchedule,
	})
}

// applyVirtualizationLabel sets (vmCapable) or clears (!vmCapable) the
// k3sm.io/virtualization node label the vm RuntimeClass pins its nodeSelector to.
// The label is present (value "true") only when the node can run the
// Virtualization.framework backend; otherwise it is removed, so a vm pod has no node
// to land on and stays Unschedulable — the fail-closed posture for a non-VZ cluster.
// Clearing (not merely omitting) handles a node that loses VZ capability across a
// restart.
//
// It is a thin named alias for setLabelPresence, deliberately: it is the
// virtualization label's entry point (and its test's), but the set-or-DELETE
// mechanism must have exactly ONE
// implementation. A hand-rolled copy here is how the two drift, and the fail-open
// direction of a drift (writing "false" instead of deleting) still satisfies an
// `exists`-style nodeSelector on a node that LOST the capability.
func applyVirtualizationLabel(n *corev1.Node, vmCapable bool) {
	setLabelPresence(n, runtimeclass.LabelVirtualization, vmCapable)
}

// applyVMArtifactsLabel sets (present) or CLEARS (!present) the
// k3sm.io/vm-artifacts node label advertising that this node's pinned guest boot
// artifacts were ensured and digest-verified at daemon start.
//
// Like applyVirtualizationLabel it is a thin named alias for setLabelPresence, so
// the set-or-DELETE mechanism keeps exactly one implementation. The delete
// direction is the load-bearing one here: artifact availability is re-derived on
// EVERY start (ensure re-verifies rather than trusting a marker), so a node whose
// cache rotted, whose pin moved, or whose network went away must stop advertising
// between one start and the next.
func applyVMArtifactsLabel(n *corev1.Node, present bool) {
	setLabelPresence(n, runtimeclass.LabelVMArtifacts, present)
}

// applyRosettaLabels sets or CLEARS the two Rosetta translation-capability node
// labels, mirroring applyVirtualizationLabel — the shipped
// k3sm.io/virtualization label is the delete-on-loss precedent this follows:
//
//   - k3sm.io/rosetta       ⇔ caps.RosettaHost            (darwin/amd64 Mach-O, host Rosetta 2)
//   - k3sm.io/rosetta-linux ⇔ caps.VMBackend ∧ caps.RosettaGuest (linux/amd64 ELF in a VZ guest)
//
// The linux key is a CONJUNCTION because Rosetta for Linux translates inside a guest:
// a Rosetta-installed but VZ-INCAPABLE node carries k3sm.io/rosetta but must NOT
// carry k3sm.io/rosetta-linux, or the scheduler would bind linux/amd64 payloads to a
// node with no guest to run them in. The two keys are otherwise INDEPENDENT — host
// translation and guest translation are separate probes, so either may be advertised
// without the other.
//
// Presence-only, and DELETE (never "false") on loss: a node that loses a capability
// across a restart must stop advertising it, and a "false" value would still satisfy
// an `exists`-style selector. The label is a truthful capability claim, so the
// fail-closed direction is always absence.
func applyRosettaLabels(n *corev1.Node, caps provider.NodeCapabilities) {
	setLabelPresence(n, runtimeclass.LabelRosetta, caps.RosettaHost)
	// The ONE place the conjunction is composed (pkg/runtimeclass's LabelRosettaLinux
	// doc names this function as that place). It gets its own log line because NEITHER
	// underlying condition explains this outcome: a node with guest Rosetta but no vm
	// backend withholds the label while RosettaGuestAvailable is TRUE, and
	// docs/user/troubleshooting.md sends the operator looking for exactly this key.
	rosettaLinux := caps.VMBackend && caps.RosettaGuest
	setLabelPresence(n, runtimeclass.LabelRosettaLinux, rosettaLinux)
	if !rosettaLinux {
		slog.Info("node capability label withheld: it requires BOTH the vm backend and guest Rosetta (Rosetta for Linux translates inside a guest)",
			"label", runtimeclass.LabelRosettaLinux, "vm_backend", caps.VMBackend, "rosetta_guest", caps.RosettaGuest)
	}
}

// setLabelPresence stamps key=runtimeclass.LabelTrue on n when present, and DELETES key
// otherwise — the presence-only capability-label discipline in ONE place (every
// capability label goes through here, applyVirtualizationLabel included), so a new
// capability key cannot accidentally ship a "false" value or an omit-instead-of-delete.
//
// It also logs the DECISION naming the LABEL KEY: the provider side logs the runtimed
// condition + Reason (the "why"), but only this side knows which k3sm.io/* key that
// verdict resolved to — and the key is what the operator greps for.
func setLabelPresence(n *corev1.Node, key string, present bool) {
	labels := nodeLabels(n)
	if present {
		labels[key] = runtimeclass.LabelTrue
		slog.Debug("node capability label stamped", "label", key, "value", runtimeclass.LabelTrue)
		return
	}
	delete(labels, key)
	slog.Info("node capability label absent: the capability was not advertised by runtimed, so the key is DELETED (never set to \"false\")", "label", key)
}

// nodeLabels returns n's label map, allocating it when nil — the ONE nil-Labels guard
// every label writer in this file goes through (it was triplicated across
// configureNode, applyVirtualizationLabel, and applyRosettaLabels). The returned map
// aliases n.Labels, so writes through it land on the node.
func nodeLabels(n *corev1.Node) map[string]string {
	if n.Labels == nil {
		n.Labels = map[string]string{}
	}
	return n.Labels
}

// defaultNodeRegion is the single static topology.kubernetes.io/region every k3sm
// node advertises. k3sm has no cloud-region concept, so all nodes agree on one
// region; zone, by contrast, is per-node (== the node name — see configureNode).
const defaultNodeRegion = "k3sm"

// upsertTaint adds t to taints if a taint with the same key+effect is not
// already present.
func upsertTaint(taints []corev1.Taint, t corev1.Taint) []corev1.Taint {
	for _, existing := range taints {
		if existing.Key == t.Key && existing.Effect == t.Effect {
			return taints
		}
	}
	return append(taints, t)
}

// errHalfKubeletServingPair reports a kubelet serving cert without its key, or a
// key without its cert. The cause is always SERVER-side — one write site emits both
// halves together (pkg/bootstrap's join response, or the server's own local
// mint) — so the message says so: an operator handed this error must go look at the
// server's PKI/bootstrap bundle, not at a setting on the node that reported it.
//
// It is fail-fast rather than "fall back to self-signed", because the silent
// fallback is exactly the defect this guards: a node that quietly presents a self-signed
// leaf to an apiserver started with --kubelet-certificate-authority is a node whose
// logs/exec is broken, and it looks healthy while being so.
var errHalfKubeletServingPair = errors.New("kubelet serving keypair is half-present (a cert without its key, or a key without its cert) — both halves are minted and delivered TOGETHER by the server (the join response's kubeletServingCertPEM/KeyPEM, or a server's own local mint), so this is a corrupt or truncated server-side bootstrap bundle, not a setting on this node")

// kubeletServingTLS builds the TLS config the VK node serves on :10250. The
// cert's SANs include loopback, the node name, and EVERY address in nodeIPs —
// which must cover the registered NodeInternalIP, since the apiserver (started
// with --kubelet-preferred-address-types=InternalIP) dials that address by IP and
// verifies the cert against it. The two addresses passed (opts.nodeIP and
// the registered InternalIP) differ only on a datapath node left at the loopback
// --node-ip default, where the InternalIP is the derived pod-range .1 (see
// advertisedNodeIP); duplicates and unparseable entries are dropped.
//
// servingCertPEM/servingKeyPEM are the CLUSTER-CA-ISSUED pair this node was given
// (a worker in its join response, a server from its own mint, on every topology).
// When BOTH are present they are used verbatim and nothing is self-signed: their
// SANs were chosen by the issuer, which is why nodeIPs then only feeds the
// self-signed fallback. When BOTH are empty the cert is self-signed — the
// standalone `k3sm node`/dev posture, where no server and no cluster CA exist.
// Exactly one present is errHalfKubeletServingPair.
//
// The CLIENT half is not optional and is not this function's to choose: auth
// stamps tls.RequireAndVerifyClientCert plus the cluster's client-identity CA onto
// the result, so the listener authenticates the apiserver instead of serving
// exec/attach to anything that can reach the listener. Taking auth as
// a required PARAMETER rather than an optional field is deliberate: there is no
// argument list that produces a serving config without client authentication, so
// the posture cannot be lost by forgetting to opt into it. The issued-pair path
// above changes only which certificate is presented — it flows through the SAME
// auth.ServingTLS stamping, which sets ClientAuth/ClientCAs and never Certificates.
func kubeletServingTLS(auth *provider.KubeletEndpointAuth, servingCertPEM, servingKeyPEM []byte, nodeName string, nodeIPs ...string) (*tls.Config, error) {
	cert, err := kubeletServingCertificate(servingCertPEM, servingKeyPEM, nodeName, nodeIPs)
	if err != nil {
		return nil, err
	}
	return auth.ServingTLS(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}), nil
}

// kubeletServingCertificate selects the certificate :10250 presents: the issued
// pair when this node has one, else a freshly self-signed leaf over nodeIPs. It is
// split out from kubeletServingTLS so the SELECTION is testable without a
// KubeletEndpointAuth, and so the half-pair refusal has one home.
func kubeletServingCertificate(servingCertPEM, servingKeyPEM []byte, nodeName string, nodeIPs []string) (tls.Certificate, error) {
	switch {
	case len(servingCertPEM) > 0 && len(servingKeyPEM) > 0:
		cert, err := tls.X509KeyPair(servingCertPEM, servingKeyPEM)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("load the cluster-CA-issued kubelet serving keypair: %w", err)
		}
		return cert, nil
	case len(servingCertPEM) > 0 || len(servingKeyPEM) > 0:
		return tls.Certificate{}, errHalfKubeletServingPair
	}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	for _, s := range nodeIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		if slices.ContainsFunc(ips, ip.Equal) {
			continue
		}
		ips = append(ips, ip)
	}
	return certs.SelfSignedServing([]string{nodeName, "localhost"}, ips)
}

// defaultNodeName is the --node-name default: "k3sm-" plus this host's name,
// made into a valid canonical node name (nodeNameFromHostname).
func defaultNodeName() string {
	h, _ := os.Hostname()
	return nodeNameFromHostname(h)
}

// fallbackNodeName is the default node name when nothing usable survives of the
// hostname.
const fallbackNodeName = "k3sm-node"

// nodeNameFromHostname derives a node name from hostname that is ALWAYS a valid
// canonical node name (bootstrap.CanonicalNodeName), whatever the hostname
// holds: a macOS computer name such as "Alex's MacBook" or one with non-ASCII
// letters must not hand the control plane a name it then refuses to start with.
//
// ASCII letters are lowercased, a trailing ".local" is dropped, every run of
// bytes outside [a-z0-9-] within a label becomes one '-', each label is trimmed
// of leading and trailing '-' and capped at 63 bytes, empty labels are dropped,
// and trailing labels are dropped while the name exceeds 253 bytes. A hostname
// that already yields a valid name ("k3sm-" + the lowercased hostname) is left
// exactly as it was; nothing usable at all yields fallbackNodeName.
func nodeNameFromHostname(hostname string) string {
	b := []byte(hostname)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	h := strings.TrimSuffix(strings.TrimRight(string(b), "."), ".local")
	if h == "" {
		h = "node"
	}
	var labels []string
	total := -1
	for raw := range strings.SplitSeq("k3sm-"+h, ".") {
		var sb strings.Builder
		invalidRun := false
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '-' {
				if invalidRun {
					sb.WriteByte('-')
					invalidRun = false
				}
				sb.WriteByte(c)
				continue
			}
			invalidRun = true
		}
		label := strings.Trim(sb.String(), "-")
		if len(label) > 63 {
			label = strings.TrimRight(label[:63], "-")
		}
		if label == "" {
			continue
		}
		if total+1+len(label) > 253 {
			break
		}
		total += 1 + len(label)
		labels = append(labels, label)
	}
	name, err := bootstrap.CanonicalNodeName(strings.Join(labels, "."))
	if err != nil || name == "k3sm" {
		return fallbackNodeName
	}
	return name
}

// gatedLoop is a node loop that is counted in the node's WaitGroup from the
// start, runs only once opened, and can be stopped and waited for
// independently of the node's context. The eviction manager is one: it must
// not start before the node is Ready, and it must have stopped before the
// runtime it acts through is closed.
type gatedLoop struct {
	ctx      context.Context
	cancel   context.CancelFunc
	gate     chan struct{}
	done     chan struct{}
	openOnce sync.Once
	started  bool
}

// newGatedLoop returns a loop whose context is a child of parent.
func newGatedLoop(parent context.Context) *gatedLoop {
	ctx, cancel := context.WithCancel(parent)
	return &gatedLoop{ctx: ctx, cancel: cancel, gate: make(chan struct{}), done: make(chan struct{})}
}

// start launches the loop's goroutine, counted in wg. run is called with the
// loop's context once open is called, unless the loop is stopped first.
func (g *gatedLoop) start(wg *sync.WaitGroup, run func(ctx context.Context)) {
	g.started = true
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(g.done)
		select {
		case <-g.gate:
			run(g.ctx)
		case <-g.ctx.Done():
		}
	}()
}

// open lets the loop run. Idempotent.
func (g *gatedLoop) open() { g.openOnce.Do(func() { close(g.gate) }) }

// stop cancels the loop and waits for it to return, at most timeout. A loop
// that was never started returns at once.
func (g *gatedLoop) stop(timeout time.Duration) {
	g.cancel()
	if !g.started {
		return
	}
	select {
	case <-g.done:
	case <-time.After(timeout):
		slog.Warn("the eviction loop did not stop before the runtime closed", "timeout", timeout)
	}
}

// nodeEventRecorders returns the recorders a node's two Event streams use, both
// spaced by the one spacer: the provider's and Virtual Kubelet's pod
// controller's (vkInner is the recorder VK would otherwise use). Sharing the
// spacer serialises them against one clock, so no two Events of the node can
// take the same name in one microsecond.
func nodeEventRecorders(spacer *provider.EventSpacer, vkInner record.EventRecorder) (providerRec, vkRec record.EventRecorder) {
	return spacer, spacer.Wrap(vkInner)
}
