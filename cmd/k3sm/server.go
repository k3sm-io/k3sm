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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	crdconfig "k3sm.io/apis/config/crd"
	"k3sm.io/darwin-net/pkg/dns"

	"k3sm.io/k3sm/internal/atomicfile"
	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/crdensure"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/hostnet"
	"k3sm.io/k3sm/pkg/install"
	keydeliver "k3sm.io/k3sm/pkg/keystore/deliver"
	"k3sm.io/k3sm/pkg/mlx/operator"
	"k3sm.io/k3sm/pkg/netserve"
	"k3sm.io/k3sm/pkg/nodecred"
	"k3sm.io/k3sm/pkg/policy"
	"k3sm.io/k3sm/pkg/ports"
	"k3sm.io/k3sm/pkg/provider"
	"k3sm.io/k3sm/pkg/registrysvc"
	"k3sm.io/k3sm/pkg/runtimeclass"
	"k3sm.io/k3sm/pkg/status"
	"k3sm.io/k3sm/pkg/update"
)

// serverOptions configures `k3sm server` — the all-in-one control plane + node.
type serverOptions struct {
	workDir string
	// workDirHold is not a flag: it is the work-dir lock this start took for its
	// orphan reap (reapThenAdmitServerStart), handed to the executor's Config by
	// serverExecutorConfig so the lock is held without a gap until Stop.
	workDirHold *executor.WorkDirHold
	// clearCrashLoop clears the crash-loop record and exits instead of serving.
	clearCrashLoop bool
	nodeName       string
	// nodeIP is the node's advertised InternalIP and nothing else. A non-loopback
	// value is aliased on lo0 by the pod network, so it must be an address this
	// node answers for inside its pod range (on a mesh server, leave it at the
	// default and the mesh path advertises --mesh-ip). It is never the etcd peer
	// address: that is etcdPeerIP, a LAN address that is already on an interface
	// and must never be aliased on lo0.
	nodeIP string
	meshIP string // wireguard mesh IP; set => multi-node worker-join supervisor
	// tlsSANs are the --tls-san extra apiserver serving-certificate names,
	// validated by checkServerTLSSANs at start, on every topology.
	tlsSANs tlsSANList
	// etcdPeerIP is the embedded-etcd member's peer address (--etcd-peer-ip): this
	// server's LAN address, which the peer listener binds and every other server
	// dials. Required in the etcd posture and by --cluster-reset; unused otherwise.
	etcdPeerIP string
	podRoot    string
	// logs is the container-log flag group, passed through to the in-process node.
	logs     containerLogOptions
	rtName   string
	dnsShim  string
	pathShim string
	apiPort  int
	kinePort int // kine (etcd shim) listen port; per-server, so two control planes on one host never share a datastore
	// kubeletPort is the port the in-process node serves the kubelet HTTP API
	// (logs/exec/stats) on. Per-server for the same reason kinePort is: it is a
	// singleton listener, so two control planes on one Mac cannot both have the
	// default. Only the PORT is configurable: the address is the node's own
	// InternalIP (resolveKubeletEndpoint), never the wildcard, and the API's
	// auth posture is untouched.
	kubeletPort int
	// schedulerPort / controllerManagerPort are the two co-located control-plane
	// components' secure-serving ports. Per-server for the same reason as the
	// two above — each is a singleton listener — and they were the LAST fixed
	// ones, so with these a second control plane on one Mac contends for nothing.
	// Only the PORT is configurable: both components stay bound to loopback,
	// which executor.LoopbackServingArgs renders and does not take from here.
	schedulerPort         int
	controllerManagerPort int
	clusterIP             string // DNS VIP the per-node resolver binds + pods resolve against
	domain                string
	network               string // host-network backend: auto (default) | none | direct | helper
	// nodePortAddresses is --nodeport-addresses: where this server's NodePort
	// listeners bind (empty = every interface).
	nodePortAddresses string
	// lbPrivilegedPorts is --lb-privileged-ports: the LoadBalancer ports below
	// 1024 this node's netd may bind on the node's own address while LAN access
	// is off. This daemon only validates it; netd reads it from its own plist,
	// which the installer renders from this recorded argument.
	lbPrivilegedPorts string
	// updateReleaseBase is --update-release-base: the release index the
	// managed update reads instead of GitHub's (a mirror, a test environment). Empty is
	// GitHub's; it is validated after the flags parse (releaseBase).
	updateReleaseBase string

	// clusterInit / serverJoin select the embedded-etcd HA posture (see
	// etcdPosture): --cluster-init forms a new etcd cluster on this server,
	// --server-join adds this server to an existing one as a learner. Neither is
	// the single-node kine posture. They are mutually exclusive.
	clusterInit bool
	serverJoin  bool
	// clusterReset turns this server's existing etcd member into a one-member
	// cluster and exits; it never starts the daemon (executor.ClusterReset).
	clusterReset bool
	// etcdPeerPort / etcdMetricsPort are the etcd member's peer (node IP) and
	// metrics (loopback) listener ports. Per-server for the same reason as the
	// other singleton ports: two members on one host each need their own.
	etcdPeerPort    int
	etcdMetricsPort int
	// etcdSnapshotCron, etcdSnapshotRetention and etcdDisableSnapshots are the
	// scheduled etcd snapshot (k3s's flags and defaults). Read in the etcd posture
	// only: a single-server SQLite datastore has no schedule, as in k3s.
	etcdSnapshotCron      string
	etcdSnapshotRetention int
	etcdDisableSnapshots  bool
	// etcdSnapshotCompress writes each scheduled snapshot as a zip archive.
	etcdSnapshotCompress bool
	joinServer           string // an existing server's LAN address: the CA bundle and the etcd member route (HA server-join)
	token                string // static admin bearer token (standalone) or the server-class join token (HA server-join)
	// tokenFile is a file holding that token, read once at start. It is how the
	// INSTALLED daemon is given its static admin token: the value never appears
	// on the argv a plist publishes. See resolveTokenFile.
	tokenFile string

	// allowPlaintextSecretsDelivery lets the keystore delivery reconciler
	// write Secrets while secrets encryption is off. Read once, at start.
	allowPlaintextSecretsDelivery bool
	psaEnforceBaseline            bool // flip the PSA cluster-default enforce level privileged→baseline (the baseline-enforce cutover; default = warn-only)

	ingressHTTPPort  int // ingress HTTP listener port, bound on the wildcard (0 disables; 80 = production, an explicit high port = integration tier)
	ingressHTTPSPort int // ingress HTTPS listener port (same contract as ingressHTTPPort; 443 = production)

	// registryPort is the loopback port the server's OCI image registry serves
	// on, executor.DefaultRegistryPort unless set. The registry is the cluster's
	// one image store, so it runs by default; 0 opts out.
	registryPort int
	// registryNodePort is --registry-node-port: the NodePort the flat
	// registry-k3sm Service is also exposed on, so a tool off the cluster
	// reaches the registry at <any node>:<port>. 0, the default, exposes none.
	registryNodePort int
	// registryQuota is --registry-quota, repeatable: the registry's byte quota
	// per artifactType, enforced at manifest push.
	registryQuota registrysvc.QuotaFlag
}

// executorConfig renders the control-plane Config these flags describe. It is
// PURE and lives outside runServer for one reason: every port on it is a
// singleton listener that a second control plane on the same Mac has to be able
// to move, and a flag that is parsed but never assigned here reproduces that
// defect exactly — an operator-supplied port silently replaced by the default,
// with the collision surfacing as whichever component loses the bind. runServer
// fills the rest of the Config (payload dir, datastore, mesh) from the
// environment, which is not testable this way and not what keeps colliding.
func (opts serverOptions) executorConfig(logger *slog.Logger) executor.Config {
	return executor.Config{
		WorkDir:               opts.workDir,
		APIServerPort:         opts.apiPort,
		KinePort:              opts.kinePort,
		SchedulerPort:         opts.schedulerPort,
		ControllerManagerPort: opts.controllerManagerPort,
		NodeIP:                opts.nodeIP,
		// false ships baseline-WARN; true is the enforce cutover (see the
		// flag comment above — executor.Config.PSAEnforceBaseline is the single seam).
		PSAEnforceBaseline: opts.psaEnforceBaseline,
		Etcd:               opts.etcdConfig(),
		Logger:             logger,
	}
}

// etcdPosture reports whether these flags select the embedded-etcd HA posture. It is
// the ONE predicate every HA decision in `k3sm server` derives from — the encryption
// refusal, the etcd CA population, the bootstrap-bundle route and publish — so no two
// of them can disagree about whether this server is HA.
func (opts serverOptions) etcdPosture() bool {
	return opts.clusterInit || opts.serverJoin
}

// role is this server's CA mint role, derived from --server-join alone: a server
// that joined an HA control plane never mints a CA (certs.RoleJoined), with or
// without --server; every other server is a mint authority.
func (opts serverOptions) role() certs.Role {
	if opts.serverJoin {
		return certs.RoleJoined
	}
	return certs.RoleMintAuthority
}

// posture is the CA posture of these flags, from the one HA predicate: the etcd
// posture needs the etcd CA pair as well.
func (opts serverOptions) posture() certs.Posture {
	if opts.etcdPosture() {
		return certs.PostureEtcd
	}
	return certs.PostureKine
}

// etcdConfig renders the executor's etcd block for these flags: nil in the kine
// posture. The member name is the canonical node name, and the peer address is
// --etcd-peer-ip (the LAN address). It is deliberately NOT --node-ip: that flag is
// the node's advertised address, which the pod network aliases on lo0, and a LAN
// address aliased there is refused by netd's policy (it is outside the node's pod
// range) and would shadow the interface that actually carries it. A
// --cluster-reset with neither role flag is treated as an init member: a reset
// makes a one-member cluster either way.
func (opts serverOptions) etcdConfig() *executor.EtcdConfig {
	role := executor.EtcdRole(0)
	switch {
	case opts.serverJoin:
		role = executor.EtcdJoin
	case opts.clusterInit, opts.clusterReset:
		role = executor.EtcdInit
	default:
		return nil
	}
	return &executor.EtcdConfig{
		Role:        role,
		Name:        opts.nodeName,
		PeerIP:      opts.etcdPeerIP,
		PeerPort:    opts.etcdPeerPort,
		MetricsPort: opts.etcdMetricsPort,
		Snapshots:   opts.etcdSnapshotSchedule(),
	}
}

// etcdSnapshotSchedule renders the scheduled-snapshot block: nil with
// --etcd-disable-snapshots, and nil for an expression validateEtcdSnapshotFlags
// would have refused (it runs before any config is built).
func (opts serverOptions) etcdSnapshotSchedule() *executor.EtcdSnapshotSchedule {
	if opts.etcdDisableSnapshots {
		return nil
	}
	cron, err := executor.ParseCron(opts.etcdSnapshotCron)
	if err != nil {
		return nil
	}
	return &executor.EtcdSnapshotSchedule{Cron: cron, Retention: opts.etcdSnapshotRetention, Compress: opts.etcdSnapshotCompress}
}

// etcdSnapshotFlagsChanged reports whether any scheduled-snapshot flag differs from
// its default.
func (opts serverOptions) etcdSnapshotFlagsChanged() bool {
	return opts.etcdDisableSnapshots || opts.etcdSnapshotCompress ||
		opts.etcdSnapshotRetention != executor.DefaultEtcdSnapshotRetention ||
		strings.Join(strings.Fields(opts.etcdSnapshotCron), " ") != executor.DefaultEtcdSnapshotCron
}

// validateEtcdSnapshotFlags refuses a schedule that cannot run: an expression that
// does not parse or never fires, or a retention below one. It checks them in every
// posture, because a typo is worth stopping even where the schedule is not read.
func (opts serverOptions) validateEtcdSnapshotFlags() error {
	if _, err := executor.ParseCron(opts.etcdSnapshotCron); err != nil {
		return fmt.Errorf("--etcd-snapshot-schedule-cron: %w", err)
	}
	if opts.etcdSnapshotRetention < 1 {
		return fmt.Errorf("--etcd-snapshot-retention %d: %w", opts.etcdSnapshotRetention, executor.ErrEtcdSnapshotRetention)
	}
	return nil
}

// logEtcdSnapshotPosture says once, at start, when the snapshot flags are not
// read: in the kine posture (k3s takes no scheduled snapshot of a SQLite datastore
// either) or with the schedule turned off.
func (opts serverOptions) logEtcdSnapshotPosture(logger *slog.Logger) {
	switch {
	case !opts.etcdPosture() && opts.etcdSnapshotFlagsChanged():
		logger.Info("the etcd snapshot flags are ignored: scheduled snapshots are an embedded etcd feature, and a single-server SQLite datastore is backed up with `k3sm snapshot save`")
	case opts.etcdPosture() && opts.etcdDisableSnapshots:
		logger.Info("scheduled etcd snapshots are off (--etcd-disable-snapshots); take them with `k3sm snapshot save`")
	}
}

// validateEtcdFlags refuses the HA flag combinations that cannot describe a server,
// before any state is touched: --cluster-init with --server-join; either one (or
// --cluster-reset) without a non-loopback --etcd-peer-ip, which the member advertises
// to its peers as its own address; --etcd-peer-ip outside that posture, where nothing
// reads it; and a --node-ip equal to the peer address, which puts the LAN address on
// --node-ip and would have the pod network alias the LAN address
// on lo0 at every start.
func (opts serverOptions) validateEtcdFlags() error {
	if opts.clusterInit && opts.serverJoin {
		return errors.New("--cluster-init and --server-join are mutually exclusive: --cluster-init forms a new etcd cluster on this server, --server-join adds it to an existing one")
	}
	if !opts.etcdPosture() && !opts.clusterReset {
		if opts.etcdPeerIP != "" {
			return errors.New("--etcd-peer-ip needs --cluster-init, --server-join or --cluster-reset: it is the embedded etcd member's peer address, and a single-server control plane runs no etcd member")
		}
		return nil
	}
	ip := net.ParseIP(opts.etcdPeerIP)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		hint := ""
		if n := net.ParseIP(opts.nodeIP); n != nil && !n.IsLoopback() && !n.IsUnspecified() {
			hint = fmt.Sprintf("; --node-ip %s no longer carries the etcd peer address, pass this server's LAN address as --etcd-peer-ip instead", opts.nodeIP)
		}
		return fmt.Errorf("%w (got --etcd-peer-ip %q; the etcd peer listener binds this address and every other server dials it%s)", executor.ErrEtcdNeedsNodeIP, opts.etcdPeerIP, hint)
	}
	if n := net.ParseIP(opts.nodeIP); n != nil && n.Equal(ip) {
		return fmt.Errorf("--node-ip %s is the etcd peer address: --node-ip is the node's advertised address, which the pod network aliases on lo0, and a LAN address must never be aliased there. Drop --node-ip (a mesh server advertises its --mesh-ip) and keep the LAN address on --etcd-peer-ip only", opts.nodeIP)
	}
	return nil
}

// deniedLocalPorts is the set of loopback TCP ports every confined pod's sandbox
// on this node denies connect() to. It is a METHOD, not a literal at each use,
// because the set has exactly two consumers that must never disagree: the node's
// provider config (nodeOptions.deniedLocalPorts, which becomes each pod's SBPL)
// and the cluster admission policy that rejects a Service published on one of
// these ports (policy.EnsureRejectServiceDeniedLocalPort). A second literal is how
// the guard and the thing it guards drift: the policy would reject Services on a
// port nothing denies, while the port that IS denied stayed publishable.
//
// It is the datastore's loopback client port (--kine-port: kine's plaintext socket,
// or in the etcd posture the etcd member's TLS client listener), which no pod has
// any business reaching, and in the etcd posture also the member's loopback metrics
// listener (--etcd-metrics-port): plain HTTP with no authentication, describing the
// datastore. The peer port is not here: it listens on the node IP, not loopback,
// and requires a peer-CA certificate no pod can read.
func (opts serverOptions) deniedLocalPorts() []int {
	if opts.etcdPosture() {
		return []int{opts.kinePort, opts.etcdMetricsPort}
	}
	return []int{opts.kinePort}
}

// registerServerFlags binds `k3sm server`'s flags onto fs and returns the error
// (if any) from resolving the posture-aware --work-dir DEFAULT, which the caller
// surfaces after Parse so an explicit --work-dir can still override it.
//
// It is a function rather than an inline block in runServer for the same reason
// registerAgentFlags is: the REGISTERED SURFACE is then assertable without
// parsing argv through a live bring-up — including the negative assertions,
// which are the ones that cannot be written any other way. The dev-only
// guest-artifact directory override is exactly such a negative
// (TestGuestArtifactsDirOverrideIsDevOnly): a flag whose absence is the
// requirement can only be checked against the real flag set.
func registerServerFlags(fs *flag.FlagSet, opts *serverOptions) error {
	// The work-dir default is POSTURE-AWARE (decoupled from the root-only
	// DefaultWorkDir const): root → /var/lib/k3sm/server, the unprivileged _k3sm
	// control plane → <home>/server (the root const would EACCES). A resolve error
	// (unprivileged with no home) is surfaced after Parse so an explicit --work-dir
	// can still override it.
	defaultWorkDir, workDirErr := executor.ResolveWorkDir()
	fs.StringVar(&opts.workDir, "work-dir", defaultWorkDir, "control-plane state root (binaries, kine DB, certs, kubeconfig); posture-aware default")
	fs.StringVar(&opts.nodeName, "node-name", defaultNodeName(), "node name to register")
	fs.BoolVar(&opts.clearCrashLoop, "clear-crashloop", false, "clear the crash-loop record under --work-dir and exit 0 instead of serving; a parked daemon then exits and launchd starts a clean boot")
	fs.StringVar(&opts.nodeIP, "node-ip", "127.0.0.1", "node InternalIP to advertise (the default loopback runs a single server with the apiserver endpoint reconciler off); a non-loopback value is aliased on lo0 by the pod network, so it must lie in this node's pod range (leave it at the default on a mesh server: the node then advertises --mesh-ip). Never the etcd peer address: that is --etcd-peer-ip")
	fs.StringVar(&opts.meshIP, "mesh-ip", "", "wireguard mesh IP to bind the apiserver + worker-join supervisor on (enables multi-node join; empty = single-node)")
	fs.Var(&opts.tlsSANs, install.TLSSANFlag, tlsSANUsage)
	fs.String("kubeconfig-name", "", "the name k3sm install --kubeconfig-name merged the admin kubeconfig under; recorded in the daemon's arguments for k3sm kubectl and uninstall --purge, and unused by the server itself")
	fs.StringVar(&opts.podRoot, "pod-root", "", "runtimed on-disk root (image cache + pod dirs); empty derives <work-dir parent> so the SBPL work-dir resides under the daemon home — set this to move PVCs off /Users, which the sandbox always denies")
	registerContainerLogFlags(fs, &opts.logs)
	addRuntimeFlag(fs, &opts.rtName)
	fs.StringVar(&opts.dnsShim, "dns-shim", "", "getaddrinfo DNS shim dylib path (runtimed runtime only)")
	fs.StringVar(&opts.pathShim, "path-shim", "", "path-rebase DYLD shim dylib path (runtimed runtime only)")
	fs.IntVar(&opts.apiPort, "api-port", executor.DefaultAPIServerPort, "apiserver secure port")
	// The datastore port is per-SERVER, not per-host: two control planes on one Mac
	// sharing it is not a bind contest but a silent datastore takeover — the second
	// server finds the port already serving and comes up healthy against the first
	// server's database. The executor refuses that outright; this flag is how a
	// second control plane on the same host gets a datastore of its own.
	fs.IntVar(&opts.kinePort, "kine-port", executor.DefaultKinePort, "kine (etcd shim) listen port on 127.0.0.1 — every control plane on a host needs its own")
	fs.StringVar(&opts.nodePortAddresses, nodePortAddressesFlag, "", nodePortAddressesUsage)
	fs.StringVar(&opts.lbPrivilegedPorts, dataroot.LBPrivilegedPortsFlag, dataroot.DefaultLBPrivilegedPorts, lbPrivilegedPortsUsage)
	fs.StringVar(&opts.updateReleaseBase, update.ReleaseBaseFlag, "", releaseBaseUsage)
	// The node's kubelet-API port. Same per-server reasoning as --kine-port, one
	// process further down the bring-up: a second server on the default port gets
	// a healthy control plane and then a node that dies with "listen tcp :10250:
	// bind: address already in use". This renumbers the LISTENER ONLY; it does not
	// change the bind address or the API's authn posture.
	fs.IntVar(&opts.kubeletPort, "kubelet-port", ports.KubeletAPIPort, "kubelet HTTP API (logs/exec/stats) listen port — every node on a host needs its own")
	// The scheduler's and controller-manager's secure ports, the last two fixed
	// singletons in a server's listener set. A second server on the defaults gets
	// a healthy apiserver and then a controller-manager that dies on the bind —
	// which surfaces downstream as a namespace bootstrap that never
	// completes, because nothing was running the service-account controller.
	// These flags renumber loopback listeners; they cannot publish one.
	fs.IntVar(&opts.schedulerPort, "scheduler-port", executor.DefaultSchedulerPort, "kube-scheduler secure-serving port on 127.0.0.1 — every control plane on a host needs its own")
	fs.IntVar(&opts.controllerManagerPort, "controller-manager-port", executor.DefaultControllerManagerPort, "kube-controller-manager secure-serving port on 127.0.0.1 — every control plane on a host needs its own")
	// Pod Security Admission. The SHIPPED default is baseline-WARN only (enforce stays
	// privileged; warn=baseline + audit=restricted — audit-observable, zero
	// rejection). This flag is the documented, REVERSIBLE cutover MECHANISM for the
	// baseline-enforce flip: set it only after a pre-flight scan proves the cluster
	// clean; dropping the flag reverts the posture on the next boot. It is an operator argv toggle of a single apiserver config
	// value, not a runtime feature-flag code path.
	fs.BoolVar(&opts.allowPlaintextSecretsDelivery, keydeliver.AllowPlaintextFlag, false, "deliver keystore entries as Secrets even while secrets encryption is off, so they are stored in plaintext in the datastore (read at start; see k3sm keys deliver)")
	fs.BoolVar(&opts.psaEnforceBaseline, "psa-enforce-baseline", false, "flip the cluster-wide Pod Security Admission default ENFORCE level from privileged to baseline (the baseline-enforce cutover; the shipped default is baseline-warn only)")
	// Ingress listener ports. 80/443 is the production posture; an EXPLICIT
	// high-port pair (e.g. 8080/8443) is the integration-tier mode. There is
	// deliberately NO silent fallback between the two — a failed bind is logged and
	// boundedly retried, never re-ported. The listeners bind the WILDCARD; a
	// privileged port goes through the root netd helper when one is present
	// (netd authorizes it against the canonical kube-system/k3sm-ingress Service),
	// a high port binds in-process. They are started BEFORE svclb so they win a
	// contest for these ports against a user LoadBalancer Service declaring them.
	fs.IntVar(&opts.ingressHTTPPort, "ingress-http-port", 80, "ingress HTTP listener port, bound on ALL interfaces (80 = production; an explicit high port is the integration-tier mode; 0 disables the HTTP listener)")
	fs.IntVar(&opts.ingressHTTPSPort, "ingress-https-port", 443, "ingress HTTPS listener port, bound on ALL interfaces (443 = production; an explicit high port is the integration-tier mode; 0 disables the HTTPS listener)")
	// The server's OCI image registry (pkg/registrysvc), ON by default: it is
	// the cluster's one image store. It binds LOOPBACK ONLY and that is not
	// configurable; the cluster reaches it through the HTTPS relay as
	// registry-k3sm:6450. `k3sm dev` runs it on a per-instance allocated port.
	fs.IntVar(&opts.registryPort, "registry-port", executor.DefaultRegistryPort, "the cluster's OCI image registry port on 127.0.0.1, also served over HTTPS to the cluster as registry-k3sm:"+strconv.Itoa(registrysvc.FlatServicePort)+" (0 disables)")
	// The opt-in NodePort for that registry. It makes registry-k3sm a NodePort
	// Service whose backend is still the relay, so the push gate answers there:
	// reads are anonymous to anyone who can reach a node, writes need a token.
	fs.IntVar(&opts.registryNodePort, "registry-node-port", 0, "also expose the cluster's registry on this `port` in the NodePort range "+ports.NodePortRange()+", so a tool on a Mac reaches it at <any node>:<port> over HTTPS under the cluster CA. Reads there are anonymous to anyone who can reach a node; pushes need a token from k3sm registry token. 0, the default, exposes none")
	fs.Var(&opts.registryQuota, registrysvc.QuotaFlagName, "a byte quota for one artifact type in the cluster's registry, as `<artifactType>=<bytes>`; repeat it per type. A push that would take the type's stored layers past it is refused. None by default")
	fs.StringVar(&opts.clusterIP, "dns-vip", "10.43.0.10", "cluster DNS VIP the per-node resolver binds and pods resolve against")
	fs.StringVar(&opts.domain, "cluster-domain", dns.DefaultClusterDomain, "cluster DNS domain")
	fs.StringVar(&opts.network, "network", hostnet.NetworkAuto, "host-network backend: auto (root→direct, unprivileged→netd helper +probe) | none (control-plane-only, no datapath/probe) | direct (force lo0, root) | helper (force netd helper)")
	// Embedded etcd HA (the k3s shape). --cluster-init forms a new etcd cluster on
	// this server; --server-join (with --server and a server-class --token) adds this
	// server to an existing one as a learner that is then promoted. Either needs a
	// non-loopback --etcd-peer-ip: the member's peer listener binds it. It is a flag
	// of its own because the peer address is a LAN address already on an interface,
	// while --node-ip is the node's advertised address that the pod network aliases
	// on lo0; one flag carrying both crash-looped every HA server at its pod-network
	// startup reconcile. There is no external-datastore flag; a retired one fails as
	// an unknown flag.
	fs.BoolVar(&opts.clusterInit, "cluster-init", false, "form a new embedded etcd HA control plane on this server (requires a non-loopback --etcd-peer-ip); a restart of an existing member is unaffected")
	fs.BoolVar(&opts.serverJoin, "server-join", false, "join an existing embedded etcd HA control plane (requires a non-loopback --etcd-peer-ip); with --server it also fetches the identical-CA bundle from an existing server")
	fs.StringVar(&opts.etcdPeerIP, "etcd-peer-ip", "", "this server's LAN address, which the embedded etcd member's peer listener binds and every other server dials (embedded etcd HA and --cluster-reset only; not loopback). It is never aliased on lo0 and is not the node's advertised address (--node-ip)")
	fs.BoolVar(&opts.clusterReset, "cluster-reset", false, "turn this server's existing etcd member into a one-member cluster that keeps its data, then exit; refused while the server is running. Restart the server normally afterwards")
	fs.IntVar(&opts.etcdPeerPort, "etcd-peer-port", executor.DefaultEtcdPeerPort, "etcd peer listener port on --etcd-peer-ip (embedded etcd HA only) — every member on a host needs its own")
	fs.IntVar(&opts.etcdMetricsPort, "etcd-metrics-port", executor.DefaultEtcdMetricsPort, "etcd metrics listener port on 127.0.0.1 (embedded etcd HA only) — every member on a host needs its own")
	// Scheduled etcd snapshots: k3s's three flags with k3s's defaults. Each server
	// snapshots its own member into <work-dir>/db/snapshots.
	fs.StringVar(&opts.etcdSnapshotCron, "etcd-snapshot-schedule-cron", executor.DefaultEtcdSnapshotCron, "when to take a scheduled etcd snapshot, as a five-field cron expression in local time (embedded etcd HA only)")
	fs.IntVar(&opts.etcdSnapshotRetention, "etcd-snapshot-retention", executor.DefaultEtcdSnapshotRetention, "how many of this server's scheduled etcd snapshots to keep; manual snapshots are never removed (embedded etcd HA only)")
	fs.BoolVar(&opts.etcdDisableSnapshots, "etcd-disable-snapshots", false, "take no scheduled etcd snapshots (embedded etcd HA only)")
	fs.BoolVar(&opts.etcdSnapshotCompress, "etcd-snapshot-compress", false, "write each scheduled etcd snapshot as a zip archive named <name>.zip; retention counts compressed and plain snapshots alike (embedded etcd HA only)")
	// HA server-join: a SECOND control-plane server reconstructs the identical
	// cluster + signing CAs from the first server's AES-256-GCM bundle. --token is the
	// SERVER-class token (off argv via $K3SM_TOKEN, like the agent).
	fs.StringVar(&opts.joinServer, "server", "", "an existing server's LAN address (its --etcd-peer-ip): the joining server fetches the identical-CA bootstrap bundle from it and, on its first start, is added to the etcd cluster through it (HA server-join; requires --server-join and --token or --token-file)")
	fs.StringVar(&opts.token, "token", os.Getenv("K3SM_TOKEN"), "server-class join token (K10<caHash>::server:<secret>) for the HA server-join (or $K3SM_TOKEN)")
	// The static admin token as a FILE, and the only way the installed daemon is
	// given one. A LaunchDaemon plist is read by launchd as root but the token on
	// its argv was readable by every account on the Mac — in the plist, in `ps`,
	// and in launchd's own job description — and this one authenticates as
	// system:masters. `k3sm install` stages the value at <data-root>/server/token
	// (0600, owned by the daemon's user) and renders this flag pointing at it.
	//
	// With --server-join the file holds the server-class JOIN token instead, the
	// same value --token would carry: `k3sm install --server-join` stages it at
	// <data-root>/server/join-token and renders this flag pointing there, because
	// that credential reconstructs every cluster CA and must stay off the argv
	// just as the admin token does.
	fs.StringVar(&opts.tokenFile, "token-file", "", "a file holding this server's token, read once at start and preferred over --token and $K3SM_TOKEN: the static admin token, or with --server-join the server-class join token. It must not be group- or world-readable. This is how a supervised server is given its token: the daemon is told where the token is and never what it is")
	registerExtraServerFlags(fs)
	return workDirErr
}

// refuseShadowedWorkDir refuses to bring the control plane up when workDir sits
// directly inside a data root that /etc/fstab declares as a mount point but
// which is not mounted — the installed posture, <dataRoot>/server. Coming up
// there means creating the datastore in the bare mountpoint on the boot disk,
// so the cluster silently loses every object on the real volume; refusing costs
// a restart once the volume is mounted.
//
// The cheap containment test comes first: a work-dir outside the data root (a
// --work-dir override, the unprivileged <home>/server dev posture) is none of
// this function's business and does not even read /etc/fstab. An inspection
// error is not a refusal — EnsureWorkDirWritable reports the real failure.
func refuseShadowedWorkDir(fsys dataroot.FS, workDir, dataRoot string) error {
	if filepath.Dir(filepath.Clean(workDir)) != filepath.Clean(dataRoot) {
		return nil
	}
	st, err := dataroot.Read(fsys, dataRoot)
	if err != nil {
		return nil
	}
	if st.Shadowed() {
		return dataroot.Refusal(dataRoot)
	}
	return nil
}

// runServer brings up the control plane (via the executor) and a Virtual Kubelet
// node in one process, then hosts darwin-net's Service proxy + per-node DNS resolver +
// DNS shim and provisions the os=darwin admission policy. It blocks until
// interrupted, then shuts the control plane down cleanly.
//
// It is the orchestrator only: provisioning lives in serverprovision.go and each
// post-bring-up phase in serverphases.go. Every defer stays here, in bring-up
// order, so the teardown order is read off this one body (LIFO).
func runServer(args []string) (err error) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	opts := serverOptions{}
	workDirErr := registerServerFlags(fs, &opts)
	_ = fs.Parse(args)

	logger := newDaemonLogger(os.Stderr, slog.LevelInfo)

	// Free refusals, the crash-loop breaker and the `--network` backend.
	breaker, mode, done, err := preflightServer(&opts, workDirErr, logger)
	if done || err != nil {
		return err
	}

	stopCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM) // never rebound (cancelledByStop)
	defer stop()
	encryptionConfig, done, err := reapThenAdmitServerStart(stopCtx, &opts, breaker, mode, logger) // may PARK; Release is a no-op once Start adopts
	defer func() { _ = opts.workDirHold.Release() }()
	if done || err != nil {
		return err
	}

	// 1. Control plane (child-process executor). Stop tears it down in reverse.
	cfg, pki, err := provisionControlPlane(stopCtx, &opts, encryptionConfig, logger)
	if err != nil {
		return err
	}
	// 1b. The mesh IP must answer here before the apiserver binds it (fail-fast, unlike the mesh enrol at 2b).
	if err = ensureMeshIPAlias(stopCtx, opts.meshIP, mode, logger); err != nil {
		return err
	}

	// A control-plane child that dies after bring-up must take this process with
	// it, or launchd's restart-on-EXIT KeepAlive never fires (componentExitHandler).
	ctx, crashCancel := context.WithCancel(stopCtx)
	defer crashCancel()
	var crashedComponent atomic.Pointer[string]
	var cpProbe supervisedProbe // filled by startControlPlane once the executor exists
	cfg.OnComponentExit = componentExitHandler(&crashedComponent, breaker, &cpProbe, crashCancel, logger)
	// A crash cancels ctx, so most errors below would be a bare "context canceled"
	// (and startNode's a nil). Rewriting err here, once, names the crashed
	// component on every return path after this point (componentExitHandler).
	defer func() {
		name := crashedComponent.Load()
		if name == nil {
			return
		}
		if err == nil {
			err = fmt.Errorf("control-plane component %q exited; restarting the daemon", *name)
			return
		}
		err = fmt.Errorf("control-plane component %q exited; restarting the daemon: %w", *name, err)
	}()

	// The control-plane node's mesh teardown handle, declared and deferred HERE —
	// BEFORE the control plane's own shutdown defer below — so LIFO runs it LAST,
	// once exec.Stop has signalled and reaped every component. The order is not
	// cosmetic: in the mesh posture the apiserver BINDS and advertises the mesh IP,
	// so tearing the utun and its alias down first would pull the interface out
	// from under a control plane that is still draining.
	// It stays a no-op until step 2b's enroll assigns it, and forever under
	// `--network none`, so registering it this early costs nothing.
	meshDown := meshTeardown(noMeshTeardown)
	defer func() { meshTeardownOnExit(ctx, meshDown, logger) }()

	// The HA etcd member route, then the supervised executor (startControlPlane).
	plan, exec, err := startControlPlane(ctx, stopCtx, opts, mode, cfg, pki, breaker, &cpProbe, logger)
	if err != nil {
		return err
	}
	// The control-plane teardown, as a stage that OVERLAPS the node's embedded
	// runtime close instead of queueing behind it: the node fires cpStop.begin at
	// the very start of its own teardown (nodeOpts.onExitBegin below), and this
	// defer waits for what that began. If the node never got that far — a bring-up
	// that failed before startNode's teardown ran — finish runs the stop itself,
	// which is exactly what this defer did before. Its budget is still
	// executor.StopBound, one named stage of the plist's ExitTimeOut, which
	// pkg/install derives from that same symbol; see exitoverlap.go.
	cpStop := newControlPlaneStopper(ctx, exec.Stop, logger)
	defer func() {
		// A wait that timed out has already reported itself, with the stage and the
		// launchd consequence in its fields; logging it again here would double-report
		// one event under two messages.
		if err := cpStop.finish(); err != nil && !errors.Is(err, errControlPlaneStopTimeout) {
			logger.Error("control-plane shutdown", "err", err)
		}
	}()
	logger.Info("k3sm control plane healthy", "kubeconfig", exec.Kubeconfig())
	// A bring-up that stays healthy for the whole window resets the breaker;
	// a crash before then leaves the record for the count (see crashBreaker).
	healthyReset := time.AfterFunc(executor.CrashLoopWindow, breaker.resetIfHealthy)
	defer healthyReset.Stop()
	// 2. Client for the post-bring-up provisioning + Service watch.
	restCfg, cs, err := rootCheckedClient(exec.Kubeconfig())
	if err != nil {
		return fmt.Errorf("load kubeconfig: %w", err)
	}
	// 2a. The MeshPeer CRD, FAIL-CLOSED; 2a/2b precede step 3 (see enrollServerMesh).
	if err = ensureMeshPeerCRD(ctx, opts.meshIP, func() (crdensure.CRDClient, error) {
		return apiextensionsclient.NewForConfig(restCfg)
	}, logger); err != nil {
		return err
	}
	// 2b. This server joins its own mesh through the ONE shared enroller.
	sm, err := enrollServerMesh(ctx, plan, restCfg, cs, exec.Kubeconfig(), meshDown, logger)
	meshDown = sm.down
	if err != nil {
		return err
	}
	// 3–3c. Admission policies, the fail-closed RBAC graph, the embedded add-ons.
	stopPolicyRetry, err := provisionServerCluster(ctx, plan, restCfg, cs, logger)
	if err != nil {
		return err
	}
	defer timedTeardownStep(logger, "policy-retry", stopPolicyRetry)
	defer timedTeardownStep(logger, "add-on-regate", startEmbeddedAddons(ctx, plan, restCfg, cs, logger))
	// Helm controller, manifest dir, keystore delivery; each starts now (defer args run now) and stops before exec.Stop (LIFO). This release does not serve the keystore's user socket (startKeystoreSocket stays unwired).
	defer timedTeardownStep(logger, "helm-controller", startHelmController(ctx, plan, restCfg, cs, logger))
	defer timedTeardownStep(logger, "manifest-dir", startManifestDir(ctx, restCfg, cs, logger))
	defer timedTeardownStep(logger, "keystore-delivery", startKeystoreDelivery(ctx, plan, cs, logger))
	vmCapable := vmBackendAvailable() // can this node host vm guests? (3d registry, 4c datapath)
	// 3d. The ingest registry; torn down EARLY, on cpStop's lane, and the defer is its backstop.
	stopRegistry, registryPuller := startServerRegistry(ctx, plan, restCfg, cs, vmCapable, cpStop, logger)
	defer timedTeardownStep(logger, "ingest-registry-backstop", stopRegistry)
	net, nodeAddressing, err := startServerDatapath(ctx, plan, restCfg, cs, sm, vmCapable, logger) // 4c. Service proxy + DNS
	if err != nil {
		return err
	}
	// 4d. The worker-join supervisor; its stop closes the HA etcd admin client.
	defer timedTeardownStep(logger, "etcd-admin-close", startJoinSupervisor(ctx, plan, cs, sm, logger))
	// 4e/4f. Each stop drains before exec.Stop's defer (LIFO runs it first).
	stopProvisioner := startProvisioner(ctx, plan, cs, logger)
	defer timedTeardownStep(logger, "provisioner", stopProvisioner)
	mlxGPU, stopOperators := startServerOperators(ctx, plan, restCfg, cs, logger)
	defer timedTeardownStep(logger, "server-operators", stopOperators)
	if sm.dataPathRefused != nil { // this server's pod range is not its own
		return parkServerDataPath(ctx, opts, sm.dataPathRefused, logger)
	}
	nodeOpts, err := serverNodeOptions(plan, restCfg, nodeAddressing,
		serverNodeWiring{net: net, mlxGPU: mlxGPU, cpStop: cpStop, registryPuller: registryPuller}, logger)
	if err != nil {
		return err
	}
	// 4g/4h, 5's label repair, the aggregated APIs (prepareServerNode); the crash check above covers startNode.
	stopAPIs, err := prepareServerNode(ctx, plan, restCfg, cs, nodeOpts, logger)
	if err != nil {
		return err
	}
	defer timedTeardownStep(logger, "aggregated-apis", stopAPIs)
	return startNode(ctx, nodeOpts)
}

// startServerDatapath is step 4c: it hosts the node-local datapath — darwin-net's
// Service proxy (exempted from the DNS VIP, which the per-node resolver below
// owns) + the per-node cluster DNS resolver bound to the DNS VIP + the pod
// DNSConfig the shim consumes. The NetdSocket routes the proxy/resolver privileged
// lo0/port ops through the root helper when unprivileged (empty in root mode →
// direct ops); Disabled (--network none) runs no datapath. It returns the Server
// and the addressing half of the in-process node's options.
//
// MeshEgressIP and PeerMeshEgressIPs are seeded from step 2b's enroll. The
// dialer's source bind is DESTINATION-SCOPED (darwin-net binds it only for a
// destination inside the cluster pod CIDR and outside this node's own /24), so
// wiring a real mesh-egress source here does not disturb loopback, ClusterIP or
// node-LAN dials — an unscoped source bind is what made this wiring unsafe
// before.
//
// A server whose pod range is not its own (sm.dataPathRefused) starts NO datapath
// and returns zero values: runServer parks it (parkServerDataPath) before anything reads them.
//
// The NodePort address set is resolved here from the LAN switch (off: this Mac
// and the mesh; on: --nodeport-addresses, empty being every interface) against
// this Mac's addresses and the address the node advertises; an unusable or
// empty-selecting spec is the error, and the server refuses to start rather
// than serve NodePorts nowhere. SIGHUP re-resolves it (attachDatapath).
func startServerDatapath(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, sm serverMesh, vmCapable bool, logger *slog.Logger) (*netserve.Server, nodeOptions, error) {
	// Before any datapath decision: the previous process's Service proxy record
	// describes a proxy that is gone, whether or not this one starts a datapath.
	removeServicesRecord(plan.opts.workDir, logger)
	if sm.dataPathRefused != nil {
		return nil, nodeOptions{}, nil
	}
	opts, mode := plan.opts, plan.mode
	// The datapath's identity: this node's netserve client, minted in memory from
	// the signing CA, the identity a joined worker's datapath carries. Its reads
	// are pkg/rbac's k3sm:netserve role and nothing more; only the kube-dns
	// Service create rides the admin client (DNSServiceClient below).
	netserveCS, err := serverNetserveClient(ctx, opts, restCfg, logger)
	if err != nil {
		return nil, nodeOptions{}, err
	}
	// The kubernetes-VIP backend: ONLY the loopback-advertise posture (single
	// node) pins the static proxy backend at the apiserver's real loopback listen
	// address — the executor runs that apiserver with --endpoint-reconciler-type=none
	// (the lease reconciler rejects a loopback advertise address), so no kubernetes
	// EndpointSlice exists there. A mesh apiserver binds/advertises the mesh IP,
	// publishes its OWN valid endpoints, and the proxy must follow that real slice
	// (a static loopback pin would route the VIP at a non-listening address). The
	// decision is apiServerLoopback, the same one the executor flag keys on.
	apiServerEndpoint := ""
	if apiServerLoopback(opts) {
		apiServerEndpoint = "127.0.0.1:" + strconv.Itoa(opts.apiPort)
	}
	// nodeAddressing holds the only inputs advertisedNodeIP reads. The full
	// nodeOpts cannot be built this early: it needs this netserve Server (its
	// transportOverrides) and the MLX runtime hook, both constructed at or after
	// this point. So the addressing half is built once here and nodeOpts
	// copies it, rather than a second literal restating the same fields.
	nodeAddressing := nodeOptions{nodeIP: opts.nodeIP, podCIDR: sm.podCIDR, netMode: mode}
	net, err := attachDatapath(plan.lan, opts.nodePortAddresses, advertisedNodeIP(nodeAddressing), mode.DataPath(), func(nodePorts []netip.Addr) *netserve.Server {
		return netserve.New(netserve.Config{
			Client:            netserveCS,
			DNSServiceClient:  cs,
			WorkDir:           opts.workDir,
			DNSVIP:            opts.clusterIP,
			ClusterDomain:     opts.domain,
			APIServerEndpoint: apiServerEndpoint,
			NodeIP:            opts.nodeIP,
			// The address the in-process node and the ingress host advertise. It is
			// derived from nodeAddressing, which nodeOpts copies its three
			// addressing fields from, so both read one value.
			NodeAddress:       advertisedNodeIP(nodeAddressing),
			PodCIDR:           sm.podCIDR,
			NodePortAddresses: nodePorts,
			MeshEgressIP:      sm.egressIP,
			PeerMeshEgressIPs: sm.peerEgress,
			VMBackend:         vmCapable,
			VMNetSubnet:       netserve.DefaultVMNetSubnet,
			// netserveCS is this node's netserve identity, granted the policy
			// watcher's cluster-wide NetworkPolicies, Pods and Namespaces reads, so
			// PodScopeNode stays empty; cs, the admin client, only provisions
			// kube-dns. TestServerNetserveRunsAsNetserveIdentity pins all three.
			EnforceNetworkPolicy: true,
			NetdSocket:           mode.Socket,
			Disabled:             !mode.DataPath(),
			Logger:               logger,
		})
	})
	if err != nil {
		return nil, nodeOptions{}, err
	}
	go func() {
		if err := net.Run(ctx); err != nil && ctx.Err() == nil {
			logger.Error("darwin-net services", "err", err)
		}
	}()
	// With no datapath the proxy routes nothing, and a record of that empty
	// table would read as every Service missing its backends.
	if mode.DataPath() {
		go runServicesRecorder(ctx, net, opts.workDir, status.ServicesRecordInterval, servicesSyncPoll, logger)
	}
	return net, nodeAddressing, nil
}

// attachDatapath builds the datapath Server with build, handing it the
// NodePort address set the LAN switch resolves (the switch's state, the
// --nodeport-addresses spec and node, the address the node advertises), and
// attaches its Service proxy to the switch so SIGHUP moves the NodePorts. A
// node with no datapath builds with no set and attaches nothing.
func attachDatapath(lan *lanSwitch, spec, node string, dataPath bool, build func(nodePorts []netip.Addr) *netserve.Server) (*netserve.Server, error) {
	if !dataPath {
		return build(nil), nil
	}
	var srv *netserve.Server
	err := lan.attach(spec, node, func(sets lanSets) (lanFamily, error) {
		srv = build(sets.nodePorts)
		return proxyLANFamily{srv: srv}, nil
	})
	return srv, err
}

// serverNodeWiring is what the in-process node's options take from the phases
// before them: the datapath Server (step 4c), the MLX GPU source (step 4f), the
// control-plane stopper, and the ingest registry's puller wiring (step 3d).
type serverNodeWiring struct {
	net            *netserve.Server
	mlxGPU         *operator.RuntimeGPU
	cpStop         *controlPlaneStopper
	registryPuller registryPullerWiring
}

// serverNodeOptions builds the in-process node's options, mints its client
// identity, and sets its kubelet serving cert (step 4f-bis).
//
// The in-process node's options are built after step 4f and before the
// LB/ingress block, and the LB/ingress configuration is derived from this same
// value — so the address `kubectl get svc` shows as EXTERNAL-IP and the address
// the Node object advertises cannot diverge (they read one podCIDR, one nodeIP,
// one netMode through one shared derivation, advertisedNodeIP).
func serverNodeOptions(plan serverPlan, restCfg *rest.Config, nodeAddressing nodeOptions, w serverNodeWiring, logger *slog.Logger) (nodeOptions, error) {
	opts, mode := plan.opts, plan.mode
	// The kubelet endpoint's client-identity anchor is read here, off the work dir's
	// PKI: EnsureHierarchy has run (the mesh provisioning, or the executor's
	// provisionComponentCerts during exec.Start), so the signing CA certificate
	// exists in EVERY posture — single-node, `k3sm dev`, mesh and HA alike. It is
	// the same CA the apiserver's --client-ca-file trusts and the issuer of the
	// --kubelet-client-certificate the executor just minted, so the node and the
	// apiserver agree on the identity by construction rather than by configuration.
	// A read failure stops the server: :10250 is not served unauthenticated.
	kubeletClientCA, err := os.ReadFile(certs.SigningCACertPath(opts.workDir))
	if err != nil {
		return nodeOptions{}, fmt.Errorf("read the kubelet endpoint's client-identity CA: %w", err)
	}

	// The in-process node's CLIENT identity: system:node:<name> in the system:nodes
	// group, minted in memory from the same signing CA, exactly what a joined worker
	// carries. The node does not share the admin kubeconfig the bring-up
	// runs on (that client keeps system:masters, and so does everything built on
	// it). The hierarchy is loaded here rather than reusing plan.hierarchy, which is
	// set only on the mesh path; EnsureHierarchy LOADS the existing CAs in every
	// posture, because the executor's provisioning step created them at exec.Start.
	// It takes this server's own role all the same, so a joined server proves here
	// that it only loads.
	nodeHierarchy, err := certs.EnsureHierarchy(opts.workDir, opts.role(), opts.posture())
	if err != nil {
		return nodeOptions{}, fmt.Errorf("load the CA hierarchy for the server node's client identity: %w", err)
	}
	nodeRESTCfg, err := serverNodeRESTConfig(restCfg, nodeHierarchy, opts.nodeName)
	if err != nil {
		return nodeOptions{}, err
	}
	if cn, notAfter, err := clientCertIdentity(nodeRESTCfg.CertData); err == nil {
		logger.Info("minted the server node's client identity (in memory, never written to disk)", "cn", cn, "groups", nodesGroup, "not_after", notAfter.UTC().Format(time.RFC3339))
	} else {
		return nodeOptions{}, fmt.Errorf("read back the server node's client identity: %w", err)
	}

	// The directories the runtime renders its Seatbelt posture from; the
	// keystore socket's start check reads the same ones (serverPodPosture).
	runtimeDirs := serverRuntimeDirs(opts)
	nodeOpts := nodeOptions{
		lan:               plan.lan,
		lbPrivilegedPorts: validatedLBPorts(opts.lbPrivilegedPorts),
		ingressPorts:      ingressListenerPorts(opts.ingressHTTPPort, opts.ingressHTTPSPort),
		restConfig:        nodeRESTCfg,
		nodeName:          opts.nodeName,
		// The kubelet API binds this node's own InternalIP on this port
		// (resolveKubeletEndpoint), never the wildcard.
		kubeletPort: opts.kubeletPort,
		podRoot:     runtimeDirs.podRoot,
		updateRoot:  updateRootFor(opts.workDir),
		budgetDir:   budgetDirFor(opts.workDir),
		statusDir:   runtimeDirs.statusDir,
		dataRoot:    runtimeDirs.dataRoot,
		stateDir:    runtimeDirs.stateDir,
		// The recorded release base, which the update watcher's pin admits.
		updateReleaseBase: opts.updateReleaseBase,
		// The server's own cluster CA: the update signer it mints chains to it.
		updateClusterCAPEM: nodeHierarchy.Cluster.CertPEM,
		// The marker an install leaves when it minted a new admin token.
		adminTokenMarker: install.AdminTokenRotatedMarkerPath(opts.workDir),
		logs:             runtimeDirs.logs,
		nodeIP:           nodeAddressing.nodeIP,
		// The one cluster Service CIDR; see nodeOptions.serviceCIDR.
		serviceCIDR: install.DefaultServiceCIDR,
		runtime:     opts.rtName,
		dnsShim:     opts.dnsShim,
		pathShim:    opts.pathShim,
		dnsVIP:      opts.clusterIP,         // scope the pod Seatbelt egress to the same cluster DNS VIP the resolver binds
		domain:      opts.domain,            // SAME cluster domain the per-node resolver serves → in-pod shim search list
		podCIDR:     nodeAddressing.podCIDR, // this server's --mesh-ip /24 (same source as the netserve locality)
		meshIP:      opts.meshIP,            // this server's --mesh-ip; empty off the mesh
		netMode:     nodeAddressing.netMode, // the resolved --network backend the podnet alias plumbing follows
		serveTLS:    true,                   // serve kubelet API over TLS so logs/exec work via the proxy

		kubeletClientCAPEM: kubeletClientCA, // :10250 requires the apiserver's client cert

		// Close the loop opened at step 4f: the node publishes its in-process
		// runtime here, and the MLX operator's fit check starts reading live GPU
		// facts off it. A hostprocess node never calls it, leaving the fit check
		// skipped — the honest answer where there is no runtimed to ask.
		attachRuntimeInfo: w.mlxGPU.Attach,
		// Start this server's control-plane stop the moment the node begins tearing
		// down, so it drains while the node closes its embedded runtime rather than
		// after it. runServer's defer is what waits for it.
		onExitBegin: w.cpStop.begin,
		// The Service proxy this same process built (step 4c) is where the
		// provider publishes a vm pod's live guest lease, so a Service backed by a
		// guest is dialed at the address that carries bytes while everything else
		// keys on the /32 the pod publishes. nil under --network none, where there
		// is no proxy to feed.
		transportOverrides: nodeTransportOverrides(w.net, mode),
		// How runtimed spells this node's own ingest registry (step 3d): the
		// loopback authority a bare "app:v1" resolves against first. The
		// non-loopback spelling set is always empty: the relay serves HTTPS
		// only and the runtime maps the flat name itself (see
		// registryPullerWiring.ClusterRegistries). Zero on a node with no registry.
		localRegistryHost: w.registryPuller.LocalHost,
		clusterRegistries: w.registryPuller.ClusterRegistries,
		// The cluster's one registry name, fetched from this server's own
		// registry on loopback; zero when it runs none.
		flatRegistry: w.registryPuller.Flat,
		// The verified guest boot pair goes to this server's own registry,
		// where a worker fetches it by the pin's digests. nil with no registry.
		onGuestArtifacts: w.registryPuller.PublishGuest,
		// The store that registry serves, on this machine: the runtime clones
		// a blob it already holds instead of fetching it. Empty when it runs none.
		registryStoreRoot: w.registryPuller.StoreRoot,
		// The loopback ports this server's datastore listens on (deniedLocalPorts:
		// the --kine-port value that reaches executor.Config.KinePort, plus the etcd
		// metrics port in the etcd posture), so every pod's SBPL denies connect() to
		// them. The deny is by port, not address (Seatbelt cannot filter by IP), so a
		// Service that reuses one of these port numbers is also unreachable from
		// confined pods.
		deniedLocalPorts: opts.deniedLocalPorts(),
		// The control-plane ports only the pods of a bounded namespace are denied.
		boundedLocalPorts: serverBoundedLocalPorts(opts),
		// The resolver's metrics, so the node's kubelet endpoint serves the
		// server-side counters beside its own.
		interconnectMetrics: plan.interconnectMetrics,
	}

	// 4f-bis. The control-plane node's OWN kubelet serving cert, on every topology.
	//
	// A worker receives one in its join response; this node never joins, so nothing
	// hands it one and it self-signed. On a mesh server that was against its own
	// apiserver, started with --kubelet-certificate-authority=<cluster CA>: `kubectl
	// logs` against the control-plane node failed with "x509: certificate signed by
	// unknown authority" on the very machine holding the CA that could have signed
	// it. On a single-node server it was metrics-server's verified scrape that
	// failed, against kube-root-ca.crt (the cluster CA). So every server mints the
	// pair from the cluster CA, as k3s signs every kubelet serving cert with its
	// server CA. nodeHierarchy is passed, not plan.hierarchy: the latter is set on
	// the mesh path only, and arming it on single-node would arm the mesh and
	// enroll machinery that keys on it. It runs HERE because the SAN set is read
	// off the finished nodeOpts, and it fails the whole bring-up on a mint error
	// rather than degrading to a self-signed cert.
	if err := setServerKubeletServing(&nodeOpts, nodeHierarchy, opts.meshIP); err != nil {
		return nodeOptions{}, err
	}
	// The gated add-ons read this fact (addonPosture), undecided until now; the
	// first mark also kicks one immediate re-evaluation pass.
	plan.kubeletServing.markMinted()
	return nodeOpts, nil
}

// crdClientFactory builds the apiextensions client a CRD ensure applies through.
//
// It is a FACTORY rather than a client so that a bring-up which provisions no CRD
// constructs none: `k3sm server` without --mesh-ip has no MeshPeer consumer, and a
// client built unconditionally would add a new way for the single-node path to fail
// at a step it never needed.
type crdClientFactory func() (crdensure.CRDClient, error)

// ensureMeshPeerCRD server-side-applies the MeshPeer CustomResourceDefinition and
// blocks until the API server reports it Established, on the MESH path only.
//
// meshIP empty is the single-node posture: it returns nil having called newClient
// zero times. That gate lives HERE, not at the call site, so "which bring-up
// provisions the CRD" has one answer that a test can drive both sides of.
//
// The manifest is k3sm.io/apis' own bytes (crdconfig.MeshPeerCRD) applied through
// pkg/crdensure — the same applier the MLX operator uses for MLXModel — so there is
// no second apply path and no shadow copy of the schema. An error is returned, never
// logged and swallowed: the caller fail-closes on it (see step 2a in runServer).
//
// Step 2a runs it on the MESH path only, BEFORE anything that can write a MeshPeer
// exists. The manifest ships in k3sm.io/apis; without this step every worker join
// would 500 at the enroller's write until a human installed the CRD by hand.
//
// The ORDER is the point. It must precede newMeshEnroller (step 2b) and therefore
// the join listener startBootstrapServer opens, because the first worker to reach
// that listener writes a MeshPeer — a CRD ensured afterwards would still lose
// whichever join won the race. It also precedes this server's OWN enroll, which is
// the very first MeshPeer written on a fresh cluster.
//
// FAIL-CLOSED, like the RBAC graph at step 3b and unlike the log-and-continue
// admission policies at step 3: a missing MeshPeer CRD is not a missing advisory,
// it is a control plane that accepts worker joins and then fails every one of
// them. Halting with the reason beats serving a supervisor that cannot enroll.
// Single-node provisions NOTHING, so the call adds no failure mode there.
func ensureMeshPeerCRD(ctx context.Context, meshIP string, newClient crdClientFactory, logger *slog.Logger) error {
	if meshIP == "" {
		return nil
	}
	c, err := newClient()
	if err != nil {
		return fmt.Errorf("build apiextensions client for the %s crd: %w", crdconfig.MeshPeerCRDName, err)
	}
	if _, err := crdensure.Ensure(ctx, c, crdconfig.MeshPeerCRD(), crdensure.Options{Log: logger}); err != nil {
		return fmt.Errorf("ensure the %s crd (worker joins cannot enroll without it): %w", crdconfig.MeshPeerCRDName, err)
	}
	logger.Info("ensured the MeshPeer CRD; worker enroll writes can now land", "crd", crdconfig.MeshPeerCRDName)
	return nil
}

// kubeletServingValidFor is the lifetime of the control-plane node's kubelet
// serving cert. It is pinned to the SAME 365d writeAPIServerServingCert gives the
// apiserver's leaf: both are re-minted by every boot of the same process, so a
// shorter life here would only mean the node's cert expired first on a long-lived
// server — a second expiry date to reason about, buying nothing. The ceiling is
// the same too: nothing re-mints it in-process, so a server that runs more than
// 365 days without a restart serves an expired kubelet cert until it restarts.
const kubeletServingValidFor = 365 * 24 * time.Hour

// setServerKubeletServing mints the control-plane node's kubelet serving keypair
// from the CLUSTER CA (never the signing CA, which issues client identities) and
// stores it on nodeOpts, on every server topology. meshIP only adds the mesh
// address to the SANs (serverKubeletServingIPs); an empty one is the single-node
// server, which mints the same leaf without it.
//
// On a mesh server the apiserver verifies the leaf (--kubelet-certificate-authority
// names the cluster CA). On a single-node server no apiserver flag names it, but
// metrics-server verifies every kubelet against kube-root-ca.crt, the cluster CA,
// so a self-signed leaf there left its scrape failing x509. A server therefore
// never falls back to certs.SelfSignedServing: it supplies a non-empty pair or
// fails the boot.
//
// The pair is held in MEMORY and re-minted on every boot: nothing is written to
// disk, so no new private key file joins the work dir and pkg/executor's rotation
// fence needs no new path (the artifact is nevertheless REPORTED there — see
// reissuedArtifacts — because a credential re-issued on every boot belongs in the
// rotation report whether or not it lands on a filesystem).
//
// It FAILS CLOSED. A cluster CA that cannot issue is an error the caller must
// propagate: falling back to a self-signed leaf here would silently reproduce the
// exact defect this function exists to remove, and would do it in the one case
// (broken PKI) where an operator most needs to be told.
func setServerKubeletServing(nodeOpts *nodeOptions, hierarchy *certs.Hierarchy, meshIP string) error {
	// Checked BEFORE issuing, and down to the key: a CA loaded without its private
	// half cannot sign, and x509.CreateCertificate's reaction to one is not a
	// diagnosable error. Refusing here names the real fault — the work dir's PKI —
	// where an operator can act on it.
	if hierarchy == nil || hierarchy.Cluster == nil || hierarchy.Cluster.Cert == nil || hierarchy.Cluster.Key == nil {
		return fmt.Errorf("mint the control-plane node's kubelet serving cert: no usable cluster CA (the server needs the cluster CA and its private key to sign this node's :10250 leaf; check the work dir's PKI)")
	}
	certPEM, keyPEM, err := hierarchy.Cluster.IssueServing(
		nodeOpts.nodeName,
		[]string{nodeOpts.nodeName, "localhost"},
		serverKubeletServingIPs(*nodeOpts, meshIP),
		kubeletServingValidFor,
	)
	if err != nil {
		return fmt.Errorf("mint the control-plane node's kubelet serving cert: %w", err)
	}
	nodeOpts.kubeletServingCertPEM = certPEM
	nodeOpts.kubeletServingKeyPEM = keyPEM
	return nil
}

// nodesGroup is the group every node client identity carries (O=system:nodes), the
// one the Node authorizer and NodeRestriction key on beside the system:node:<name>
// user.
const nodesGroup = "system:nodes"

// serverNodeRESTConfig builds the client config the control-plane node's in-process
// Virtual Kubelet node runs on: CN=system:node:<nodeName>, O=system:nodes, signed
// by the SIGNING CA the apiserver's --client-ca-file trusts. That is the identity a
// joined worker already carries, so the server's node is authorized by the Node
// authorizer, admitted by NodeRestriction, and granted only what pkg/rbac already
// grants the system:nodes group; it no longer rides the admin identity.
//
// It starts from rest.AnonymousClientConfig(admin): the admin config's Host and its
// server-trust half (CA, ServerName, Insecure) are kept, and EVERY credential is
// dropped by construction (bearer token and token file, client cert and key files,
// exec and auth providers, basic auth, impersonation), so nothing of the admin
// identity can ride along. The minted pair is then the only credential.
//
// The pair is held in memory and re-minted on every boot, like the node's kubelet
// serving pair: no key file joins the work dir. Its lifetime is the per-boot
// component leaves' (executor.ComponentCertValidity). The admin config's rate
// limiter is dropped too, so the node's own request budget applies.
//
// This narrows the node CLIENT only. The server process still holds the admin
// kubeconfig and the signing CA; it is not a process boundary.
//
// It fails closed: a hierarchy without a usable signing CA is an error, never a
// fallback to the admin identity.
func serverNodeRESTConfig(admin *rest.Config, h *certs.Hierarchy, nodeName string) (*rest.Config, error) {
	if admin == nil {
		return nil, errors.New("mint the server node's client identity: no admin client config to take the apiserver address from")
	}
	if nodeName == "" {
		return nil, errors.New("mint the server node's client identity: empty node name")
	}
	if h == nil || h.Signing == nil || h.Signing.Cert == nil || h.Signing.Key == nil {
		return nil, errors.New("mint the server node's client identity: no usable signing CA (the work dir's PKI must carry the signing half of the CA hierarchy)")
	}
	certPEM, keyPEM, err := h.Signing.IssueClient(nodeSystemPrefix+nodeName, []string{nodesGroup}, executor.ComponentCertValidity)
	if err != nil {
		return nil, fmt.Errorf("mint the server node's client identity: %w", err)
	}
	cfg := rest.AnonymousClientConfig(admin)
	cfg.RateLimiter = nil
	cfg.TLSClientConfig.CertData = certPEM
	cfg.TLSClientConfig.KeyData = keyPEM
	applyNodeClientBudget(cfg)
	return cfg, nil
}

// serverNetserveClient builds the client the server's datapath runs on: its
// netserve identity (certs.NetserveSubject(nodeName)), minted in memory from the
// signing CA on every boot, exactly as serverNodeRESTConfig mints the node
// identity. The hierarchy is loaded the same way serverNodeOptions loads it.
//
// The pair rides a netserve.RotatingCredential whose Rotator re-mints it from
// the same signing CA within nodecred.ExpiryMargin of its expiry, until ctx
// ends, so a server that runs longer than the identity's lifetime swaps it in
// place rather than losing its datapath.
func serverNetserveClient(ctx context.Context, opts serverOptions, admin *rest.Config, logger *slog.Logger) (kubernetes.Interface, error) {
	h, err := certs.EnsureHierarchy(opts.workDir, opts.role(), opts.posture())
	if err != nil {
		return nil, fmt.Errorf("load the CA hierarchy for the server datapath's netserve identity: %w", err)
	}
	cfg, err := serverNetserveRESTConfig(admin, h, opts.nodeName)
	if err != nil {
		return nil, err
	}
	if cn, notAfter, err := clientCertIdentity(cfg.CertData); err == nil {
		logger.Info("minted the server datapath's netserve identity (in memory, never written to disk)", "cn", cn, "groups", certs.NetserveGroup, "not_after", notAfter.UTC().Format(time.RFC3339))
	} else {
		return nil, fmt.Errorf("read back the server datapath's netserve identity: %w", err)
	}
	cred, err := netserve.NewRotatingCredential(cfg.CertData, cfg.KeyData, nil)
	if err != nil {
		return nil, fmt.Errorf("hold the server datapath's netserve identity: %w", err)
	}
	rot := &netserve.Rotator{
		Credential: cred,
		Margin:     nodecred.ExpiryMargin,
		Renew: func(context.Context) ([]byte, []byte, error) {
			return h.Signing.IssueNetserveClient(opts.nodeName, executor.ComponentCertValidity)
		},
		Logger: logger,
	}
	client, err := startNetserveClient(ctx, cred, rest.AnonymousClientConfig(cfg), rot)
	if err != nil {
		return nil, fmt.Errorf("build the server datapath's netserve client: %w", err)
	}
	return client, nil
}

// serverNetserveRESTConfig is serverNodeRESTConfig for the netserve identity:
// rest.AnonymousClientConfig(admin) keeps the apiserver address and its trust,
// drops every admin credential, and the minted pair becomes the only one. The
// admin rate limiter is dropped so the datapath's watches do not share the
// admin client's budget. It fails closed on a hierarchy without a usable signing
// CA; it never falls back to the admin identity.
func serverNetserveRESTConfig(admin *rest.Config, h *certs.Hierarchy, nodeName string) (*rest.Config, error) {
	if admin == nil {
		return nil, errors.New("mint the server datapath's netserve identity: no admin client config to take the apiserver address from")
	}
	if nodeName == "" {
		return nil, errors.New("mint the server datapath's netserve identity: empty node name")
	}
	if h == nil || h.Signing == nil || h.Signing.Cert == nil || h.Signing.Key == nil {
		return nil, errors.New("mint the server datapath's netserve identity: no usable signing CA (the work dir's PKI must carry the signing half of the CA hierarchy)")
	}
	certPEM, keyPEM, err := h.Signing.IssueNetserveClient(nodeName, executor.ComponentCertValidity)
	if err != nil {
		return nil, fmt.Errorf("mint the server datapath's netserve identity: %w", err)
	}
	cfg := rest.AnonymousClientConfig(admin)
	cfg.RateLimiter = nil
	cfg.TLSClientConfig.CertData = certPEM
	cfg.TLSClientConfig.KeyData = keyPEM
	return cfg, nil
}

// clientCertIdentity reads the subject CN and NotAfter off a PEM client cert, for
// the bring-up log line. It reads the certificate only, never key material.
func clientCertIdentity(certPEM []byte) (string, time.Time, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", time.Time{}, errors.New("no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("parse certificate: %w", err)
	}
	return cert.Subject.CommonName, cert.NotAfter, nil
}

// serverKubeletServingIPs is the IP SAN set of that cert: every address the
// apiserver might dial this node's :10250 at, deduplicated, unparseable entries
// dropped.
//
//   - meshIP — what peers know this node by, and what a mesh apiserver binds
//     (empty on a single-node server, which then names no mesh address);
//   - the ADVERTISED address (advertisedNodeIP) and the raw nodeOpts.nodeIP — the
//     two can differ, and startNode advertises the derived one;
//   - the REGISTERED InternalIP (proxyableNodeIP of the advertised opts, exactly as
//     startNode computes it). This is the address --kubelet-preferred-address-types
//     =InternalIP makes the apiserver dial, and in the NO-DATAPATH posture it
//     legitimately diverges from the advertised address — so omitting it would
//     reproduce the broken-logs/exec defect as a SAN mismatch instead of an issuer
//     mismatch, which is the
//     same broken logs/exec with a less legible error;
//   - 127.0.0.1 — the same-host dial.
//
// A superset is the safe direction here: a SAN names addresses the certificate may
// be presented for, it opens no listener, and the kubelet API binds only the
// registered InternalIP (resolveKubeletEndpoint). Omitting the registered address
// silently breaks logs/exec.
func serverKubeletServingIPs(nodeOpts nodeOptions, meshIP string) []net.IP {
	advertised := nodeOpts
	advertised.nodeIP = advertisedNodeIP(nodeOpts)
	candidates := []string{
		meshIP,
		nodeOpts.nodeIP,
		advertised.nodeIP,
		proxyableNodeIP(advertised),
		"127.0.0.1",
	}
	var ips []net.IP
	for _, c := range candidates {
		ip := net.ParseIP(c)
		if ip == nil || slices.ContainsFunc(ips, ip.Equal) {
			continue
		}
		ips = append(ips, ip)
	}
	return withoutKubernetesServiceIP(ips)
}

// writeAPIServerServingCert issues the apiserver's serving cert from the cluster CA
// on every topology (so any client that pinned the cluster CA verifies the
// apiserver via its kubeconfig) with the names apiServerServingSANs assembles:
// loopback, the kubernetes Service IP, the in-cluster DNS names, the canonical node
// name, the mesh IP when there is one, the node IP when it names a remote-reachable
// host (nodeIPSAN: not loopback, unspecified, multicast or link-local), and the
// operator's --tls-san extras. An invalid extra is refused before anything is written; a node name that cannot be
// a SAN is logged at Warn and left out. The key (0600) is written before the cert
// (0644), each with atomicfile.Replace (temp file, fsync, rename), so a crash
// mid-write leaves the previous file or the new one, never a torn one, and the
// next boot re-issues the pair. It returns their paths for --tls-cert-file /
// --tls-private-key-file. The CA is only read.
func writeAPIServerServingCert(workDir string, clusterCA *certs.CA, meshIP, nodeIP, nodeName string, extraSANs []string, logger *slog.Logger) (certFile, keyFile string, err error) {
	if _, nerr := nodeNameSAN(nodeName); nerr != nil {
		logger.Warn("leaving the node name out of the apiserver serving certificate", "err", nerr)
	}
	dnsNames, ips, err := apiServerServingSANs(meshIP, nodeIP, nodeName, extraSANs)
	if err != nil {
		return "", "", err
	}
	certPEM, keyPEM, err := clusterCA.IssueServing("kube-apiserver", dnsNames, ips, 365*24*time.Hour)
	if err != nil {
		return "", "", fmt.Errorf("issue apiserver serving cert: %w", err)
	}
	certFile = certs.APIServerServingCertPath(workDir)
	keyFile = certs.APIServerServingKeyPath(workDir)
	if err := atomicfile.Replace(keyFile, keyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write apiserver serving key %s: %w", keyFile, err)
	}
	if err := atomicfile.Replace(certFile, certPEM, 0o644); err != nil {
		return "", "", fmt.Errorf("write apiserver serving cert %s: %w", certFile, err)
	}
	return certFile, keyFile, nil
}

// provisionClusterPolicies lays down the cluster-scoped admission policies and the
// vm RuntimeClass on a freshly-healthy control plane. Every step is
// LOG-AND-CONTINUE: none of them can halt bring-up (unlike the fail-closed RBAC
// graph that follows), because a node that refuses to start is strictly worse than
// a node missing an advisory.
//
// The set is POSTURE-INDEPENDENT — mode is logged, never branched on. The
// foreign-user ceiling is not tied to the netd helper backend: provisioned only
// there, a `--network none`/`direct` cluster would run with no such policy
// object at all and admit the very pods the ceiling exists to reject.
//
// euid is the effective uid of this process; the foreign-user policy's allowed
// identity is derived from it by provider.PodExecutionUID, which answers "what uid
// do pods here actually execute as" rather than "what uid is the server".
//
// It returns the extraClusterPolicies that failed, which the caller tries again.
func provisionClusterPolicies(ctx context.Context, cs kubernetes.Interface, mode hostnet.Mode, euid int, deniedLocalPorts []int, logger *slog.Logger) (failed []clusterPolicy) {
	allowedUID := provider.PodExecutionUID(euid)
	logger.Info("provisioning cluster admission policies",
		"network-backend", mode.Backend.String(), "pod-execution-uid", allowedUID)
	// The os=darwin ValidatingAdmissionPolicy (intent guard).
	if err := policy.EnsureDarwinAdmission(ctx, cs); err != nil {
		logger.Error("provision admission policy", "err", err)
	}
	// Honest-gap Warn advisories on Services: externalTrafficPolicy: Local
	// is not honored (the userspace splice does not preserve client source IP) and
	// UDP is relayed for a ClusterIP only, so a UDP port on a NodePort, a LoadBalancer
	// port, or a port below 1024 has no datapath (see pkg/policy udpServiceExpr). They warn at
	// the API (never reject) so the divergence is visible in kubectl. Provisioned
	// unconditionally — these are inherent Service-model limits, not mode-specific.
	if err := policy.EnsureExternalTrafficPolicyLocalWarn(ctx, cs); err != nil {
		logger.Error("provision externalTrafficPolicy=Local warn policy", "err", err)
	}
	if err := policy.EnsureUDPServiceWarn(ctx, cs); err != nil {
		logger.Error("provision UDP-service warn policy", "err", err)
	}
	// DENY a type: LoadBalancer Service declaring a port k3sm's own wildcard
	// listeners own (the NodePort range, the kubelet API port). Log-and-continue
	// like every sibling Ensure*, but the message NAMES the consequence: a silently
	// absent Deny VAP is otherwise indistinguishable from a present one, and the
	// operator would only meet the collision as an unexplained <pending> Service
	// (svclb still refuses the bind — that is the datapath half of the guard).
	if err := policy.EnsureRejectReservedLoadBalancerPort(ctx, cs); err != nil {
		logger.Error("provision reserved-loadbalancer-port DENY policy: a LoadBalancer Service declaring a k3sm-reserved port (NodePort range / kubelet API port) will now be ACCEPTED by the API instead of rejected; svclb still refuses to bind it, so such a Service stays <pending> with only a log line to explain it", "err", err)
	}
	// DENY a Service published on one of this node's DENIED LOCAL PORTS — the
	// loopback ports every confined pod's sandbox denies connect() to (the kine
	// listener), stamped onto the node from the SAME opts.deniedLocalPorts() value
	// passed here. No type gate: the deny is by port number, so a ClusterIP is as
	// unreachable as a LoadBalancer. Log-and-continue like every sibling Ensure*,
	// and the message names the consequence, because the failure this rejects is
	// invisible: the Service is created, its endpoints go Ready, and every pod's
	// connect() is refused inside its own sandbox with nothing in the cluster to say so.
	if err := policy.EnsureRejectServiceDeniedLocalPort(ctx, cs, deniedLocalPorts); err != nil {
		logger.Error("provision denied-local-port DENY policy: a Service published on a port every confined pod's sandbox denies (the node's loopback datastore listener) will now be ACCEPTED by the API; it will be created with Ready endpoints and still be unreachable from every pod, with no cluster-level event to explain it", "err", err, "denied-local-ports", deniedLocalPorts)
	}
	// Honest-gap Warn advisory on Pods: a pod with no toleration for the
	// provider taint (k3sm.io/provider:NoSchedule, on EVERY node) is left
	// Unschedulable by the scheduler. Warn at the API (never reject — a non-tolerating
	// pod is valid k8s) so a directly-created pod's omission is visible in kubectl.
	// Provisioned UNCONDITIONALLY (not mode-gated): the taint is on every node.
	if err := policy.EnsureProviderTolerationWarn(ctx, cs); err != nil {
		logger.Error("provision provider-toleration warn policy", "err", err)
	}
	// Honest-plumbing Warn advisory on Pods: a pod carrying a HAND-SET
	// k3sm.io/internet-egress annotation (without the operator-managed discriminator
	// label pkg/mlx.Render stamps) opts its sandbox into allow_internet_egress, and
	// this policy makes that visible in kubectl. Provisioned UNCONDITIONALLY like
	// its siblings: the annotation is read on every runtime path, not only under
	// MLX. Log-and-continue — it is advisory, never a boundary.
	if err := policy.EnsureEgressAnnotationWarn(ctx, cs); err != nil {
		logger.Error("provision hand-set-internet-egress warn policy", "err", err)
	}
	// The same honest-plumbing advisory for the OTHER opt-in annotation: a pod
	// carrying a hand-set k3sm.io/xcode-toolchain annotation widens its sandbox with
	// read access to this node's developer toolchain. Provisioned right beside its
	// sibling and on the same terms — unconditional (the annotation is read on every
	// native runtime path), advisory, log-and-continue — so the pair cannot drift
	// into the state where one opt-in warns and the other passes unremarked.
	if err := policy.EnsureXcodeToolchainAnnotationWarn(ctx, cs); err != nil {
		logger.Error("provision hand-set-xcode-toolchain warn policy", "err", err)
	}
	// MUTATING policies on DaemonSet templates and DaemonSet-owned Pods: the DS
	// controller picks nodes from the template, and the CREATE-Warn advisory above
	// never reaches a DS pod's author, so without the provider toleration a DaemonSet
	// schedules nowhere. Inject it (never the os=darwin nodeSelector).
	// CHANGES the stored object, unlike the Warn/Deny VAPs. Log-and-continue; writes
	// admissionregistration.k8s.io/v1, which the pinned apiserver serves by default.
	// Runs before startEmbeddedAddons, so an add-on DaemonSet is admitted with it.
	if err := policy.EnsureDaemonSetTolerationMutation(ctx, cs); err != nil {
		logger.Error("provision daemonset-toleration mutating policy", "err", err)
	}
	// Every pod runs as ONE uid (no per-pod uid isolation), so REJECT a pod
	// requesting a foreign runAsUser/runAsGroup/fsGroup/supplementalGroups at
	// admission rather than letting it wedge at spawn. Provisioned UNCONDITIONALLY,
	// like its siblings: the ceiling is a product-wide property, so it does not
	// depend on the networking backend (gating it on the backend would leave
	// `--network none`/`direct` clusters admitting the pods the ceiling exists to
	// reject). The accepted cost: a root server refuses a foreign-fsGroup pod it
	// could genuinely have honored.
	if err := policy.EnsureNoForeignUserAdmission(ctx, cs, allowedUID); err != nil {
		logger.Error("provision foreign-user admission policy: a pod requesting a foreign runAsUser/fsGroup will now be ADMITTED and then wedge at spawn (or silently run as the wrong identity) instead of being rejected at the API", "err", err)
	}
	// DENY Pods, RoleBindings, Roles and broad token requests in the registry's namespace from
	// anybody but a cluster admin: the builder ServiceAccount there may push to every
	// repository. Log-and-continue like every sibling Ensure*, and the message names the
	// consequence.
	if err := policy.EnsureRegistryNamespaceGuard(ctx, cs); err != nil {
		logger.Error("provision registry-namespace DENY policy: unless a copy stored earlier is still in force, a role in the registry's namespace that allows creating Pods, RoleBindings or ServiceAccount tokens is now a push right on every repository of the cluster registry", "err", err)
	}
	// The memory-only default LimitRange in the `default` namespace:
	// containers that omit resources get honest memory defaults (memory IS enforced
	// via the rusage sampler→OOMKill); deliberately NO cpu key (best-effort only).
	// Create-or-update like every sibling Ensure* (see pkg/policy.ensure:
	// a create-only provisioner freezes the shipped defaults at whatever a cluster
	// was first created with); log-and-continue like the sibling advisories.
	if err := policy.EnsureDefaultLimitRange(ctx, cs); err != nil {
		logger.Error("provision default memory limitrange", "err", err)
	}
	// Provision the vm RuntimeClass (node.k8s.io/v1 "vm", handler vm, with a
	// scheduling.nodeSelector pinning it to VZ-capable nodes via
	// k3sm.io/virtualization). Log-and-continue (NOT fail-closed like rbac): a missing
	// RuntimeClass cannot lock workers out — it only makes a vm pod unschedulable / a
	// vm-pod admission rejected — so it never halts bring-up. A node advertises the
	// label only when runtimed reports the VZ backend available
	// (applyVirtualizationLabel), so on a node without it a vm pod stays Pending.
	if err := runtimeclass.Provision(ctx, cs); err != nil {
		logger.Error("provision vm runtime class", "err", err)
	}
	return provisionExtraClusterPolicies(ctx, cs, logger)
}

// canonicalServerNodeName checks the server's --node-name. A name with no
// canonical form is refused, and so is one that only differs from its canonical
// form (case, surrounding spaces): an operator's explicit flag is never renamed
// silently, because the node's Node object, certificates and node-password
// binding would then carry a name the operator did not choose.
func canonicalServerNodeName(given string) (string, error) {
	name, err := bootstrap.CanonicalNodeName(given)
	if err != nil {
		return "", fmt.Errorf("--node-name: %w", err)
	}
	if name != given {
		return "", fmt.Errorf("--node-name %q is not in canonical form; pass --node-name %s", given, name)
	}
	return name, nil
}

// apiServerLoopback reports whether the apiserver this server runs advertises a
// loopback address: the address the executor hands kube-apiserver as
// --advertise-address (the mesh IP on a mesh server, else --node-ip) tested with
// executor.IsLoopbackNodeIP. It is the ONE decision behind both the executor's
// --endpoint-reconciler-type=none and the proxy's static kubernetes-VIP backend
// pin, so the two cannot disagree. Only a single loopback server qualifies; a
// server with a peer uses a mesh IP and the lease reconciler.
func apiServerLoopback(opts serverOptions) bool {
	if opts.meshIP != "" {
		return executor.IsLoopbackNodeIP(opts.meshIP)
	}
	return executor.IsLoopbackNodeIP(opts.nodeIP)
}
