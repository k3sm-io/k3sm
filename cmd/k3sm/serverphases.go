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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"k3sm.io/k3sm/pkg/addons"
	"k3sm.io/k3sm/pkg/aggregated"
	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/hostload"
	"k3sm.io/k3sm/pkg/ingresshost"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/interconnect"
	"k3sm.io/k3sm/pkg/mlx/operator"
	"k3sm.io/k3sm/pkg/policy"
	"k3sm.io/k3sm/pkg/provisioner"
	"k3sm.io/k3sm/pkg/rbac"
	"k3sm.io/k3sm/pkg/registrysvc"
	"k3sm.io/k3sm/pkg/svclb"
	"k3sm.io/k3sm/pkg/updatectl"
)

// The post-bring-up phases of `k3sm server`, in runServer's order, except that
// enrollServerMesh (step 2b) is declared beside the mesh phases it feeds while it
// runs before step 3. Each one that
// owns a goroutine returns a stop func that cancels the phase's derived context
// and then waits for the goroutine; runServer defers it at the phase's position,
// so the defers still run in reverse registration order (LIFO).

// noStop is the stop func of a phase that started nothing.
func noStop() {}

// provisionServerCluster is steps 3–3b: the cluster-scoped admission policies +
// the vm RuntimeClass, and the fail-closed RBAC graph. Step 3c, the embedded
// add-ons, is startEmbeddedAddons.
//
// The admission policies go through policy.NewClient, built from restCfg: cs keeps
// client-go's default 5 QPS limiter, which paced the policy reconcile at about a
// second per drifted object.
//
// A policy that only a build with a development flag has, and that failed here, is tried
// again in the background (startPolicyRetry): a passing API error must not keep a server
// down, nor leave such a control off until the next start. The returned stop ends that
// and waits for it. It is never nil, and there is nothing to stop after an error.
func provisionServerCluster(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, logger *slog.Logger) (stop func(), err error) {
	opts := plan.opts
	pcs, err := policy.NewClient(restCfg)
	if err != nil {
		return noStop, err
	}
	// 3. Provision the cluster-scoped admission policies + the vm RuntimeClass.
	// Extracted so the SET is testable against a fake clientset: what this
	// binary provisions is a posture-INDEPENDENT product decision, and a silently
	// absent policy is otherwise invisible until a real cluster admits something it
	// should have rejected.
	failed := provisionClusterPolicies(ctx, pcs, plan.mode, os.Geteuid(), opts.deniedLocalPorts(), logger)
	// The one policy that is built from more of the server's options. A build without
	// namespace bounds provisions nothing here.
	failed = append(failed, provisionBoundedServicePorts(ctx, pcs, opts, logger)...)

	// 3b. Provision the RBAC graph BEFORE the VK node (step 5) and the
	// worker-join supervisor (step 4d) start, so a joining worker's system:node
	// datapath bindings already exist when the Node,RBAC authorizer (the apiserver
	// shipped default) evaluates its first request. FAIL-CLOSED: unlike the
	// advisory admission policies above (log-and-continue), a provisioning failure
	// HALTS bring-up — a half-applied graph under an enforcing authorizer silently
	// locks workers out of services/endpointslices/meshpeers. It runs under the
	// retained system:masters admin client (RBAC-exempt) with a bounded retry, so it
	// succeeds even though the authorizer is already on (no two-phase restart).
	if err := rbac.Provision(ctx, cs); err != nil {
		return noStop, fmt.Errorf("provision rbac graph: %w", err)
	}
	logger.Info("provisioned RBAC graph (node-datapath + in-pod reader + registry-advertisement reader); authorizer is Node,RBAC")
	warnForeignRegistryObjects(ctx, cs, logger)
	return startPolicyRetry(ctx, pcs, failed, logger), nil
}

// warnForeignRegistryObjects logs one warning when the registry's namespace holds a Pod, or
// a RoleBinding or Role that k3sm did not create. The policy that guards the namespace
// judges new requests alone, so these stay in force. Nothing is changed, and a failed read
// does not stop bring-up.
func warnForeignRegistryObjects(ctx context.Context, cs kubernetes.Interface, logger *slog.Logger) {
	found, err := rbac.ForeignRegistryObjects(ctx, cs)
	if err != nil {
		logger.Warn("could not check the registry's namespace for objects that k3sm did not create",
			"namespace", registrysvc.BuilderNamespace, "err", err)
		return
	}
	if len(found) > 0 {
		logger.Warn("the registry's namespace holds objects that k3sm did not create; they stay in force, and one can give a push right on every repository of the cluster registry: review them, and delete what you do not need",
			"namespace", registrysvc.BuilderNamespace, "objects", found)
	}
}

// startEmbeddedAddons is step 3c: converge the embedded add-on set, then start
// the re-evaluation of its gated add-ons. It runs right after provisionServerCluster.
//
// SSA-converge the EMBEDDED add-on manifest set. The manifests are
// compiled into this binary (embed.FS), never read from disk: the work dir belongs to
// the _k3sm uid every pod shares, so ownership is no barrier, and only runtimed's
// Seatbelt profile keeps a confined pod out of it; this client is the system:masters
// admin, so a directory ingress would hand cluster-admin to any process running as the
// service user. See pkg/addons/doc.go. Runs AFTER the fail-closed RBAC graph so a slow or failing
// add-on can never delay it. Converge and Regate never list; their only delete
// withdraws, by name, an add-on applied earlier that can no longer serve here.
// Log-and-continue like the sibling boot provisioners, by the repo's one rule for a
// fault on this process: UNSURVIVABLE faults exit (a dead control-plane child does,
// and the crash-loop breaker bounds the respawns); SURVIVABLE ones continue, and a
// manifest that will not apply is survivable: the control plane is up without it.
// The shipped set is metrics-server (pkg/addons/manifests/metrics-server.yaml), a
// native pod pinned to server nodes (the control-plane role label
// labelServerNode sets), applied only where it can serve (addonPosture): where
// the kubelet serving certs chain to the in-cluster CA, which is every server
// once its node has minted its pair.
//
// When this first runs the server's own node has not minted its kubelet serving
// pair yet, and a fresh cluster has no Node, so the gate is undecided then. The
// gated add-ons are therefore re-evaluated every addons.RegateInterval for the
// life of the process (Regate) on every topology, so metrics-server lands within
// one interval of a node registering, with no restart; the mint itself kicks an
// immediate pass, so a restarted server re-applies right after it.
//
// A second loop, on the same interval and with a first pass at once, removes an
// aggregated API that another build registered, this one does not serve, and
// nothing ready is behind, after this node's own stale EndpointSlice of it
// (CleanUnserved). Every API group this build registers from Go must be declared
// on the reconciler (WithServedGroups) before that loop starts.
//
// The returned stop cancels both loops and waits for them; runServer defers it
// so LIFO drains them before the control plane stops. It is never nil.
func startEmbeddedAddons(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, logger *slog.Logger) (stop func()) {
	nodes := cs.CoreV1().Nodes()
	posture := addonPosture(ctx, plan, nodes)
	ar, err := addons.NewFromConfig(addons.FS(), restCfg, posture)
	if err != nil {
		logger.Error("build embedded add-on reconciler", "err", err)
		return noStop
	}
	if err := ar.Converge(ctx); err != nil {
		logger.Error("converge embedded add-on manifests", "err", err)
	}
	rgCtx, rgCancel := context.WithCancel(ctx)
	ticker := time.NewTicker(addons.RegateInterval)
	ticks, ticksDone := regateTicks(rgCtx, ticker.C, plan.kubeletServing.kicked())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ticker.Stop()
		ar.Regate(rgCtx, func(c context.Context) addons.Posture { return addonPosture(c, plan, nodes) }, ticks)
	}()
	// Ordering: the first pass runs at once, so the reconciler must be complete
	// here. The groups this build registers from Go (pkg/aggregated) are declared
	// here, never after the goroutine below starts: the pass would take them for
	// another build's and remove them.
	ar.WithNode(plan.opts.nodeName).WithServedGroups(aggregated.Declare()...)
	cleanDone := make(chan struct{})
	go func() {
		defer close(cleanDone)
		cleanTicker := time.NewTicker(addons.RegateInterval)
		defer cleanTicker.Stop()
		ar.CleanUnserved(rgCtx, cleanTicker.C)
	}()
	return func() {
		rgCancel()
		<-done
		<-cleanDone
		<-ticksDone
	}
}

// startHelmController launches the HelmChart controller (the k3s
// helm-controller analog). Launched before the manifest directory
// (startManifestDir) so the helm.k3sm.io CRDs are being established by the time
// the manifest directory's first sweep can carry a HelmChart; a chart that sweep
// cannot map yet is retried on the next one. Same lifetime as the manifest
// directory: its own goroutine, every failure logged and contained there (a
// missing helm, a CRD the apiserver will not take), and drained before the control
// plane stops (runServer defers the returned stop after exec.Stop's, so LIFO runs
// it first). Leader-elected on a Lease, so only one server of an HA pair
// reconciles.
func startHelmController(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, logger *slog.Logger) (stop func()) {
	hcCtx, hcCancel := context.WithCancel(ctx)
	hcDone := make(chan struct{})
	go func() {
		defer close(hcDone)
		runHelmController(hcCtx, restCfg, cs, plan.opts.workDir, plan.opts.nodeName, logger)
	}()
	return func() {
		hcCancel()
		<-hcDone
	}
}

// startManifestDir starts the operator's auto-deploy manifest directory
// (install.ManifestDir, the k3s server/manifests analog). Unlike the embedded
// add-ons (step 3c) it reads from disk, so it is safe only because of three
// things pkg/addons documents: the directory and every file in it must be
// root-owned and not group/other-writable
// (the service user, and so every pod, cannot write it); the applies run as the
// bounded k3sm-manifests ServiceAccount, never this system:masters client, which
// is used only to provision that identity and mint its token; and RBAC and
// admission objects are refused outright. Apply-only: nothing is ever deleted. It
// runs in its own goroutine, so a slow identity provisioning or a bad manifest
// never delays bring-up, logs every failure itself, and is drained before the
// control plane stops (runServer defers the returned stop after exec.Stop's, so
// LIFO runs it first). A missing directory is the normal case and applies nothing.
func startManifestDir(ctx context.Context, restCfg *rest.Config, cs kubernetes.Interface, logger *slog.Logger) (stop func()) {
	mdCtx, mdCancel := context.WithCancel(ctx)
	mdDone := make(chan struct{})
	go func() {
		defer close(mdDone)
		runManifestDir(mdCtx, restCfg, cs, logger)
	}()
	return func() {
		mdCancel()
		<-mdDone
	}
}

// startServerRegistry is step 3d: the node-local OCI ingest registry
// (--registry-port, on by default at executor.DefaultRegistryPort; 0 opts out).
// It runs after the apiserver is healthy, because bringing it up also publishes
// the flat registry-k3sm Service and the KEP-1755 local-registry-hosting
// ConfigMap, and both need a cluster to publish into. A bootstrap server that
// opts out removes a flat Service an earlier boot left, so no Pod resolves a
// name nothing will answer.
//
// It is torn down EARLY and BEFORE the control plane: the returned stop is
// handed to the control-plane stopper (controlPlaneStopper.precede), which runs
// it as soon as the node's teardown begins and stops the control plane only
// after it. That ordering is not cosmetic: the registry child holds a port and
// an open blob store in its own process group, so a daemon SIGKILLed before the
// stop ran left it serving under launchd, and its retractions need a live
// apiserver. runServer also defers the stop, for the exits that never reach the
// node's teardown; after an early run it waits for that run, within its bound.
//
// NEVER FATAL: startIngestRegistry logs and returns a no-op teardown if the
// registry cannot come up. See its doc for why that is the right posture here
// and the wrong one at step 3b. A disabled or unbuildable registry returns noStop.
//
// vmCapable is whether this node can host vm guests, asked by runServer before
// the registry and the datapath are constructed and long before the VK node
// exists — through runtimed's own safe host probe (vmBackendAvailable) rather
// than through the node's advertised capability, which is not answerable yet. It
// has two consumers: the registry relay's vmnet-gateway bind here, which is the
// only address a Linux-guest Pod can reach a host listener at, and the
// NetworkPolicy table's fail-closed unknown-vm-source branch (step 4c), scoped
// to the segment macOS's vmnet is expected to hand guests. False leaves both
// byte-identical to a node that runs no guests.
//
// It also yields the PULLER WIRING — how runtimed should spell this node's own
// registry — which is handed to the node so a reference naming the Service
// address is classified exactly as a loopback one is. The zero value (no
// registry) leaves runtimed's classification unchanged.
//
// The relay's push gate authorizes in-pod pushes under its own identity
// (serverRegistryGateClient), minted here in memory from the signing CA. A gate
// identity that cannot be minted is logged and leaves every write refused; it
// never falls back to restCfg's admin identity. The relay serves HTTPS under a
// certificate minted in memory from the cluster CA (serverRegistryServingMinter).
func startServerRegistry(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, vmCapable bool, cpStop *controlPlaneStopper, logger *slog.Logger) (stop func(), puller registryPullerWiring) {
	opts := plan.opts
	if opts.registryPort == 0 {
		retractOptedOutRegistryService(ctx, opts, cs, logger)
		return noStop, puller
	}
	// An undecidable data volume fails closed: no registry rather than a store
	// that may land on the system volume.
	dataVolume, err := registryDataVolume(dataroot.OSFS{}, opts.workDir)
	if err != nil {
		logger.Error("ingest registry disabled: the data volume cannot be decided", "err", err)
		recordRegistryDisabled(opts, "the data volume cannot be decided: "+err.Error(), logger)
		return noStop, puller
	}
	cfg := registryConfig(opts, dataVolume, logger)
	svc, err := registrysvc.New(cfg)
	if err != nil {
		logger.Error("ingest registry disabled", "err", err)
		recordRegistryDisabled(opts, err.Error(), logger)
		return noStop, puller
	}
	stop, puller = startIngestRegistry(ctx, ingestRegistry{
		svc:      svc,
		port:     opts.registryPort,
		nodePort: opts.registryNodePort,
		nodeName: opts.nodeName,
		// This server's own Node, read with the same retained admin client the
		// Service is written with, for the NodePort certificate's addresses.
		nodes: cs.CoreV1().Nodes(),
		// The mesh address is what peers are advertised at and what the
		// relay binds; empty (single node) publishes no advertisement and
		// leaves the registry loopback-only, which is the whole truth there.
		meshIP: opts.meshIP,
		// The vm NAT segment contributes the relay's gateway bind — the only
		// address a Linux-guest Pod on this Mac can reach a host listener at
		// (it cannot reach loopback). A node that cannot host guests names no
		// segment and gets no such bind.
		vmNetSubnet: guestNATSubnet(vmCapable),
		hostingCMs:  cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
		advertCMs:   cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
		// The flat registry-k3sm Service + its hand-written EndpointSlice,
		// in the SAME namespace as the advertisement: the one cluster name
		// a native Pod and a vm guest reach the registry at. Written with
		// the retained admin client, exactly as the advertisement is; the
		// node identities that READ them already hold cluster-wide
		// services/endpointslices through k3sm:node-datapath (pkg/rbac).
		clusterSvcs:   cs.CoreV1().Services(registrysvc.FlatServiceNamespace),
		clusterSlices: cs.DiscoveryV1().EndpointSlices(registrysvc.FlatServiceNamespace),
		clusterDomain: opts.domain,
		// A server that joined an existing control plane leaves the flat
		// Service and the discovery document to the bootstrap server.
		joined:       opts.serverJoin,
		clusterCAPEM: joinedServerClusterCAPEM(opts, logger),
		workDir:      opts.workDir,
		mintServing:  serverRegistryServingMinter(opts, logger),
		gateAuth:     serverRegistryGateAuth(ctx, opts, restCfg, logger),
		logger:       logger,
	})
	// The image migration: the one-time copy of this node's user images into the
	// registry, a no-op once its journal is complete. It stops before the registry does.
	stopRegistry, stopMigration := stop, startImageMigration(ctx, opts, logger)
	stop = func() { stopMigration(); stopRegistry() }
	// The guest publication puts this server's verified guest boot pair into the
	// registry; the node starts it once it has ensured the pair. Only a
	// registry that came up gets it; it stops before the registry does.
	if puller.LocalHost != "" {
		publishGuest, stopGuest := startGuestPublication(ctx, opts.workDir, logger)
		puller.PublishGuest = publishGuest
		stopWithoutGuest := stop
		stop = func() { stopGuest(); stopWithoutGuest() }
	}
	// The early run, on the control-plane stop's lane, and runServer's deferred
	// backstop share one stage: whichever comes first runs the teardown, and the
	// other waits for it within its bound.
	stop = newSharedStage("ingest-registry-teardown", stop, registryTeardownBound, logger).run
	cpStop.precede(stop, registryTeardownBound)
	return stop, puller
}

// serverMesh is what step 2b leaves behind for the phases after it.
type serverMesh struct {
	// enroller is the ONE mesh enroller the self-enroll and the join supervisor
	// share; nil off the mesh path.
	enroller *meshEnroller
	// nodePasswords is the ONE node-password store: this node's own enroll binds
	// its name in it, and the join supervisor checks every worker against it.
	nodePasswords bootstrap.NodePasswordStore
	// down is the mesh teardown handle runServer's deferred teardown runs.
	down meshTeardown
	// podCIDR is the control-plane node's pod /24: on the mesh path the /24 this
	// server's --mesh-ip is the mesh-egress address of (serverSelfPodCIDR), and
	// the first-server default off it — the ONE value the routing-table locality
	// (step 4c) and the node's podnet adapter (step 5) both allocate against. It
	// is seeded before the enrol, so a failed enrol still leaves it agreeing with
	// the lo0 alias and the netd seed, which read the same derivation.
	podCIDR string
	// egressIP is the mesh-egress source the proxy binds for cross-node backend
	// dials, and peerEgress the peer mesh-egress /32s the NetworkPolicy table
	// always-allows. Empty until this node is on its own mesh — an empty
	// MeshEgressIP is the honest "no mesh here".
	egressIP   string
	peerEgress []string
	// dataPathRefused is set when this server's pod range is not its own to use
	// (isServerMeshDataPathRefusal): another node holds it, this name holds a
	// different one, or --mesh-ip names none. runServer then starts no datapath
	// and no node, while etcd, the apiserver and the controllers keep running.
	dataPathRefused error
}

// errServerMeshIPNoRange marks a --mesh-ip that names no node pod range.
var errServerMeshIPNoRange = errors.New("--mesh-ip names no node pod range")

// serverSelfPodCIDR is the pod /24 a server's --mesh-ip names: the range whose
// mesh-egress .1 the address is (install.MeshNodePodCIDR, the derivation the
// install's netd seed and the lo0 alias already use). A LOOPBACK mesh IP is the
// single-Mac posture, which has no range of its own and keeps the
// first-server default.
func serverSelfPodCIDR(meshIP string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(meshIP); err == nil && ip.IsLoopback() {
		return netip.ParsePrefix(defaultNodePodCIDR())
	}
	cidr, err := install.MeshNodePodCIDR(meshIP)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %w", errServerMeshIPNoRange, err)
	}
	return cidr, nil
}

// isServerMeshDataPathRefusal reports whether an enrollServerMesh failure means this
// server's pod range is not its own: running pods in it would duplicate another
// node's pod IPs, so the data path must not start. Every other mesh fault keeps
// its survivable, logged posture.
func isServerMeshDataPathRefusal(err error) bool {
	return errors.Is(err, ErrMeshIndexClaimed) || errors.Is(err, bootstrap.ErrMeshClaimRefused) || errors.Is(err, errServerMeshIPNoRange)
}

// serverMeshRefusalRemedy is the recovery a data-path refusal names. It states both
// paths, because which one applies depends on whether the cluster has quorum.
func serverMeshRefusalRemedy(err error) string {
	switch {
	case errors.Is(err, errServerMeshIPNoRange):
		return "reinstall this server with a --mesh-ip that is the first address of a free /24 inside 100.64.0.0/10 (for example 100.64.1.1)"
	case errors.Is(err, bootstrap.ErrMeshClaimRefused):
		return "this node name already holds a different pod range or a worker's row; re-addressing a server is manual: with quorum, `kubectl delete meshpeer <this node>` and `kubectl -n kube-system delete lease <its claim>`, then `sudo launchctl kickstart -k system/io.k3sm.server`; if a member is down, run `sudo k3sm server --cluster-reset` on the survivor first"
	}
	return "another node holds this server's pod range (named in the error, with its claim). With quorum: if that holder is stale, `kubectl delete meshpeer <holder>` and `kubectl -n kube-system delete lease <claim>`, otherwise reinstall this server with a free --mesh-ip; then `sudo launchctl kickstart -k system/io.k3sm.server`. If a member is down, run `sudo k3sm server --cluster-reset` on the survivor first (the HA guide's reset sequence)"
}

// serverDataPathParkInterval is how often a server parked on its data path says so
// again, so the reason stays in the log tail an operator reads.
const serverDataPathParkInterval = 10 * time.Minute

// parkServerDataPath is runServer's end on a data-path refusal: it says why, and
// what to do, and then waits for shutdown with the control plane still serving.
// It is NOT a crash: the crash-loop breaker is never told, because restarting
// would change nothing and would take this member's vote with it each time.
func parkServerDataPath(ctx context.Context, opts serverOptions, refusal error, logger *slog.Logger) error {
	remedy := serverMeshRefusalRemedy(refusal)
	say := func() {
		logger.Error("this server's pod range is not its own, so its node, pod network and mesh egress are NOT started; etcd, the apiserver and the controllers keep running",
			"node", opts.nodeName, "mesh-ip", opts.meshIP, "err", refusal, "remedy", remedy)
	}
	say()
	t := time.NewTicker(serverDataPathParkInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			say()
		}
	}
}

// enrollServerMesh is step 2b: THIS SERVER JOINS ITS OWN MESH, at the pod range
// its own --mesh-ip names.
//
// The enroller is constructed here, not at the supervisor (step 4d), because both
// callers must share ONE instance: its mutex serializes this process's claims, and
// two instances would contend on nothing. Its construction stays FAIL-CLOSED — a
// supervisor that cannot enroll is a control plane that rejects every join. Before
// the self-enroll it back-fills a range claim for every existing MeshPeer, so a
// cluster upgraded from before claims is protected from this start.
//
// A refusal that means the range is not this server's (isServerMeshDataPathRefusal)
// is returned in serverMesh.dataPathRefused, not as an error: runServer keeps the
// control plane up and starts no data path.
//
// The self-enroll itself is LOG-AND-CONTINUE, following the precedent
// provisionClusterPolicies sets and the repo's one rule for a fault on this
// process: UNSURVIVABLE faults exit (a dead control-plane child does, and the
// crash-loop breaker bounds the respawns); SURVIVABLE ones continue. A mesh-only
// defect is survivable — the control plane serves without it — so it must never
// take the process down. What is lost on failure is named in the log line,
// because "the server is not on its own mesh" is otherwise only visible as
// cross-node traffic that silently goes nowhere.
//
// It runs BEFORE step 3's provisioning, right behind the apiserver, because a
// worker reaches this server's API over the mesh: every provisioning second spent
// ahead of it was a second the worker's path stayed down. It needs nothing step 3
// provisions. The MeshPeer CRD is step 2a's, and every write here (the
// node-password Secret, the range claims, the MeshPeer, the mesh watch) rides the
// system:masters admin client, which the Node,RBAC authorizer does not evaluate.
// On a fresh datastore its first Lease and Secret writes therefore follow the
// control plane's healthy report at once, and it relies on bindSelfNodePassword's
// bounded retry to absorb the race with the system namespaces being created.
//
// It completes BEFORE step 4c builds the proxy (mesh.Start plumbs the mesh-egress
// lo0 alias the proxy's source bind depends on) and BEFORE step 4d opens the join
// listener (EnrollSelf holds this range's claim, so no worker can be assigned it
// in the window).
//
// meshDown is the teardown handle runServer has already deferred; the returned
// serverMesh.down is that handle, re-armed when the bring-up got far enough to
// own a utun.
func enrollServerMesh(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, kubeconfig string, meshDown meshTeardown, logger *slog.Logger) (serverMesh, error) {
	opts := plan.opts
	// The node-password store is built HERE, ahead of this node's own enroll, and
	// the SAME instance is handed to the join supervisor at step 4d. One instance
	// is the point: the binding this server takes for its OWN name has to live in
	// the store the join handler checks.
	//
	// It is datastore-backed on EVERY server (a kube-system Secret per node), so a
	// binding survives a restart: an in-memory store forgot every binding when the
	// process stopped, leaving each worker's name claimable by any join-token
	// holder until that worker rejoined. In HA the same Secrets are what make a
	// name bound on one server enforced on its siblings. It is built after the
	// apiserver is healthy (step 2's client) and before the join listener (step
	// 4d). There is NO backfill: workers bound before an upgrade to this store, or
	// before a datastore wipe, stay unbound until their next join.
	nodePasswords := serverNodePasswordStore(cs, logger)
	sm := serverMesh{nodePasswords: nodePasswords, down: meshDown, podCIDR: defaultNodePodCIDR()}
	if opts.meshIP == "" || plan.hierarchy == nil {
		return sm, nil
	}
	e, err := newMeshEnroller(restCfg, logger)
	if err != nil {
		return sm, fmt.Errorf("build mesh enroller: %w", err)
	}
	e.clusterDomain = opts.domain
	sm.enroller = e
	selfCIDR, err := serverSelfPodCIDR(opts.meshIP)
	if err != nil {
		sm.dataPathRefused = err
		return sm, nil
	}
	sm.podCIDR = selfCIDR.String()
	if err := e.BackfillClaims(ctx); err != nil {
		logger.Error("could not claim the pod range of every existing MeshPeer; a worker join can still be handed a range an existing peer holds until the next server start", "err", err)
	}
	if res, down, err := enrollSelfAndBringUpMesh(ctx, sm.enroller, nodePasswords, opts, selfCIDR, plan.mode, kubeconfig, logger); err != nil {
		// A bring-up that failed part-way still owns a utun, so the handle is
		// armed even here; it is a no-op when nothing came up.
		sm.down = down
		if isServerMeshDataPathRefusal(err) {
			// Not a return and not an exit: the control plane serves on, and
			// runServer parks only the data path (parkServerDataPath says why).
			sm.dataPathRefused = err
		} else {
			msg, attrs := serverMeshBringUpFailure(opts, err)
			logger.Error(msg, attrs...)
		}
	} else {
		// Arms the teardown runServer deferred, which runs SYNCHRONOUSLY on the way
		// out and after the control plane has stopped. The mesh watcher's own
		// Close is only a fallback — it runs after ctx is cancelled and races
		// process death, which on SIGTERM leaves the per-peer routes installed.
		sm.down = down
		sm.podCIDR = res.PodCIDR
		if plan.mode.DataPath() {
			sm.egressIP = res.MeshIP
			// A boot-time SNAPSHOT. A peer that enrolls after this
			// point reconverges in wireguard via the MeshPeer watch but is
			// not in this table until the next restart; the posture is
			// fail-open widen-only ("never a wrong deny"), so the gap
			// degrades attribution, not connectivity.
			sm.peerEgress = peerMeshEgressIPs(res.Peers)
		}
	}
	return sm, nil
}

// joinSupervisorDeps wires what every posture's join supervisor is built from.
// startJoinSupervisor adds the HA routes.
func joinSupervisorDeps(plan serverPlan, cs kubernetes.Interface, sm serverMesh) bootstrapServerDeps {
	opts := plan.opts
	return bootstrapServerDeps{
		hierarchy: plan.hierarchy,
		meshIP:    opts.meshIP,
		// THIS process's own node name, which the join handler refuses to serve
		// any request for. It is opts.nodeName and never a cluster-wide value:
		// in HA every server protects its own name here, and its siblings'
		// names are protected by their own processes plus the shared
		// node-password bindings step 2b takes.
		selfNodeName: opts.nodeName,
		// The cluster's own clients verify the registry by the cluster CA and one of
		// its Service names, the short ones included, so no node may take one.
		reservedNodeNames: append(tlsSANDNSNames(opts.tlsSANs), registrysvc.FlatServiceDNSNames(opts.domain)...),
		clusterDomain:     opts.domain,
		tokens:            bootstrap.NewFileTokenStore(bootstrap.TokensPath(opts.workDir), nil),
		// The store step 2b already bound this node's own name in.
		nodePasswords: sm.nodePasswords,
		enroller:      sm.enroller,
		apiServers:    []string{net.JoinHostPort(opts.meshIP, strconv.Itoa(opts.apiPort))},
		apiServersFunc: func(ctx context.Context) []string {
			return sm.enroller.serverAPIEndpoints(ctx, opts.nodeName, opts.meshIP, opts.apiPort, nodeReadyFunc(cs))
		},
	}
}

// startJoinSupervisor is step 4d: the worker-join supervisor (mesh-bound; mints
// node certs + enrolls peers), plus the CA-bundle endpoint in the HA posture. Only
// when multi-node is enabled (sm.enroller non-nil); the join across two Macs is
// covered by the multi-node acceptance run (step 2a has already ensured the MeshPeer CRD the enroller's write
// lands in, and step 2b has already claimed this server's range through this same
// enroller).
//
// A join is answered with this server's apiserver first and then every other
// server whose Node is Ready (serverAPIEndpoints), read per join. In the etcd
// posture the member route reserves a joining server's mesh range before its
// member add (the enroller is the bootstrap.ServerMeshReserver), and the
// abandoned-claim janitor runs beside it.
//
// The returned stop closes the local etcd admin client the HA member routes use;
// it is noStop when no such client was built.
func startJoinSupervisor(ctx context.Context, plan serverPlan, cs kubernetes.Interface, sm serverMesh, logger *slog.Logger) (stop func()) {
	stop = noStop
	if sm.enroller == nil {
		return stop
	}
	opts := plan.opts
	deps := joinSupervisorDeps(plan, cs, sm)
	var members func(context.Context) ([]bootstrap.EtcdMember, error)
	// Serve the AES-256-GCM CA bundle authorized by the
	// SERVER-class token ONLY (never a worker), sealing the live hierarchy; publish
	// the sealed envelope to the shared datastore (the k3s bootstrap-key model).
	if opts.etcdPosture() {
		bundle := &liveBundleSource{hierarchy: plan.hierarchy, secret: plan.serverSecret}
		deps.bundle = bundle
		deps.serverAuth = bootstrap.NewStaticServerSecret(plan.serverSecret)
		if sealed, err := bundle.SealedBundle(ctx); err != nil {
			logger.Error("seal bootstrap bundle for datastore", "err", err)
		} else if err := publishBootstrapBundle(ctx, cs, sealed); err != nil {
			logger.Warn("publish bootstrap bundle to datastore", "err", err)
		}
		// The etcd member routes: a joining server is added as a learner and
		// later promoted by THIS server, against its own member over loopback
		// with its etcd client identity. Not served if the client cannot be
		// built — a server that cannot admit members still serves everything
		// else, and a joiner retries.
		if admin, err := executor.NewLocalEtcdAdmin(ctx, opts.workDir, opts.kinePort); err != nil {
			logger.Error("etcd member routes disabled: cannot reach the local etcd member", "err", err)
		} else {
			stop = func() { _ = admin.Close() }
			joiner := localMemberJoiner{admin: admin}
			deps.members = joiner
			deps.serverMesh = sm.enroller
			members = joiner.MemberList
		}
	}
	go runMeshClaimJanitor(ctx, sm.enroller, opts.workDir, opts.nodeName, members, logger)
	go func() {
		if err := startBootstrapServer(ctx, deps, logger); err != nil && ctx.Err() == nil {
			logger.Error("worker-join supervisor", "err", err)
		}
	}()
	return stop
}

// startProvisioner is step 4e: the APFS local-path provisioner, a pure API-object
// controller that registers the local-path StorageClass and creates a Retain,
// node-affinity-pinned PV for each PVC the scheduler has placed. It does NO
// filesystem I/O — runtimed empty-creates the per-(namespace, claim) dir on the
// consuming node. The class BasePath is the RESOLVED runtime root (opts.podRoot —
// the same root runtimed derives per-PVC dirs against), NOT the root-only
// storagev1.DefaultBasePath. Started once the apiserver is healthy and drained
// BEFORE exec.Stop tears the control plane down: runServer defers the returned
// stop AFTER exec.Stop's defer, so LIFO runs it FIRST — the provisioner never
// writes a PV against a draining apiserver. provCtx lets the drain cancel it even
// if startNode returns an error (ctx not yet cancelled), avoiding a shutdown hang.
func startProvisioner(ctx context.Context, plan serverPlan, cs kubernetes.Interface, logger *slog.Logger) (stop func()) {
	prov := provisioner.New(cs, provisioner.ClassForRoot(plan.opts.podRoot), logger)
	provCtx, provCancel := context.WithCancel(ctx)
	provDone := make(chan struct{})
	go func() {
		defer close(provDone)
		if err := prov.Run(provCtx); err != nil && provCtx.Err() == nil {
			logger.Error("local-path provisioner", "err", err)
		}
	}()
	return func() {
		provCancel()
		<-provDone
	}
}

// startServerOperators starts the server's operators: the MLX operator, the
// interconnect resolver, the update controller, the host cpu taint reconciler,
// then whatever serverOperators lists. Its stop drains them in reverse order (the
// listed ones first, then the host cpu taint reconciler), before exec.Stop
// tears the control plane down, exactly as separate defers in runServer would.
// It also starts the hourly update check for `k3sm status`, which ends with
// ctx.
func startServerOperators(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, logger *slog.Logger) (mlxGPU *operator.RuntimeGPU, stop func()) {
	mlxGPU, stopMLX := startMLXOperator(ctx, plan, restCfg, cs, logger)
	stopInterconnect := startInterconnectResolver(ctx, plan, restCfg, cs, logger)
	// A dynamic client that cannot be built leaves the update row without
	// the managed update in progress; the release check still runs.
	var dyn dynamic.Interface
	if d, err := dynamic.NewForConfig(restCfg); err != nil {
		logger.Error("update record: the update row will not show a roll: build its dynamic client", "err", err)
	} else {
		dyn = d
	}
	go runUpdateRecorder(ctx, plan.opts.workDir, plan.opts.nodeName, releaseBaseURL(plan.opts.updateReleaseBase), cs, dyn, logger)
	stopUpdates := startUpdateController(ctx, plan, restCfg, cs, logger)
	stopHostLoad := startHostLoadReconciler(ctx, cs, logger)
	stopListed := startListedOperators(ctx, serverOperators, restCfg, logger)
	return mlxGPU, func() {
		stopListed()
		stopHostLoad()
		stopUpdates()
		stopInterconnect()
		stopMLX()
	}
}

// startHostLoadReconciler starts the host cpu taint reconciler (pkg/hostload):
// it keeps the k3sm.io/host-cpu-busy PreferNoSchedule taint on the nodes whose
// HostCPUBusy condition is True, so new unpinned pods prefer a Mac whose host is
// not saturated. It runs on the in-process admin client like the other server
// operators, because NodeRestriction forbids a node from changing its own
// taints. Every server runs one; their writes are resourceVersion-guarded and
// agree. A reconciler that cannot be built is logged and stop is noStop.
func startHostLoadReconciler(ctx context.Context, cs kubernetes.Interface, logger *slog.Logger) (stop func()) {
	r, err := hostload.New(hostload.Config{Client: cs, Log: logger})
	if err != nil {
		logger.Error("host cpu taint reconciler disabled", "err", err)
		return noStop
	}
	hCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := r.Run(hCtx); err != nil && hCtx.Err() == nil {
			logger.Error("host cpu taint reconciler", "err", err)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// updateSignerIssuer loads the cluster CA once, the way the server node's
// identity does (EnsureHierarchy loads the existing CAs in every posture), and
// returns the controller's IssueSigner: each call mints a fresh one-day update
// signer from it, in memory.
func updateSignerIssuer(opts serverOptions) (func() (*certs.UpdateSigner, error), error) {
	h, err := certs.EnsureHierarchy(opts.workDir, opts.role(), opts.posture())
	if err != nil {
		return nil, fmt.Errorf("load the CA hierarchy: %w", err)
	}
	if h.Cluster == nil || h.Cluster.Key == nil {
		return nil, errors.New("this server holds no cluster CA key")
	}
	return h.Cluster.IssueUpdateSigner, nil
}

// updateResolver is the controller's release resolver, reading the recorded
// --update-release-base when set and GitHub's index otherwise.
func updateResolver(rawBase string) updatectl.HTTPResolver {
	return updatectl.HTTPResolver{Base: releaseBaseURL(rawBase)}
}

// startUpdateController is the update step: the update controller (pkg/updatectl),
// which ensures the Update and UpdatePolicy CRDs and rolls the cluster to the release the
// singleton Update names, workers first and this server last. It runs under
// the in-process admin client, as the other server operators do, and under its
// own Lease, so one server of an HA control plane rolls at a time. Same
// lifetime as the MLX operator: drained before the control plane stops. A
// client or controller that cannot be built is logged and stop is noStop.
func startUpdateController(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, logger *slog.Logger) (stop func()) {
	dyn, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		logger.Error("update controller disabled: build its dynamic client", "err", err)
		return noStop
	}
	crd, err := apiextensionsclient.NewForConfig(restCfg)
	if err != nil {
		logger.Error("update controller disabled: build its apiextensions client", "err", err)
		return noStop
	}
	issueSigner, err := updateSignerIssuer(plan.opts)
	if err != nil {
		logger.Error("update controller disabled: no update signer", "err", err)
		return noStop
	}
	// The release pin root writes with `k3sm update apply --pin-sha256` binds a
	// roll to its digest before any node is touched.
	resolver := updatectl.PinnedResolver{Resolver: updateResolver(plan.opts.updateReleaseBase), WorkDir: plan.opts.workDir, Log: logger}
	c, err := updatectl.New(updatectl.Config{
		Client:      cs,
		Dynamic:     dyn,
		CRD:         crd,
		ServerNode:  plan.opts.nodeName,
		Resolver:    resolver,
		IssueSigner: issueSigner,
		Log:         logger,
	})
	if err != nil {
		logger.Error("update controller disabled", "err", err)
		return noStop
	}
	uCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := c.Run(uCtx); err != nil && uCtx.Err() == nil {
			logger.Error("update controller", "err", err)
		}
	}()
	return func() {
		cancel()
		// Bounded: a reconcile stuck on a hung apiserver call must not hold
		// the server's shutdown; the drain of the other operators goes on.
		select {
		case <-done:
		case <-time.After(updateControllerStopWait):
			logger.Warn("update controller did not stop in time; continuing shutdown", "wait", updateControllerStopWait)
		}
	}
}

// updateControllerStopWait bounds how long the server's shutdown waits for the
// update controller to return.
const updateControllerStopWait = 30 * time.Second

// startMLXOperator is step 4f: the MLX operator, which ensures the MLXModel CRD,
// then reconciles each MLXModel into a StatefulSet (one operator-owned Pod per rank
// for a sharded model) plus its headless and ClusterIP Services. Same lifetime and the same reasoning as the provisioner — started
// once the apiserver is healthy, and drained BEFORE exec.Stop tears the control
// plane down by a defer registered after it, so LIFO runs this one first. A
// client or operator that cannot be built is logged and stop is noStop.
//
// The GPU source is LIVE on this path. The pre-render fit check reads
// the node-local runtime's GPU facts, and this process is about to bring up
// that node in-process — so the source is created here, wired into the
// operator now, and ATTACHED to the node's runtime at step 5 bring-up
// (nodeOptions.attachRuntimeInfo). It is the same GetRuntimeInfo the
// node's capability probe reads, off the same runtime; no second connection.
//
// Until that attach lands — and forever, on a posture with no runtimed at all
// (--runtime hostprocess) — the source reports unknown, which SKIPS the fit
// check with a logged warning exactly as a nil source did. A wiring fault
// degrades; it never refuses a model and never crashes the reconcile.
func startMLXOperator(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, logger *slog.Logger) (mlxGPU *operator.RuntimeGPU, stop func()) {
	mlxGPU = operator.NewRuntimeGPU(logger)
	dynClient, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		logger.Error("build dynamic client for the mlx operator", "err", err)
		return mlxGPU, noStop
	}
	crdClient, err := apiextensionsclient.NewForConfig(restCfg)
	if err != nil {
		logger.Error("build apiextensions client for the mlx operator", "err", err)
		return mlxGPU, noStop
	}
	// The node cluster indices for interconnect path selection: the same
	// MeshPeer-backed source the interconnect resolver reads. Without it the
	// operator still serves every model, on the network path only.
	var indices func(context.Context) (interconnect.Indices, error)
	if list, err := meshPeerListerFor(restCfg); err != nil {
		logger.Error("mlx operator: no interconnect path (build its MeshPeer client); sharded models use the network", "err", err)
	} else {
		indices = meshPeerIndexSet(list)
	}
	mlxOp, err := operator.New(mlxOperatorConfig(cs, dynClient, crdClient, mlxGPU, indices, plan.opts.registryPort, plan.opts.domain, logger))
	if err != nil {
		logger.Error("build the mlx operator", "err", err)
		return mlxGPU, noStop
	}
	mlxCtx, mlxCancel := context.WithCancel(ctx)
	mlxDone := make(chan struct{})
	go func() {
		defer close(mlxDone)
		if err := mlxOp.Run(mlxCtx); err != nil && mlxCtx.Err() == nil {
			logger.Error("mlx operator", "err", err)
		}
	}()
	return mlxGPU, func() {
		mlxCancel()
		<-mlxDone
	}
}

// startServerLBHosting is steps 4g/4h: ingress hosting + the svclb decider,
// beside the netserve datapath (step 4c) and like it skipped under --network
// none (they splice/route to ClusterIP VIPs, which need the proxy's datapath).
//
// Both advertise the node's DERIVED globally-unicast InternalIP — see
// lbHostingConfigs, which owns the whole decision. opts.nodeIP is READ, never
// written back: it feeds the apiserver's --advertise-address/--bind-address.
//
// 4g: darwin-net's L7 ingress (RouteTable + SNI CertStore + class-filtered
// Watcher + Server) runs IN THIS PROCESS (server process only: ingress does not
// run on other nodes), fed by the same in-process ADMIN client:
// referenced TLS Secrets are fetched by name under it, so key bytes only
// ever live in the control-plane process and no RBAC is widened.
// --ingress-http-port/--ingress-https-port select the explicit high-port
// integration mode (never a silent fallback).
//
// 4h: the svclb decider (admin client) chooses which nodes host each
// LoadBalancer Service (the svclb.k3sm.io node-pool labels), stamps that set on
// the Service, and writes the whole status from the hosts that report every
// port bound on their own Node. The listeners themselves are the hosters':
// one per node process, started by startNode (this server's own node
// included), under each node's own identity. On a mesh server each node's
// address is its MeshPeer mesh address; without a mesh only this server's own
// node exists to host.
//
// ORDER IS LOAD-BEARING: the ingress host is started here, BEFORE startNode
// starts this node's hoster, so the ingress listeners take 80/443 first if a
// user LoadBalancer Service also claims them. The reserved-port set
// deliberately does NOT include 80/443 — those are legitimate LoadBalancer
// ports — so the residual race is a documented ceiling, not a guarded
// invariant.
func startServerLBHosting(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, nodeOpts nodeOptions, logger *slog.Logger) {
	opts, mode := plan.opts, plan.mode
	if !mode.DataPath() {
		return
	}
	lbCfg, ingressCfg, err := lbHostingConfigs(cs, nodeOpts, netdSocketFor(mode), opts.ingressHTTPPort, opts.ingressHTTPSPort, logger)
	if err != nil {
		logger.Error("ingress + svclb hosting disabled", "err", err)
		return
	}
	// Ensure the advertised address answers on this host BEFORE anything
	// advertises it (the wildcard listener cannot witness it).
	ensureAdvertisedNodeAlias(ctx, nodeOpts, logger)
	if ingressCfg.HTTPPort != 0 || ingressCfg.HTTPSPort != 0 {
		var ih *ingresshost.Host
		err := plan.lan.attach("", advertisedNodeIP(nodeOpts), func(sets lanSets) (lanFamily, error) {
			ingressCfg.BindAddrs = sets.listeners
			var err error
			if ih, err = ingresshost.New(ingressCfg); err != nil {
				return nil, err
			}
			return ingressLANFamily{h: ih}, nil
		})
		if err != nil {
			logger.Error("ingress hosting disabled", "err", err)
		} else {
			go func() {
				if err := ih.Run(ctx); err != nil && ctx.Err() == nil {
					logger.Error("ingress hosting", "err", err)
				}
			}()
		}
	} else {
		logger.Info("ingress hosting disabled (--ingress-http-port 0 --ingress-https-port 0)")
	}
	// The MeshPeer CRD exists only on a mesh server (ensureMeshPeerCRD); without
	// one there are no peers to address.
	// The addresses are served from a watch-backed cache, so a decider
	// reconcile does not LIST MeshPeers.
	var peersSynced cache.InformerSynced
	if opts.meshIP != "" {
		if lw, err := meshPeerListWatch(restCfg); err != nil {
			logger.Error("svclb decider: no MeshPeer address source; only this server's own node can be advertised", "err", err)
		} else {
			inf, list := meshPeerCache(lw)
			go inf.Run(ctx.Done())
			lbCfg.PeerAddresses = lbPeerAddresses(list)
			peersSynced = inf.HasSynced
		}
	}
	d, err := svclb.NewDecider(lbCfg)
	if err != nil {
		logger.Error("svclb decider disabled", "err", err)
		return
	}
	go func() {
		if peersSynced != nil {
			syncCtx, cancel := context.WithTimeout(ctx, meshPeerCacheSyncTimeout)
			if !cache.WaitForCacheSync(syncCtx.Done(), peersSynced) && ctx.Err() == nil {
				logger.Warn("svclb decider: the MeshPeer cache did not sync in time; starting with only this server's own node addressable until it does",
					"timeout", meshPeerCacheSyncTimeout.String())
			}
			cancel()
		}
		if err := d.Run(ctx); err != nil && ctx.Err() == nil {
			logger.Error("svclb loadbalancer decider", "err", err)
		}
	}()
}

// prepareServerNode is steps 4g/4h and the first half of 5: ingress hosting +
// the svclb decider (startServerLBHosting), then the admin client clearing a
// stale role label the node cannot (repairServerNodeLabels) and setting the
// control-plane role label the node may not set on itself (labelServerNode, in
// its own goroutine bound to ctx, because on a first boot the Node registers only
// after this returns), right before runServer hands the node options to startNode
// (the Virtual Kubelet node, reusing runNode's bring-up, which starts this node's
// svclb hoster). Last it starts the aggregated APIs of this build
// (startAggregatedAPIs), which need the advertised address; stop is theirs and is
// never nil.
func prepareServerNode(ctx context.Context, plan serverPlan, restCfg *rest.Config, cs kubernetes.Interface, nodeOpts nodeOptions, logger *slog.Logger) (stop func(), err error) {
	opts := plan.opts
	startServerLBHosting(ctx, plan, restCfg, cs, nodeOpts, logger)
	if err := repairServerNodeLabels(ctx, cs, opts.nodeName, logger); err != nil {
		return noStop, err
	}
	stop, err = startAggregatedAPIs(ctx, plan, restCfg, advertisedNodeIP(nodeOpts), logger)
	if err != nil {
		return noStop, err
	}
	go labelServerNode(ctx, cs.CoreV1().Nodes(), opts.nodeName, controlPlaneLabelRetry, logger)
	logger.Info(fmt.Sprintf("starting k3sm node %q (runtime=%s)", opts.nodeName, opts.rtName))
	return stop, nil
}

// nodeReadyFunc reports, per call, whether a node's Node object is Ready.
func nodeReadyFunc(cs kubernetes.Interface) func(ctx context.Context, node string) bool {
	return func(ctx context.Context, node string) bool {
		n, err := cs.CoreV1().Nodes().Get(ctx, node, metav1.GetOptions{})
		return err == nil && nodeIsReady(n)
	}
}

// repairServerNodeLabels clears, through the ADMIN client, the one piece of Node
// metadata an upgraded server's node can no longer manage itself: a
// kubernetes.io/role label recorded while the node ran as system:masters. Under
// its system:node identity NodeRestriction would refuse the status patch that
// removes it, every time.
func repairServerNodeLabels(ctx context.Context, cs kubernetes.Interface, nodeName string, logger *slog.Logger) error {
	stripped, err := stripStaleNodeRoleLabel(ctx, cs.CoreV1().Nodes(), nodeName)
	if err != nil {
		return err
	}
	if stripped {
		logger.Info("removed a stale label this node can no longer remove itself under its node identity", "node", nodeName, "label", staleNodeRoleLabel)
	}
	return nil
}

// kubeletServingFact records that the server's in-process node holds a kubelet
// serving pair minted from the cluster CA. It is pending from the plan's creation
// until serverNodeOptions runs setServerKubeletServing, which happens after the
// embedded add-ons first converge (the SANs need the node's addressing, step 4c).
// There is no "absent" state: a server either mints the pair or fails its boot.
// A nil fact is a plan with no node to mint for, which reads as decided and false.
// Safe for concurrent use: the Regate goroutine reads what the bring-up records.
type kubeletServingFact struct {
	minted atomic.Bool
	// kick carries one signal when minted first flips, so the gated add-ons are
	// re-decided at once instead of on the next RegateInterval tick. Buffered, so
	// the mint never blocks on the loop.
	kick chan struct{}
}

// newKubeletServingFact returns a pending fact.
func newKubeletServingFact() *kubeletServingFact {
	return &kubeletServingFact{kick: make(chan struct{}, 1)}
}

// markMinted records the mint and, the first time, signals kick. A nil fact
// ignores it.
func (f *kubeletServingFact) markMinted() {
	if f == nil {
		return
	}
	if f.minted.CompareAndSwap(false, true) {
		select {
		case f.kick <- struct{}{}:
		default:
		}
	}
}

// read reports whether the pair was minted, and whether that is known yet: a
// pending fact is undecided, a nil one is decided and false.
func (f *kubeletServingFact) read() (minted, decided bool) {
	if f == nil {
		return false, true
	}
	m := f.minted.Load()
	return m, m
}

// kicked is the channel markMinted signals; nil (never ready) for a nil fact.
func (f *kubeletServingFact) kicked() <-chan struct{} {
	if f == nil {
		return nil
	}
	return f.kick
}

// regateTicks merges the RegateInterval ticker with kick into the one tick
// channel Regate reads, so a kick runs one re-evaluation pass at once. It runs
// until ctx ends, then closes the returned channel; done is closed after that.
func regateTicks(ctx context.Context, tick <-chan time.Time, kick <-chan struct{}) (ticks <-chan time.Time, done <-chan struct{}) {
	out := make(chan time.Time)
	fin := make(chan struct{})
	go func() {
		defer close(fin)
		defer close(out)
		for {
			var t time.Time
			select {
			case <-ctx.Done():
				return
			case t = <-tick:
			case <-kick:
				t = time.Now()
			}
			select {
			case <-ctx.Done():
				return
			case out <- t:
			}
		}
	}()
	return out, fin
}

// addonPosture is the facts the gated embedded add-ons are checked against.
//
// ClusterCAKubeletServing is read off what this server minted, not off any
// kubelet's certificate. It ANDs two different leaves: the in-process node's
// kubelet serving pair minted from the cluster CA (plan.kubeletServing, recorded
// by serverNodeOptions), which is what metrics-server verifies, AND the
// apiserver's cluster-CA serving leaf (plan.cfg.ServingCertFile/ServingKeyFile),
// which is what makes kube-root-ca.crt the cluster CA it verifies against. Every server mints the kubelet
// pair or fails its boot, single-node included, and a worker exists only on a
// mesh cluster, where its join response carries a cluster-CA-issued serving cert.
// TestAddonPosture pins the inference.
//
// Until the pair is minted the posture is Undecided, so the start-up Converge
// neither applies nor withdraws a gated add-on; the mint then kicks one Regate
// pass at once (regateTicks), so a restart re-applies within moments. The Node read is the other undecided guard: a failed read, or a cluster
// with no Node at all (a stale LIST, or a fresh cluster before any node
// registers), is Posture.Undecided too, because only positive evidence may
// withdraw a working add-on. One Node is enough to decide.
func addonPosture(ctx context.Context, plan serverPlan, nodes nodeLister) addons.Posture {
	minted, decided := plan.kubeletServing.read()
	p := addons.Posture{
		ClusterCAKubeletServing: minted && plan.cfg.ServingCertFile != "" && plan.cfg.ServingKeyFile != "",
	}
	registered, err := nodes.List(ctx, metav1.ListOptions{Limit: 1})
	switch {
	case err != nil:
		p.Undecided = fmt.Sprintf("list nodes: %v", err)
	case len(registered.Items) == 0:
		p.Undecided = "no Node is registered yet"
	}
	if !decided {
		p.Undecided = "the control-plane node's kubelet serving cert is not minted yet"
	}
	return p
}

// nodeLister is the one call addonPosture makes: the clientset's
// CoreV1().Nodes() satisfies it.
type nodeLister interface {
	List(ctx context.Context, opts metav1.ListOptions) (*corev1.NodeList, error)
}
