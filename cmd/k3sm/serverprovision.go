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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/hostnet"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/interconnect"
	"k3sm.io/k3sm/pkg/registrysvc"
	"k3sm.io/runtimed/pkg/sandbox"
)

// serverPKI is the mesh path's provisioned trust material; zero single-node.
type serverPKI struct {
	// hierarchy is the CA hierarchy the mesh path ensured; nil single-node.
	hierarchy *certs.Hierarchy
	// serverSecret is the server-bootstrap secret; empty single-node.
	serverSecret string
}

// serverPlan is what provisioning decided for `k3sm server`, frozen for the
// post-bring-up phases. startControlPlane builds it BY VALUE only after the HA
// etcd member route has had its say over the executor Config (joinEtcdMember),
// and every phase helper takes the plan, never a Config: so the phases read the
// Config the executor was started with. runServer's own pre-freeze cfg and pki
// locals stay in scope after that (cfg.OnComponentExit has to be assigned in
// runServer's body), and nothing after startControlPlane reads them; that is a
// convention of runServer's body, not a guarantee the types enforce.
//
// The plan carries key material: the CA hierarchy (private keys included), the
// server-bootstrap secret, cfg.Token (the static admin token) and, in opts, the
// HA join token. It must never be logged, printed with %v, or serialized.
type serverPlan struct {
	opts serverOptions
	mode hostnet.Mode
	cfg  executor.Config
	serverPKI
	// interconnectMetrics is the process's interconnect metrics, shared by the
	// resolver (startInterconnectResolver) and the in-process node's reporter
	// so one kubelet-endpoint route serves both.
	interconnectMetrics *interconnect.Metrics
	// lan is the daemon's LAN switch (startDaemonLAN): the datapath, the
	// ingress host and the node's svclb hoster attach to it, and SIGHUP moves
	// them all.
	lan *lanSwitch
	// kubeletServing is whether the in-process node's kubelet serving pair was
	// minted from the cluster CA. It is shared by pointer because the plan is
	// passed by value: serverNodeOptions records it after the embedded add-ons
	// first converged, and addonPosture reads it on every re-evaluation.
	kubeletServing *kubeletServingFact
}

// errServerTokenAsAdmin refuses a server-class join token on a start where it
// would become the apiserver's static admin token.
var errServerTokenAsAdmin = errors.New("a server-class join token cannot be this server's static admin token")

// refuseServerTokenAsAdmin is that refusal: any start that is not a
// --server-join loads opts.token as the static system:masters bearer token, so
// a token of the K10<hash>::server:<secret> shape there is a join credential in
// the wrong place. The message names where the token came from, never its value.
func refuseServerTokenAsAdmin(opts serverOptions) error {
	if opts.serverJoin || opts.token == "" {
		return nil
	}
	if _, err := bootstrap.ParseServerToken(opts.token); err != nil {
		return nil
	}
	from := "--token or $K3SM_TOKEN"
	if opts.tokenFile != "" {
		from = "the token file " + opts.tokenFile
	}
	return fmt.Errorf("%w (from %s): it is used only with --server-join, to add this server to an existing HA control plane; without --server-join the token here is the admin bearer token, so point --token-file at the admin token the install staged, or add --server-join if this server is joining", errServerTokenAsAdmin, from)
}

// validateServerOptions runs every refusal that touches no state: the admin
// token file, the HA flag shape, the port ranges, the node name and the
// work-dir guards. It canonicalizes opts.nodeName and resolves opts.token in
// place.
func validateServerOptions(opts *serverOptions, workDirErr error, logger *slog.Logger) error {
	// The work dir, normalised and checked before any other use of it: the pod
	// sandbox denies <data root>/server only, so a server work dir anywhere else
	// would leave the datastore, the CA keys and the registry store open to pods.
	if opts.workDir != "" {
		workDir, err := resolveWorkDirLayout(opts.workDir, sandbox.ServerSubdir)
		if err != nil {
			return err
		}
		opts.workDir = workDir
	}
	// The token, from the file the installed daemon is pointed at: the static
	// admin token, or on an HA server-join the server-class JOIN token. Resolved
	// BEFORE any state is touched, because a token file that is there and cannot
	// be used (group-readable, empty, unreadable) is terminal: it names a
	// credential the operator believes is in play, and coming up past it would
	// mint a different one and leave every `kubectl` call Unauthorized.
	//
	// The two credentials cannot be swapped by this, in either direction. The
	// join path never makes its token the apiserver's static credential
	// (serverExecutorConfig), and the CA-bundle import and the etcd member route
	// accept only a server-class token, so an admin token handed to a joining
	// server fails there, by name. The reverse, a server-class token reaching a
	// start that is NOT a server-join, is refused below: there it would become
	// a system:masters bearer token, and a credential that reconstructs every
	// cluster CA must not also be one that authenticates as cluster-admin.
	//
	// An ABSENT file is not terminal, exactly as it is not for the agent: the
	// executor then generates a token and writes its own kubeconfig, which is
	// what a bare `k3sm server` has always done.
	absent, terr := resolveTokenFile(opts.tokenFile, &opts.token)
	if terr != nil {
		return terr
	}
	switch {
	case absent && opts.serverJoin:
		logger.Warn("the server-join token file is not there; with --server this server cannot fetch the cluster CAs or reach the etcd member route until it is (re-run `sudo k3sm install --server-join … --token-file <file>`)",
			"path", opts.tokenFile)
	case absent:
		logger.Warn("the admin token file is not there; this start generates a token and writes its own kubeconfig, so an admin kubeconfig written by an earlier install will not authenticate",
			"path", opts.tokenFile)
	}
	if err := refuseServerTokenAsAdmin(*opts); err != nil {
		return err
	}

	// The HA flag shape, before any state is touched: a refusal here costs nothing,
	// where the executor's own check would fire after CAs and kubeconfigs exist.
	if err := opts.validateEtcdFlags(); err != nil {
		return err
	}

	// 0 is refused too: the node reads a zero kubelet port as "no derived address"
	// and would fail on an empty listen address once the control plane is up.
	if opts.kubeletPort < 1 || opts.kubeletPort > 65535 {
		return fmt.Errorf("--kubelet-port must be between 1 and 65535, got %d", opts.kubeletPort)
	}
	if opts.ingressHTTPPort < 0 || opts.ingressHTTPPort > 65535 {
		return fmt.Errorf("--ingress-http-port %d out of range 0-65535", opts.ingressHTTPPort)
	}
	if opts.ingressHTTPSPort < 0 || opts.ingressHTTPSPort > 65535 {
		return fmt.Errorf("--ingress-https-port %d out of range 0-65535", opts.ingressHTTPSPort)
	}
	if _, err := dataroot.ParseLBPrivilegedPorts(opts.lbPrivilegedPorts); err != nil {
		return err
	}
	if opts.registryPort < 0 || opts.registryPort > 65535 {
		return fmt.Errorf("--registry-port %d out of range 0-65535 (0 disables)", opts.registryPort)
	}
	if err := registrysvc.ValidateNodePort(opts.registryNodePort); err != nil {
		return fmt.Errorf("--registry-node-port: %w", err)
	}
	if opts.registryNodePort != 0 && opts.registryPort == 0 {
		return fmt.Errorf("--registry-node-port %d needs the registry, which --registry-port 0 turns off", opts.registryNodePort)
	}
	if len(opts.registryQuota) != 0 && opts.registryPort == 0 {
		return errors.New("--registry-quota needs the registry, which --registry-port 0 turns off")
	}
	// The node name is checked ONCE, here, before anything keys on it: from this
	// point opts.nodeName is canonical for the self-name guard, this node's own
	// node-password binding, its certificates and its Node object alike.
	nodeName, nerr := canonicalServerNodeName(opts.nodeName)
	if nerr != nil {
		return nerr
	}
	opts.nodeName = nodeName
	if opts.workDir == "" {
		if workDirErr != nil {
			return fmt.Errorf("resolve control-plane work-dir: %w (pass --work-dir)", workDirErr)
		}
		return fmt.Errorf("control-plane work-dir is empty (pass --work-dir)")
	}
	// Refuse a shadowed data root before touching it: writing the work-dir into
	// a declared-but-unmounted mountpoint would build a fresh, empty datastore
	// that hides the real volume's.
	if err := refuseShadowedWorkDir(dataroot.OSFS{}, opts.workDir, install.DefaultDataRoot); err != nil {
		return err
	}
	// --cluster-init over an existing single-node datastore, refused before
	// anything is written: the executor checks it again at provision, but by then
	// this function has minted CAs and written kubeconfigs into the work dir.
	if err := executor.RefuseClusterInitOverSQLite(executor.Config{WorkDir: opts.workDir, Etcd: opts.etcdConfig()}); err != nil {
		return err
	}
	// An etcd server whose snapshot restore stopped between its renames has no data
	// dir and the restore's directories beside it. Refused here, before the HA join
	// could add a fresh member or an init member could bootstrap an empty cluster;
	// the executor checks it again at provision.
	if opts.etcdConfig() != nil {
		if err := executor.RefuseInterruptedEtcdRestore(opts.workDir); err != nil {
			return err
		}
	}
	// Fail fast if the work-dir is not writable (the unprivileged control plane
	// must not EACCES mid-bring-up against the root-owned default).
	return executor.EnsureWorkDirWritable(opts.workDir)
}

// preflightServer validates opts (validateServerOptions), builds the crash-loop
// breaker, serves --clear-crashloop and --cluster-reset, defaults opts.podRoot,
// and resolves the one `--network` backend. done reports that this start ends
// here, with err as its result (nil after --clear-crashloop).
func preflightServer(opts *serverOptions, workDirErr error, logger *slog.Logger) (breaker *crashBreaker, mode hostnet.Mode, done bool, err error) {
	if err := validateServerOptions(opts, workDirErr, logger); err != nil {
		return nil, mode, true, err
	}
	if err := checkNodePortAddresses(&opts.nodePortAddresses, opts.network); err != nil {
		return nil, mode, true, err
	}
	if _, err := releaseBase(opts.updateReleaseBase); err != nil {
		return nil, mode, true, err
	}
	// The snapshot schedule, refused before anything is written when it cannot
	// run, and said once when it is not read.
	if err := opts.validateEtcdSnapshotFlags(); err != nil {
		return nil, mode, true, err
	}
	opts.logEtcdSnapshotPosture(logger)
	// The crash-loop circuit breaker. Every component crash below is
	// recorded under the work dir; once CrashLoopThreshold of them land inside
	// CrashLoopWindow the record is tripped and this daemon PARKS instead of
	// bringing the control plane up — resident and idle, because the server
	// plist's KeepAlive is a bare `true` and launchd would respawn any exit
	// straight back into the same failure. The park ends when an operator clears
	// the record (`k3sm server --clear-crashloop`, or deleting the file) or on a
	// stop signal. The status row names the marker and the remedy.
	breaker = newCrashBreaker(opts.workDir, logger)
	if opts.clearCrashLoop {
		if err := executor.ClearCrashRecord(breaker.path); err != nil {
			return nil, mode, true, fmt.Errorf("clear crash-loop record: %w", err)
		}
		logger.Info("crash-loop record cleared; a parked daemon will now restart itself", "path", breaker.path)
		return nil, mode, true, nil
	}
	if opts.clusterReset {
		return nil, mode, true, runClusterReset(*opts, logger)
	}
	// --tls-san: an invalid name is refused here, after the maintenance exits
	// above so a bad name never blocks them, on every topology; an IP this Mac no
	// longer holds is only warned about (checkServerTLSSANs).
	if err := checkServerTLSSANs(opts.tlsSANs, opts.meshIP, opts.nodeIP, opts.nodeName, install.DefaultServiceCIDR, logger); err != nil {
		return nil, mode, true, err
	}
	// runtimed's on-disk root is the work-dir's parent (so the SBPL Posture.WorkDir
	// resides under the daemon home and its containment check is active).
	if opts.podRoot == "" {
		opts.podRoot = executor.RuntimeRoot(opts.workDir)
	}

	// ONE construction-time decision (the `--network` backend): auto → root uses the
	// direct ops, unprivileged (the _k3sm control plane) routes the proxy/mesh
	// privileged ops through the root k3sm-netd helper; none → control-plane-only
	// (no datapath, no probe — CI/dev). Fail fast if the helper is selected but
	// unreachable, rather than wedging every pod in ContainerCreating.
	mode, err = hostnet.Resolve(opts.network)
	if err != nil {
		return nil, mode, true, err
	}
	logger.Info("host-network backend", "network", opts.network, "backend", mode.Backend.String())
	return breaker, mode, false, nil
}

// admitServerStart decides whether this start may bring a control plane up at
// all. A secrets-encryption refusal or a tripped crash-loop breaker PARKS the
// daemon (done, with the park's result as err); a failed backend probe is
// returned. Otherwise it yields the encryption provider config the executor
// starts with.
func admitServerStart(ctx context.Context, opts serverOptions, breaker *crashBreaker, mode hostnet.Mode, logger *slog.Logger) (encryptionConfig string, done bool, err error) {
	// Secrets encryption at rest, decided from the credential pair under the
	// work dir BEFORE any CA-bundle import or datastore start: a datastore
	// opened under the wrong key (or none) serves Secrets it cannot read, or
	// writes plaintext beside ciphertext. A refusal PARKS, for the crash-loop
	// park's reason: launchd would respawn an exit straight back into it.
	encryptionConfig, encErr := executor.EncryptionAtStart(executor.OSEncryptionStore{}, opts.workDir, opts.etcdPosture(), uint32(os.Geteuid()))
	if encErr != nil {
		logger.Error("refusing to start the control plane: "+encErr.Error(),
			"key-file", executor.EncryptionConfigPath(opts.workDir), "status-with", "k3sm secrets-encrypt status")
		return "", true, parkWhileEncryptionRefused(ctx, opts.workDir, opts.etcdPosture(), uint32(os.Geteuid()), crashLoopPollInterval, logger)
	}
	if rec := breaker.load(); rec.Tripped() {
		last, _ := rec.Last()
		logger.Error(parkReason(last), "path", breaker.path, "tripped-at", rec.TrippedAt.Format(time.RFC3339),
			"last-component", last.Component, "crashes-in-window", rec.Recent(time.Now()),
			"leader-lost-in-window", rec.LeaderLost(time.Now()),
			"clear-with", "k3sm server --clear-crashloop")
		return "", true, parkUntilCleared(ctx, breaker.path, crashLoopPollInterval, logger)
	}

	if err := mode.Probe(ctx); err != nil {
		return "", true, err
	}
	return encryptionConfig, false, nil
}

// provisionControlPlane builds the executor Config, runs the HA server-join CA
// import, on the mesh path ensures the CA hierarchy and the apiserver's
// mesh-bound posture (provisionMeshPKI), and on every topology issues the
// apiserver's cluster-CA serving leaf (provisionServingLeaf). It may rewrite
// opts.nodeIP.
func provisionControlPlane(ctx context.Context, opts *serverOptions, encryptionConfig string, logger *slog.Logger) (cfg executor.Config, pki serverPKI, err error) {
	cfg = serverExecutorConfig(*opts, encryptionConfig, logger)
	// HA server-join: a SECOND control-plane server reconstructs the IDENTICAL
	// cluster + signing CAs from the first server's AES-256-GCM bootstrap bundle BEFORE
	// EnsureHierarchy (which then LOADS them). FAIL CLOSED — an import failure halts
	// bring-up; we never fall through to minting fresh, divergent CAs (cluster trust
	// split). Requires the server-class token (--token-file, --token or $K3SM_TOKEN). The bundle and, after it,
	// the etcd member route (joinEtcdMember) are reached at --server over the
	// underlay — the existing server's bootstrap listener serves every interface — so
	// neither needs this server's mesh, which comes up after its control plane.
	if opts.serverJoin && opts.joinServer != "" {
		if opts.token == "" {
			return cfg, pki, fmt.Errorf("--server-join with --server requires the server-class join token (--token-file, --token or $K3SM_TOKEN)")
		}
		if err := importServerCABundle(ctx, *opts, logger); err != nil {
			return cfg, pki, fmt.Errorf("HA server-join: %w", err)
		}
	}

	// Multi-node: bind the apiserver + the worker-join supervisor on the mesh
	// interface ONLY, serve a cluster-CA-signed cert, wire --client-ca-file +
	// --kubelet-certificate-authority + --anonymous-auth=false. Single-node: the
	// same cluster-CA-signed serving leaf, on loopback.
	if opts.meshIP != "" {
		pki.hierarchy, pki.serverSecret, err = provisionMeshPKI(opts, &cfg, logger)
		if err != nil {
			return cfg, serverPKI{}, err
		}
		return cfg, pki, nil
	}
	if err := provisionServingLeaf(*opts, &cfg, logger); err != nil {
		return cfg, serverPKI{}, err
	}
	return cfg, pki, nil
}

// ensureHierarchy is certs.EnsureHierarchy, a seam so a test can see the role
// and posture provisionServingLeaf passes.
var ensureHierarchy = certs.EnsureHierarchy

// provisionServingLeaf is the one issuance path of the apiserver serving leaf,
// on every topology, run after the HA CA import and before the executor starts.
// It ensures the CA hierarchy with exactly the arguments the executor's own
// provisionComponentCerts passes (the server's CARole and certs.PostureKine:
// a joined server loads what its import installed and never mints), issues the
// leaf from the cluster CA (writeAPIServerServingCert), and sets
// ServingCertFile, ServingKeyFile and RootCAFile on cfg. It runs in the
// _k3sm server process, which already holds the CA key; it never mints a CA
// anywhere else.
//
// It is re-run on every boot, so a pair a crash left half-written is replaced
// by the next start. A failure is logged at Error naming the leaf's path and
// the recovery, and stops the start: there is no self-signed fallback.
func provisionServingLeaf(opts serverOptions, cfg *executor.Config, logger *slog.Logger) error {
	certFile := certs.APIServerServingCertPath(opts.workDir)
	fail := func(err error) error {
		logger.Error("could not issue the apiserver serving certificate from the cluster CA; the control plane will not start without it",
			"path", certFile, "err", err,
			"recover-with", "sudo launchctl kickstart -k system/"+install.ServerLabel+" (or remove "+certFile+" and "+certs.APIServerServingKeyPath(opts.workDir)+", then kickstart)")
		return fmt.Errorf("apiserver serving certificate %s: %w", certFile, err)
	}
	h, err := ensureHierarchy(opts.workDir, cfg.CARole(), certs.PostureKine)
	if err != nil {
		return fail(fmt.Errorf("ensure CA hierarchy: %w", err))
	}
	servingCert, servingKey, err := writeAPIServerServingCert(opts.workDir, h.Cluster, opts.meshIP, opts.nodeIP, opts.nodeName, opts.tlsSANs, logger)
	if err != nil {
		return fail(err)
	}
	cfg.ServingCertFile = servingCert
	cfg.ServingKeyFile = servingKey
	// The CA that ISSUED that serving leaf is what the controller-manager must
	// republish as every namespace's kube-root-ca.crt — the anchor every Pod uses to
	// verify the apiserver. Set beside the serving pair because the two are one
	// posture.
	cfg.RootCAFile = certs.ClusterCACertPath(opts.workDir)
	logLegacyCertDir(opts.workDir, logger)
	// The hosts that leaf names, published for an unprivileged `k3sm status`
	// to anchor the user's kubeconfig against.
	publishServerEndpoints(opts.workDir, opts.apiPort, logger)
	return nil
}

// logLegacyCertDir logs, once per boot, that the work dir still holds the
// apiserver's self-signed --cert-dir from a release before the cluster-CA
// serving leaf. Nothing reads or removes it: it is kept one release as the
// rollback artifact, because the previous release's install pins its
// apiserver.crt.
func logLegacyCertDir(workDir string, logger *slog.Logger) {
	dir := executor.APIServerCertDir(workDir)
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		logger.Info("legacy apiserver self-signed cert dir is kept one release as the rollback artifact; nothing reads it", "path", dir)
	}
}

// serverExecutorConfig is the control plane's executor Config before the mesh
// posture and the HA member route touch it.
func serverExecutorConfig(opts serverOptions, encryptionConfig string, logger *slog.Logger) executor.Config {
	cfg := opts.executorConfig(logger)
	cfg.WorkDirHold = opts.workDirHold
	// Packaged install: `k3sm install` stages the control-plane payload at
	// <install-dir>/bin beside the daemon binary; boot seeds the workdir from it
	// so it never shells out to gh/go (absent under launchd as _k3sm). Dev shells
	// (no bin/ sibling) keep the acquisition fallbacks.
	if dir, err := install.ExecutableDir(); err == nil {
		if fi, serr := os.Stat(filepath.Join(dir, "bin")); serr == nil && fi.IsDir() {
			cfg.PayloadBinDir = filepath.Join(dir, "bin")
		}
	}
	// HA: cfg.Etcd (from executorConfig) runs an etcd member in place of kine and
	// turns on scheduler/KCM leader election so only one server is active.
	cfg.EncryptionProviderConfig = encryptionConfig
	if encryptionConfig != "" {
		logger.Info("secrets encryption at rest is on", "provider", executor.EncryptionProviderName, "config", encryptionConfig)
	}
	if cfg.Etcd != nil {
		logger.Info("HA datastore mode: embedded etcd member; scheduler/KCM leader-elected",
			"cluster-init", opts.clusterInit, "server-join", opts.serverJoin, "member", cfg.Etcd.Name, "peer-ip", cfg.Etcd.PeerIP)
	}
	// Standalone (non-HA-join): --token is the STATIC ADMIN bearer token — it must be
	// BOTH what the apiserver loads into its token-auth-file (system:masters) AND what
	// `k3sm install` wrote into the admin kubeconfig, or every admin request is
	// Unauthorized. Empty (a bare `k3sm server`) lets the
	// executor generate one + write its own kubeconfig. In the HA server-join path
	// --token is instead the JOIN token (consumed above to fetch the CA bundle); the
	// executor generates its own static token and HA admin auth is a client cert, so
	// the join token must NOT become the apiserver's static credential.
	if !opts.serverJoin {
		cfg.Token = opts.token
	}
	return cfg
}

// provisionMeshPKI is the mesh path's half of control-plane provisioning: the CA
// hierarchy (plus the etcd CAs in HA), the server-bootstrap secret, the HA admin
// kubeconfig, the mesh nodeIP rewrite, the cluster-CA serving leaf
// (provisionServingLeaf, the same path a single-node server takes), and the
// apiserver's mesh-bound posture written into cfg.
func provisionMeshPKI(opts *serverOptions, cfg *executor.Config, logger *slog.Logger) (*certs.Hierarchy, string, error) {
	// The posture's CAs (in HA the etcd server + peer CAs too, which ride the same
	// bootstrap bundle). A joined server (--server-join) LOADS what its import
	// installed and never mints: an absent CA is certs.ErrCANotImported, including
	// --server-join without --server, which imports nothing. A non-HA mesh server
	// mints no etcd CA.
	h, err := certs.EnsureHierarchy(opts.workDir, opts.role(), opts.posture())
	if err != nil {
		return nil, "", fmt.Errorf("ensure CA hierarchy: %w", err)
	}
	// The server-bootstrap secret (machine-generated ≥256-bit) — minted +
	// persisted on the first server, already saved by importServerCABundle on a
	// joining server. It is the CA-bundle endpoint credential AND the bundle's KDF
	// passphrase.
	serverSecret, err := bootstrap.LoadOrCreateServerSecret(serverSecretPath(opts.workDir))
	if err != nil {
		return nil, "", fmt.Errorf("server-bootstrap secret: %w", err)
	}
	// An admin kubeconfig authenticated by a signing-CA-issued
	// system:masters CLIENT CERT (reconstructible on every server from the shared
	// signing CA) + cluster-CA server verification — so kubectl works against ANY HA
	// server. Written beside the executor's loopback token kubeconfig (which the
	// in-process components keep). Log-and-continue: it is an operator convenience,
	// not a bring-up dependency.
	if err := writeAdminClientCertKubeconfig(adminKubeconfigPath(opts.workDir), fmt.Sprintf("https://%s:%d", opts.meshIP, opts.apiPort), h); err != nil {
		logger.Error("write HA admin kubeconfig", "err", err)
	} else {
		logger.Info("wrote HA admin kubeconfig (signing-CA client cert; usable against any server)", "path", adminKubeconfigPath(opts.workDir))
	}
	// The MESH rewrite. It runs here, at mesh bring-up, and must stay STRICTLY
	// BEFORE the pod-CIDR advertise derivation (advertisedNodeIP, applied inside
	// startNode / lbHostingConfigs): applied the other way round, a mesh server
	// would advertise its pod /24's mesh-egress .1 while its peers know it by
	// its mesh IP. (Each server's /24 is now the one its own --mesh-ip names, so
	// two HA servers no longer share a pod /24; the rewrite still keeps the
	// advertised address the one the peers route to.)
	opts.nodeIP = meshNodeIP(*opts)
	if err := provisionServingLeaf(*opts, cfg, logger); err != nil {
		return nil, "", err
	}
	anonFalse := false
	cfg.NodeIP = opts.meshIP
	cfg.BindAddress = opts.meshIP
	cfg.ClientCAFile = certs.SigningCACertPath(opts.workDir)
	cfg.KubeletCAFile = certs.ClusterCACertPath(opts.workDir)
	cfg.AnonymousAuth = &anonFalse
	// The supervisor is deliberately NOT mesh-bound: a joining worker reaches
	// it over the underlay, having no mesh until that join completes (see
	// bootstrapListenAddr).
	logger.Info("multi-node mode: apiserver bound to the mesh interface; the worker-join supervisor listens on every interface", "mesh-ip", opts.meshIP)
	return h, serverSecret, nil
}

// meshNodeIP is the node address a mesh server advertises: its --mesh-ip when
// --node-ip was left at the loopback default, else the explicit --node-ip. It is
// the same on every mesh server, HA or not, because the etcd peer address is a
// flag of its own (--etcd-peer-ip) and never reaches the node's addressing: an
// HA server's LAN address is on an interface already, and handing it to the node
// would have the pod network alias it on lo0 at startup (netd refuses, the
// daemon exits, launchd restarts it, and every restart reaps the node's pods).
func meshNodeIP(opts serverOptions) string {
	if isLoopbackDefault(opts.nodeIP) {
		return opts.meshIP
	}
	return opts.nodeIP
}

// componentExitHandler is the executor's OnComponentExit for `k3sm server`.
//
// A control-plane child that dies after bring-up must take this process with
// it. Nothing else watches them: the per-component reapers are the only
// observers, and their only readers are bring-up and teardown. So a
// kube-apiserver, kine, kube-scheduler or kube-controller-manager that dies
// at hour six would leave `k3sm server` running, so launchd's KeepAlive —
// a plain bool, and therefore a restart-on-EXIT policy — would never fire. The
// cluster would be wedged while `k3sm status` still reported the daemon up. That
// is worst for the scheduler and the controller-manager, which unlike the
// apiserver and kine have no /readyz row: a dead scheduler shows up only as
// pods that never leave Pending, and a dead KCM never shows up at all.
//
// Exiting is the k3s-faithful minimum and the smallest correct move.
// Respawning the child in-process is the larger one and is deliberately not
// taken here: every in-process client still holds a connection to the old
// apiserver, so a respawn would leave the node talking to a corpse.
//
// The first component to exit is stored in crashed, recorded on the breaker, and
// then crashCancel tears the process's context down. runServer's deferred crash
// check reads crashed back. A crash cancels ctx, and ctx feeds everything —
// so the error that actually reaches the exit line depends on WHERE bring-up had
// got to, and most of those errors are a bare "context canceled" that names
// nothing. Rewriting it there, once, covers every return path after the
// handler is wired: exec.Start (a component that crashes while a later one is
// still coming up), the RBAC and CRD provisioning in between, and startNode —
// which returns nil on a cancelled context, right for a signal but wrong for a
// crash, since exiting 0 would tell the operator this was a clean shutdown.
// launchd restarts either way (KeepAlive is an unconditional bool), so the exit
// status is for the human; the crash-loop breaker is what bounds the restarts.
//
// One exit is not a crash: on an HA server that loses etcd quorum, a
// kube-controller-manager or kube-scheduler that held its leader lease exits
// on purpose when it cannot renew it (leaderLeaseLost). That exit still
// restarts the daemon exactly like a crash — the component has to rejoin the
// next election — but it is recorded as executor.CrashOriginLeaderLost, which
// never counts toward the crash threshold and has a bound of its own, so
// repeated quorum loss no longer parks a server that is doing what upstream
// intends.
func componentExitHandler(crashed *atomic.Pointer[string], breaker *crashBreaker, probe controlPlaneProbe, crashCancel context.CancelFunc, logger *slog.Logger) func(name string, exitErr error, logPath, logTail string) {
	return func(name string, exitErr error, logPath, logTail string) {
		// First writer wins: the components die in a cascade (kine's exit takes
		// the apiserver with it), and the FIRST one names the actual cause.
		if crashed.CompareAndSwap(nil, &name) {
			if !leaderLeaseLost(probe, name, exitErr, logTail) {
				// The tail is already redacted and capped by pkg/executor, because
				// launchd captures this logger into a world-readable
				// /var/log/k3sm/server.log while the component log is 0600. The path
				// is logged so the operator knows where the unredacted original is.
				logger.Error("control-plane component exited; shutting down so launchd restarts the daemon",
					"component", name, "err", exitErr, "log", logPath, "log-tail", logTail)
				if breaker.record(name, logTail) {
					logger.Error("crash-loop breaker tripped; the next start will park until an operator clears the record",
						"path", breaker.path, "threshold", executor.CrashLoopThreshold, "window", executor.CrashLoopWindow)
				}
			} else {
				logger.Warn("control-plane component lost its leader lease and exited as upstream does; restarting the daemon so it rejoins the election (not counted as a crash)",
					"component", name, "exit-code", leaseLossExitCode, "log", logPath, "log-tail", logTail)
				if breaker.recordLeaderLost(name, logTail) {
					logger.Error("crash-loop breaker tripped on repeated leader-lease loss while its etcd, kine and apiserver children were running; the next start will park until an operator clears the record",
						"path", breaker.path, "threshold", executor.LeaderLostThreshold, "window", executor.CrashLoopWindow)
				}
			}
		}
		crashCancel()
	}
}

// controlPlaneProbe is what componentExitHandler asks of the running control
// plane to classify an exit. *supervisedProbe is the production one.
type controlPlaneProbe interface {
	// LeaderElected reports whether the scheduler and the controller-manager run
	// with leader election (the HA posture).
	LeaderElected() bool
	// ComponentExited reports whether the named child has exited; a name that
	// was never spawned reports false.
	ComponentExited(name string) bool
}

// supervisedProbe is the production controlPlaneProbe. componentExitHandler is
// wired into the executor's Config before the executor exists, so the
// executor is stored here as soon as it is constructed (startControlPlane),
// which is before any child is spawned. An empty probe answers as a
// single-node control plane — leader election off — so every exit it is asked
// about is classified the way it always was: as a crash.
type supervisedProbe struct {
	s atomic.Pointer[executor.Supervised]
}

func (p *supervisedProbe) set(s *executor.Supervised) { p.s.Store(s) }

func (p *supervisedProbe) LeaderElected() bool {
	s := p.s.Load()
	return s != nil && s.LeaderElected()
}

func (p *supervisedProbe) ComponentExited(name string) bool {
	s := p.s.Load()
	return s == nil || s.ComponentExited(name)
}

// leaseLossMessages maps each leader-elected component to the exact message its
// upstream OnStoppedLeading callback logs before it exits, as of the pinned
// Kubernetes release:
//
//   - kube-controller-manager, cmd/kube-controller-manager/app/controllermanager.go:
//     logger.Error(nil, "leaderelection lost/stopped"), then
//     klog.FlushAndExit(klog.ExitFlushTimeout, 1). (With the alpha
//     ControllerManagerReleaseLeaderElectionLockOnExit gate on it does not exit
//     there; k3sm does not enable it.)
//   - kube-scheduler, cmd/kube-scheduler/app/server.go:
//     logger.Error(nil, "Leaderelection lost"), then
//     klog.FlushAndExit(klog.ExitFlushTimeout, 1).
//
// klog's text format quotes a structured message, so the quotes are part of the
// match: they keep the controller-manager's leader-MIGRATION line
// ("migration leaderelection lost/stopped"), which k3sm never configures, from
// matching by substring. The pin is upstream text, so a version bump that
// rewords either line turns lease loss back into a crash — the safe direction —
// and TestLeaderLeaseLossIsNotACrash names the source lines to re-read.
var leaseLossMessages = map[string]string{
	"kube-controller-manager": `"leaderelection lost/stopped"`,
	"kube-scheduler":          `"Leaderelection lost"`,
}

// leaseLossExitCode is the status both components exit with on a lost lease
// (klog.FlushAndExit(..., 1)). Upstream has no distinct code for it — 1 is also
// what most fatal errors exit with — so the code is a necessary condition and
// the log line is the key.
const leaseLossExitCode = 1

// leaseLossPrerequisites are the children a leader-elected component depends
// on. If any of them is dead when the lease loss is reported, the lease was
// lost BECAUSE of a real crash, and the exit is recorded as one.
var leaseLossPrerequisites = []string{"etcd", "kine", "kube-apiserver"}

// leaderLeaseLost reports whether a component's exit is upstream's intended
// exit on a lost leader lease rather than a crash. All of these must hold:
// leader election is on; the component is the controller-manager or the
// scheduler; it exited with leaseLossExitCode; the last fatal-looking line of
// its redacted log tail is its lease-loss message (a lease-loss line followed by
// some other fatal is that other fatal); and etcd, kine and the apiserver are
// still running. Anything else is a crash, so a classification miss costs one
// crash entry, never a hidden crash.
func leaderLeaseLost(probe controlPlaneProbe, name string, exitErr error, logTail string) bool {
	msg, ok := leaseLossMessages[name]
	if !ok || probe == nil || !probe.LeaderElected() {
		return false
	}
	var coded interface{ ExitCode() int }
	if !errors.As(exitErr, &coded) || coded.ExitCode() != leaseLossExitCode {
		return false
	}
	if !lastFatalIsLeaseLoss(logTail, msg) {
		return false
	}
	for _, lower := range leaseLossPrerequisites {
		if probe.ComponentExited(lower) {
			return false
		}
	}
	return true
}

// lastFatalIsLeaseLoss reports whether the tail carries the lease-loss message
// and no fatal line after it. Ordinary log lines may follow it — the component's
// other goroutines keep logging until klog's flush-and-exit returns — but a
// klog fatal, a Go panic or a runtime fatal error after it means the process
// died of that instead.
func lastFatalIsLeaseLoss(tail, msg string) bool {
	lines := strings.Split(tail, "\n")
	at := -1
	for i, l := range lines {
		if strings.Contains(l, msg) {
			at = i
		}
	}
	if at < 0 {
		return false
	}
	for _, l := range lines[at+1:] {
		if fatalLine(l) {
			return false
		}
	}
	return true
}

// klogFatalHeader is a klog FATAL line's header: "F", MMDD, then the time.
var klogFatalHeader = regexp.MustCompile(`^F\d{4} \d{2}:\d{2}:\d{2}`)

func fatalLine(l string) bool {
	l = strings.TrimSpace(l)
	return klogFatalHeader.MatchString(l) || strings.HasPrefix(l, "panic:") || strings.HasPrefix(l, "fatal error:")
}

// startControlPlane runs the HA etcd member route over cfg, freezes the result
// into the serverPlan every later phase reads, then constructs the supervised
// executor from that plan's Config and brings it up, returning once every
// component is healthy. The plan is returned BY VALUE and only after the
// member route's Config reassignment, so nothing downstream reads a stale cfg.
//
// ctx is the crash-cancellable bring-up context; stop is the daemon's signal
// context, which only the bring-up recorder reads (noteBringUpFailure).
func startControlPlane(ctx, stop context.Context, opts serverOptions, mode hostnet.Mode, cfg executor.Config, pki serverPKI, breaker *crashBreaker, probe *supervisedProbe, logger *slog.Logger) (serverPlan, *executor.Supervised, error) {
	// On a joining HA server's first boot the etcd member route runs here, before the
	// executor (serveretcd.go): the member starts with the route's initial cluster.
	// A transient answer is retried in-process and never counted; a PERMANENT refusal
	// (a bad or foreign token, a refused name) is recorded as a permanent bring-up
	// failure, so the breaker parks on it instead of launchd re-asking forever. A
	// shutdown during the step is returned uncounted.
	cfg, err := joinEtcdMember(ctx, newServerEtcdJoin(opts), opts.joinServer, cfg, logger)
	if err != nil {
		noteEtcdMemberRouteFailure(breaker, logger, err)
		return serverPlan{}, nil, fmt.Errorf("HA server-join: %w", err)
	}
	plan := serverPlan{opts: opts, mode: mode, cfg: cfg, serverPKI: pki, interconnectMetrics: interconnect.NewMetrics(),
		lan: startDaemonLAN(ctx, opts.workDir, logger), kubeletServing: newKubeletServingFact()}
	exec := executor.NewSupervised(plan.cfg)
	// Before Start, so the exit handler can ask about any child it is told of.
	probe.set(exec)
	// A previous lap that timed out on an overloaded host backs this one off
	// (executor.BringUpBackoff); server path only, the agent has its own pacing.
	if err := breaker.awaitBringUpBackoff(ctx); err != nil {
		return plan, nil, fmt.Errorf("start control plane: %w", err)
	}
	logger.Info("bringing up k3sm control plane", "work-dir", opts.workDir, "api-port", opts.apiPort)
	if err := exec.Start(ctx); err != nil {
		// This is the place a control plane that never came up gets counted.
		// Without it the breaker saw post-mark crashes only, and a persistent
		// bring-up fault (a kine that cannot open its database, an apiserver whose
		// flags no longer parse) looped under the plist's bare KeepAlive forever.
		// OnComponentExit fires only for a component already marked supervised,
		// which for every component but etcd is the end of its bring-up; etcd is
		// supervised before its promotion and quorum waits, so a death there is
		// seen by both, and pkg/executor hands the report to exactly one of them
		// (the bring-up error wraps executor.ErrEtcdChildExited when the callback
		// took it, and noteBringUpFailure skips that). The recording happens here
		// rather than in pkg/executor because the breaker is the daemon's memory,
		// not the executor's.
		// stop, not ctx: a component crash cancels ctx too, and that bring-up
		// failure must still be recorded (cancelledByStop).
		noteBringUpFailure(stop, breaker, logger, err)
		return plan, nil, fmt.Errorf("start control plane: %w", err)
	}
	breaker.noteBringUpHealthy()
	return plan, exec, nil
}
