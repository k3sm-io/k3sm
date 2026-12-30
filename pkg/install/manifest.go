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

package install

import (
	"path/filepath"

	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/helmchart"
	"k3sm.io/k3sm/pkg/install/order"
	"k3sm.io/k3sm/pkg/netdsvc"
	"k3sm.io/runtimed/pkg/keystorepaths"
)

// artifactKind classifies a manifest entry so install/uninstall can perform the
// right operation (a launchd daemon tears down differently from a plain file).
type artifactKind int

const (
	// kindFile is a single root-owned file (e.g. the k3sm binary).
	kindFile artifactKind = iota
	// kindDir is a directory tree (e.g. the InstallDir sweep, DataRoot, LogDir).
	kindDir
	// kindDaemon is a launchd job: a compound of a Label AND its plistPath, torn
	// down as Bootout(label) THEN RemoveAll(plistPath) so the two never diverge.
	kindDaemon
	// kindServiceUser is the _k3sm no-login system user.
	kindServiceUser
	// kindKubeconfig is the admin kubeconfig written into the human's ~/.kube/config.
	kindKubeconfig
	// kindSymlink is a symlink whose target is another manifest artifact; laid
	// down after its target, removed only when it still points at that target.
	kindSymlink
)

// disposition is what uninstall does with an artifact install laid down.
type disposition int

const (
	// dispRemove is torn down on uninstall (the two plists; the InstallDir tree).
	dispRemove disposition = iota
	// dispInstallDirCovered lives under InstallDir and is removed by the single
	// RemoveAll(InstallDir) sweep — never individually (that would double-remove).
	dispInstallDirCovered
	// dispPreserve is installed but kept on uninstall: DataRoot (kine state.db +
	// mesh keys — nuking it loses data on reinstall), the human kubeconfig (may
	// hold other clusters), the _k3sm user, LogDir.
	dispPreserve
)

// artifact is one thing install lays down. Every path is derived from a Config
// accessor/const — never a re-hardcoded /Library/... literal (a third copy of a
// path is the same divergence bug this manifest exists to prevent). A daemon binds its Label and
// plistPath into one entry so a booted-out label can never leave a leaked
// KeepAlive plist (the original leak).
type artifact struct {
	kind  artifactKind
	disp  disposition
	path  string // file/dir/plist path; empty for kindServiceUser/kindKubeconfig
	label string // launchd label for kindDaemon; empty otherwise
	user  string // user name for kindServiceUser/kindKubeconfig; empty otherwise
	// target is what a kindSymlink entry points at — itself a manifest path, so
	// the link and its target cannot name different files. Empty otherwise.
	target string
	// assertExists records whether the path is expected on disk today. It is
	// false for entries an install may not have written (the InstallDir/bin
	// directory entry itself, the optional version markers, files a data root
	// from an older build lacks). The manifest proves the disposition
	// (InstallDir-covered), not on-disk presence.
	assertExists bool
	// oneshot marks a kindDaemon that RUNS AND EXITS rather than staying up
	// (io.k3sm.datavol). It changes two things and nothing else: the restart
	// sequence waits for the job to be LOADED rather than for a live pid, and
	// the post-restart verification does not demand a pid it was never going to
	// have.
	oneshot bool
	// afterBootout, when set, is the label whose bootout must have succeeded
	// in the same uninstall pass before this entry is removed: a directory
	// that holds the socket a still-loaded job's definition names stays.
	afterBootout string
}

// artifactManifest is the single source of truth for what install lays down and
// how uninstall tears it down. It is a pure func(Config) — hermetic and testable
// — deriving every path from the existing Config accessors/consts. Both Install
// (lay-down order + plist paths) and Uninstall (reverse-order teardown) consume
// it, closing the divergence between the two hardcoded lists that leaked the
// plists. Order is install order; uninstall walks it in reverse.
func artifactManifest(cfg Config) []artifact {
	cfg = cfg.withDefaults()
	items := []artifact{
		// The _k3sm service user — created before the server daemon can resolve it.
		// Preserved: its home is DataRoot; removing it orphans the data root.
		{kind: kindServiceUser, disp: dispPreserve, user: cfg.ServiceUser},

		// The InstallDir tree — the single RemoveAll(InstallDir) sweep on uninstall.
		{kind: kindDir, disp: dispRemove, path: cfg.InstallDir, assertExists: true},
		// The k3sm binary copied into InstallDir — covered by the sweep, not
		// removed individually.
		{kind: kindFile, disp: dispInstallDirCovered, path: cfg.installedBinary(), assertExists: true},
		// The `k3sm` launcher symlink in LinkDir pointing at that binary. It sits
		// immediately after its target so install order lays the target down
		// first, and so the reverse uninstall walk removes the link BEFORE the
		// InstallDir sweep deletes what it points at (a link removed after its
		// target would be judged against a path that no longer exists).
		{kind: kindSymlink, disp: dispRemove, path: cfg.installedLink(), target: cfg.installedBinary(), assertExists: true},
		// The k3sm-execshim Seatbelt helper beside it (sandbox.FindExecShim's
		// first probe) — the runtimed backend the server plist hardcodes cannot
		// boot without it. Covered by the InstallDir sweep.
		{kind: kindFile, disp: dispInstallDirCovered, path: cfg.installedExecShim(), assertExists: true},
		// The path-rebase DYLD shim beside the binary (runtimedConfig resolves it
		// next to the executable) — injected into a mounting pod so an absolute
		// volume mount resolves under the pod data volume. Covered by the sweep.
		{kind: kindFile, disp: dispInstallDirCovered, path: cfg.installedPathShim(), assertExists: true},
		// The getaddrinfo DNS shim beside the binary — injected into each pod so an
		// in-pod cluster-name lookup reaches the per-node resolver. Covered by the sweep.
		{kind: kindFile, disp: dispInstallDirCovered, path: cfg.installedDNSShim(), assertExists: true},
		// The k3sm-vmhost VM-host helper beside the binary (sandbox.FindVMHost's
		// first probe) — vm-RuntimeClass pods cannot boot without it. Covered by
		// the sweep.
		{kind: kindFile, disp: dispInstallDirCovered, path: cfg.installedVMHost(), assertExists: true},
		// The control-plane payload staged into InstallDir/bin (the daemon boot
		// seeds its workdir from it — no gh/go under launchd). Covered by the sweep.
	}
	// Ranged over executor.PayloadBinaries() — the same source Install copies from
	// — so a new payload binary cannot be installed without also being uninstalled
	// (the manifest test asserts install ⊆ uninstall coverage).
	for _, b := range executor.PayloadBinaries() {
		items = append(items, artifact{kind: kindFile, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin", b), assertExists: true})
	}
	// The kine version marker rides beside the kine binary it describes: it is what tells
	// the daemon's work-dir seed which kine pin+variant was staged, so a pin change reaches
	// an already-booted node instead of being masked by the old binary's mere presence.
	// assertExists is false — an archive produced before markers existed still installs, and
	// the seed falls back to rebuilding rather than trusting bytes nothing vouched for.
	items = append(items, artifact{kind: kindFile, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin", executor.KineMarkerName), assertExists: false})
	// The etcd version marker rides beside the etcd binary on exactly the kine marker's
	// terms (the work-dir seed replaces a stale etcd only from a payload it vouches for).
	items = append(items, artifact{kind: kindFile, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin", executor.EtcdMarkerName), assertExists: false})
	// etcdutl's marker rides beside it on the same terms: `k3sm snapshot restore` runs
	// etcdutl from here only when this marker vouches for the pin.
	items = append(items, artifact{kind: kindFile, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin", executor.EtcdutlMarkerName), assertExists: false})
	// The control-plane version marker rides beside the four kube binaries on the same
	// terms: it is what lets the work-dir seed replace a stale control-plane set after a
	// binary-only upgrade, and a pre-marker archive has none, so it is not asserted.
	items = append(items, artifact{kind: kindFile, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin", executor.KubeMarkerName), assertExists: false})
	// helm's version marker rides beside the helm binary on the same terms: the work-dir
	// seed replaces a helm whose marker does not vouch for the pin and variant only from
	// a payload whose marker does.
	items = append(items, artifact{kind: kindFile, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin", helmchart.HelmMarkerName), assertExists: false})
	items = append(items, []artifact{
		// The InstallDir/bin directory holds the staged control-plane payload
		// (asserted above, binary by binary). Existence of the directory entry
		// itself is not asserted; the InstallDir sweep covers it. No k3sm-netd
		// binary is staged (netd is a subcommand of k3sm), so that path is not
		// asserted either.
		{kind: kindDir, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin"), assertExists: false},
		{kind: kindFile, disp: dispInstallDirCovered, path: filepath.Join(cfg.InstallDir, "bin", "k3sm-netd"), assertExists: false},

		// The two LaunchDaemons — netd before server (install order: netd is
		// bootstrapped first, the server depends on it). Each removed on uninstall:
		// Bootout(label) then RemoveAll(plistPath). Removing the plist is the fix for
		// a leak — previously the label was booted out but the plist leaked, leaving a
		// phantom KeepAlive respawn-throttle root job pointing at a deleted binary.
	}...)
	// The data-volume mount daemon goes IMMEDIATELY BEFORE netd, present only
	// when this Mac has a data volume to manage. Its position is its contract:
	// install lays plists down and restarts jobs in manifest order, so the
	// mount is attempted before the two daemons that refuse an unmounted data
	// root, and the reverse uninstall walk boots it out last of the three.
	// assertExists is false because a Mac that never asked for a volume has no
	// such plist, and one that just asked for its first has none yet either.
	// The jobs come from pkg/install/order, the one definition of the start
	// order the installer and the updater share: its oneshots lead it.
	jobs := order.Start(orderRole(cfg.Role), cfg.dataVolumeDeclared)
	for len(jobs) > 0 && jobs[0].Oneshot {
		items = append(items, artifact{kind: kindDaemon, disp: dispRemove, label: jobs[0].Label, path: cfg.plistPath(jobs[0].Label), oneshot: true, assertExists: false})
		jobs = jobs[1:]
	}
	// The staged join token, for an agent node only, and REMOVED on uninstall
	// unlike everything else under the preserved data root. It is a credential
	// with no further use once the node has joined (the stored node credential
	// is what every later start presents), so leaving it behind would leave a
	// cluster-joining secret on a machine somebody just uninstalled k3sm from.
	// It sits before the daemon entries so the reverse uninstall walk removes it
	// AFTER the agent has been booted out, never from under a running daemon.
	// assertExists is false: an install that staged no token wrote no file.
	if cfg.Role == RoleAgent {
		items = append(items, artifact{kind: kindFile, disp: dispRemove, path: cfg.agentTokenPath(), assertExists: false})
	}
	// The endpoints record either node daemon publishes in the status
	// directory, REMOVED after that daemon is booted out for the reason the
	// server's records below are: it describes a node that no longer runs.
	items = append(items, artifact{kind: kindFile, disp: dispRemove, path: filepath.Join(StateStatus.Path(cfg.DataRoot), EndpointsRecordName), assertExists: false})
	// The budget record either node daemon rewrites there, REMOVED for the
	// same reason. assertExists is false: a node writes it only once it runs.
	items = append(items, artifact{kind: kindFile, disp: dispRemove, path: filepath.Join(StateStatus.Path(cfg.DataRoot), BudgetRecordName), assertExists: false})
	// The update record, REMOVED for the same reason: it compares the nodes of
	// a cluster this Mac no longer serves. Either role may hold one, because
	// `sudo k3sm update check` writes it wherever it runs. assertExists is
	// false: no check may have run.
	items = append(items, artifact{kind: kindFile, disp: dispRemove, path: filepath.Join(StateStatus.Path(cfg.DataRoot), UpdateRecordName), assertExists: false})
	// The managed update's working directory (StateUpdates), REMOVED after the
	// node daemon that downloads into it is booted out: it holds only release
	// archives an attempt left for diagnosis. assertExists is false: an
	// install that predates the tree has none.
	items = append(items, artifact{kind: kindDir, disp: dispRemove, path: StateUpdates.Path(cfg.DataRoot), assertExists: false})
	if cfg.Role == RoleServer {
		// The control plane's staged admin token, the counterpart of the agent's
		// join token above: it is a system:masters bearer token with no use once
		// this Mac is no longer a k3sm server, so it is REMOVED rather than
		// preserved with the rest of the data root, and it is removed after the
		// daemon that reads it has been booted out. assertExists is false because
		// a data root an older build installed has no such file until the next
		// install stages one.
		items = append(items, artifact{kind: kindFile, disp: dispRemove, path: cfg.serverTokenPath(), assertExists: false})
		// A joining HA server's staged server-class join token, removed for the
		// same reason and with more cause: it decrypts every cluster CA. It
		// lives as long as the joined server needs it (it is read at every
		// start) and no longer. assertExists is false: only a --server-join
		// install stages one.
		items = append(items, artifact{kind: kindFile, disp: dispRemove, path: cfg.serverJoinTokenPath(), assertExists: false})
		// The records the server writes for `k3sm status`, the 0600 originals
		// in its work dir and the 0644 copies in the status directory, REMOVED
		// after the daemon that refreshes them is booted out: they describe a
		// server that no longer runs, and a copy left in the world-readable
		// directory would be read as this Mac's state by the next report.
		// assertExists is false: a server writes them only once it runs.
		for _, name := range []string{MeshClaimsRecordName, ServicesRecordName, RegistryStateRecordName} {
			items = append(items,
				artifact{kind: kindFile, disp: dispRemove, path: filepath.Join(cfg.serverWorkDir(), name), assertExists: false},
				artifact{kind: kindFile, disp: dispRemove, path: filepath.Join(StateStatus.Path(cfg.DataRoot), name), assertExists: false})
		}
		// The kept control-plane log generations (<component>.log.1, the pin
		// that keeps a failure streak's first log there, the capped .log.2, and
		// the .log.2.tmp a crash mid-copy can leave), REMOVED: they explain a failure of a server that no longer runs. The
		// live <component>.log stays with the work dir. assertExists is false: a
		// server writes them only after a restart.
		for _, p := range executor.ComponentLogKeptPaths(cfg.serverWorkDir()) {
			items = append(items, artifact{kind: kindFile, disp: dispRemove, path: p, assertExists: false})
		}
		// The keystore socket's directory, REMOVED after the server daemon is
		// booted out: it holds at most keys.sock, the socket launchd made for
		// that job under an earlier build's plist (this release's plist names
		// none), which names no state; the next install creates it again, root's
		// 0755. assertExists is false: an install that predates the keystore
		// socket has none.
		// It is removed only when the server's bootout succeeded in that pass:
		// a job still loaded keeps the socket its definition names.
		items = append(items, artifact{kind: kindDir, disp: dispRemove, path: filepath.Join(cfg.DataRoot, keystorepaths.SockDir), assertExists: false, afterBootout: ServerLabel})
		// The secrets encryption pair, PRESERVED with the datastore it unlocks:
		// deleting the key would leave every Secret in the preserved state.db
		// unreadable. assertExists is false: encryption is opt-in.
		items = append(items,
			artifact{kind: kindFile, disp: dispPreserve, path: executor.EncryptionConfigPath(cfg.serverWorkDir()), assertExists: false},
			artifact{kind: kindFile, disp: dispPreserve, path: executor.EncryptionFingerprintPath(cfg.serverWorkDir()), assertExists: false})
	}
	// This node's wireguard identity: the role's work-dir copy, the root-only
	// key dir, and the copy inside it that netd's MeshKeyResolver reads. All
	// three are PRESERVED, which is the disposition of everything else under the
	// data root that is state rather than a credential in transit:
	//
	//   - the work-dir key IS the node's mesh identity. Removing it would rotate
	//     the public key every peer has in its AllowedIPs on the next install,
	//     which is the failure loadOrCreateMeshKey exists to prevent, and it is
	//     already covered by DataRoot's own preserve entry ("kine state.db + mesh
	//     keys").
	//   - the helper copy and its directory, MeshKeyDir, are root-owned state
	//     directly under the data root and are preserved in their own right: a
	//     reinstall picks the identity up where it left off (provisionMeshKey
	//     restores the work-dir copy from it rather than minting). Removing the
	//     whole tree for good is a separate, explicit operation, not uninstall.
	//
	// Neither path's existence is asserted: a data root an older build installed
	// has no key until the install that provisions one, and a node that has never
	// run has no work-dir copy either.
	items = append(items,
		artifact{kind: kindFile, disp: dispPreserve, path: cfg.meshKeyWorkPath(), assertExists: false},
		artifact{kind: kindDir, disp: dispPreserve, path: MeshKeyDir, assertExists: false},
		artifact{kind: kindFile, disp: dispPreserve, path: cfg.meshKeyHelperPath(), assertExists: false},
	)
	// The one leaf inside that preserved key dir that is REMOVED: the node pod
	// CIDR netd adopted from this role's join and persisted so a restart the node
	// daemon did not drive keeps the same /24. It is state OF A ROLE, not of the
	// machine. A role change goes through uninstall (refuseCrossRole refuses
	// anything else), so if it survived, the returning role's netd would restore
	// the other role's /24 at start and admit pod aliases against a boundary the
	// cluster handed to a node that no longer exists. Removing it costs nothing:
	// the next join hands netd its pod CIDR again. The directory, node.key and the
	// helper key above stay exactly as they are.
	//
	// The uninstall walk skips it and removes it after the interconnect sweep,
	// and only when that sweep completed: the sweep re-derives every alias it
	// may remove from this node's index in this file, so a sweep that failed
	// keeps it for the re-run. That is after netd has been booted out, so netd
	// can no longer rewrite it. Install never writes it (netd does), so nothing
	// lays it down; assertExists is false because a node that never adopted has
	// none.
	items = append(items, artifact{kind: kindFile, disp: dispRemove, path: netdsvc.NodeIdentityPath(MeshKeyDir), assertExists: false})
	// The node daemon AFTER netd, and it is the ROLE's daemon: io.k3sm.server on
	// a control plane, io.k3sm.agent on a joining worker. Exactly one of them is
	// ever in a manifest — a Mac that carried both would register two nodes out
	// of one data root — and the position is the same either way, because both
	// depend on the helper netd bootstraps first.
	for _, j := range jobs {
		items = append(items, artifact{kind: kindDaemon, disp: dispRemove, label: j.Label, path: cfg.plistPath(j.Label), assertExists: true})
	}
	items = append(items, []artifact{
		// The admin kubeconfig in the human's home — preserved (it may hold other
		// clusters; k3sm never owns the whole file).
		{kind: kindKubeconfig, disp: dispPreserve, user: cfg.TargetUser},

		// Preserved privileged state: DataRoot (kine state.db + mesh keys) and the
		// daemon LogDir. Both survive an uninstall→reinstall.
		{kind: kindDir, disp: dispPreserve, path: cfg.DataRoot, assertExists: false},
		{kind: kindDir, disp: dispPreserve, path: LogDir, assertExists: false},
	}...)
	// The data-volume record, beside the data root it declares and preserved for
	// the same reason: an uninstall keeps the volume mounted and its data
	// intact, so deleting the declaration would leave the next `k3sm install`
	// unable to tell a k3sm volume from an operator's. It lives outside
	// InstallDir precisely so the uninstall sweep cannot reach it; the entry is
	// here to say that is deliberate. `k3sm datavol delete --yes` is the one
	// thing that removes it.
	if cfg.dataVolumeDeclared {
		items = append(items, artifact{kind: kindFile, disp: dispPreserve, path: dataroot.DefaultRecordPath, assertExists: false})
	}
	// The role's arguments record, UNCONDITIONALLY and preserved: every install
	// writes one (an empty set is the truthful record of a node with no operator
	// flags), and an uninstall must keep it or the next install is back to
	// re-rendering the stock template over an operator's configuration. It lives
	// outside InstallDir so the sweep cannot reach it; the entry is here to say
	// that is deliberate, and to put it in the list uninstall prints. A server
	// install names the server record and an agent install the agent one, so
	// neither role can ever be handed the other's flags.
	items = append(items, artifact{kind: kindFile, disp: dispPreserve, path: cfg.argsRecordPath(), assertExists: false})
	items = append(items, []artifact{
		// The container-log tree is REMOVED on uninstall, unlike the daemon LogDir
		// above and unlike DataRoot. It holds no state a reinstall wants and no
		// record anyone is keeping: every file in it belongs to a pod that no
		// longer exists once k3sm is gone, and leaving a root-equivalent tree of
		// former workloads' output behind on a machine somebody just uninstalled
		// k3sm from is not a kindness.
		{kind: kindDir, disp: dispRemove, path: PodLogsDir, assertExists: false},
		{kind: kindDir, disp: dispRemove, path: ContainerLogsDir, assertExists: false},
	}...)
	// The developer-mode marker, beside the install root and outside it, so
	// the InstallDir sweep cannot reach it. Removed: an uninstalled Mac keeps
	// no switch that turns the next install's signature checks off. The
	// removal unlinks whatever is at the path, a symlink included, and never
	// follows one. Only `install --developer-mode on` writes it.
	items = append(items, artifact{kind: kindFile, disp: dispRemove, path: DeveloperModeMarkerPath, assertExists: false})
	return items
}

// orderRole maps an install role onto the restart order's role.
func orderRole(r Role) order.Role {
	if r == RoleAgent {
		return order.Agent
	}
	return order.Server
}

// carriesServerDaemon reports whether the manifest tears down the control-plane
// daemon.
func carriesServerDaemon(m []artifact) bool {
	for _, a := range m {
		if a.kind == kindDaemon && a.label == ServerLabel {
			return true
		}
	}
	return false
}

// carriesAgentDaemon reports whether the manifest tears down the worker daemon,
// which is the one durable fact that says this Mac is a worker.
func carriesAgentDaemon(m []artifact) bool {
	for _, a := range m {
		if a.kind == kindDaemon && a.label == AgentLabel {
			return true
		}
	}
	return false
}

// keptArtifacts describes, in manifest order, what an uninstall deliberately
// leaves on disk. It is derived from the manifest's dispPreserve entries rather
// than hand-listed, so an artifact that becomes preserved (or stops being)
// cannot quietly fall out of the sentence an operator reads.
func keptArtifacts(cfg Config, m []artifact) []string {
	var kept []string
	for _, a := range m {
		switch {
		case a.disp != dispPreserve:
			continue
		case a.kind == kindServiceUser:
			kept = append(kept, "the "+a.user+" service user")
		case a.kind == kindKubeconfig:
			kept = append(kept, "your admin kubeconfig")
		case a.path == cfg.DataRoot:
			// Named with its record, because that file is the one preserved
			// thing whose existence is not obvious: it is why the next install
			// still knows this node's --mesh-ip.
			kept = append(kept, "the data root "+a.path+" (your cluster state)")
		case a.path == LogDir:
			kept = append(kept, "the daemon log dir "+a.path)
		case a.path == cfg.ServerArgsRecord:
			kept = append(kept, "the server arguments you configured, in "+a.path)
		case a.path == cfg.AgentArgsRecord:
			kept = append(kept, "the agent arguments you configured, in "+a.path)
		case a.path == dataroot.DefaultRecordPath:
			kept = append(kept, "the data-volume record "+a.path)
		default:
			kept = append(kept, a.path)
		}
	}
	return kept
}

// payloadSetMarkers are the version markers Install stages best-effort beside the
// payload binaries after kine's, etcd's and etcdutl's: the control-plane set's and
// helm's, in that order.
var payloadSetMarkers = []string{executor.KubeMarkerName, helmchart.HelmMarkerName}
