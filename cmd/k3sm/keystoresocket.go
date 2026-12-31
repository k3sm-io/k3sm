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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/keystore"
	"k3sm.io/k3sm/pkg/keystore/socket"
	"k3sm.io/k3sm/pkg/kubeclient"
	"k3sm.io/k3sm/pkg/provider"
	"k3sm.io/runtimed/pkg/keystorepaths"
	"k3sm.io/runtimed/pkg/sandbox"
)

// keystoreServerCountTimeout bounds one count of the cluster's servers, so a
// List the apiserver never answers cannot hold the supervisor's start check.
const keystoreServerCountTimeout = 10 * time.Second

// keystoreSocketStopTimeout bounds how long the server's shutdown waits for
// the supervisor's Run to return, so the listener never holds it.
const keystoreSocketStopTimeout = 10 * time.Second

// countKeystoreServers is the user scope's single-server count
// (docs/design/keystore.md § "Single-server clusters only"): the nodes the
// apiserver lists carrying the controlPlaneNodeLabel key, whatever its
// value, the rule pkg/status uses to call a node a server. It lists afresh
// through the admin client every time, bounded by ctx and
// keystoreServerCountTimeout, and any error, a nil client included, is the
// count's error, which keeps the listener off.
func countKeystoreServers(ctx context.Context, cs kubernetes.Interface) (int, error) {
	names, err := listKeystoreServers(ctx, cs)
	return len(names), err
}

// listKeystoreServers is countKeystoreServers' list: the servers' node
// names, sorted.
func listKeystoreServers(ctx context.Context, cs kubernetes.Interface) ([]string, error) {
	if cs == nil {
		return nil, errors.New("no admin client to count the servers with")
	}
	ctx, cancel := context.WithTimeout(ctx, keystoreServerCountTimeout)
	defer cancel()
	list, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{LabelSelector: controlPlaneNodeLabel})
	if err != nil {
		return nil, fmt.Errorf("list the nodes labelled %s: %w", controlPlaneNodeLabel, err)
	}
	var names []string
	for i := range list.Items {
		if _, cp := list.Items[i].Labels[controlPlaneNodeLabel]; cp {
			names = append(names, list.Items[i].Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// openKeystoreDataRoot opens the data root as a directory, refusing a
// symlink at its final component (O_DIRECTORY|O_NOFOLLOW), for the mount-
// flag check's fstatfs.
func openKeystoreDataRoot(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open the data root %s: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// dataRootPass is one start-check pass's hold on the data root: the
// mount-flag check opens it afresh (O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),
// fstats and fstatfs's that descriptor, and the later checks of the same
// pass judge what they opened against it, so a volume mounted over the
// data root, the socket directory or the logs since an earlier pass is
// judged as it is now, never through an old descriptor. end closes it.
type dataRootPass struct {
	path    string
	open    func(path string) (*os.File, error)
	ignores func(dir *os.File) (bool, error)

	mu  sync.Mutex // guards f and dev
	f   *os.File
	dev uint64
}

// errDataRootMoved is an object a start check opened that is not on the
// pass's data root's device.
var errDataRootMoved = errors.New("not on the data root's device")

// ignoresOwnership starts the pass: it ends any earlier one, opens the
// data root afresh, records its device and reads its mount flags.
func (p *dataRootPass) ignoresOwnership() (bool, error) {
	p.end()
	f, err := p.open(p.path)
	if err != nil {
		return false, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		_ = f.Close() // read-only descriptor
		return false, fmt.Errorf("stat the data root %s: %w", p.path, err)
	}
	p.mu.Lock()
	p.f, p.dev = f, uint64(st.Dev)
	p.mu.Unlock()
	return p.ignores(f)
}

// root returns the pass's data-root descriptor and its device, or an
// error when no pass is open.
func (p *dataRootPass) root() (*os.File, uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.f == nil {
		return nil, 0, errors.New("no data-root descriptor for this start-check pass")
	}
	return p.f, p.dev, nil
}

// sameDevice opens each of paths relative to the pass's data-root
// descriptor, one component at a time, each O_DIRECTORY|O_NOFOLLOW, and
// refuses one whose device is not the data root's: a volume mounted over
// it since the data root was judged.
func (p *dataRootPass) sameDevice(paths ...[]string) error {
	root, dev, err := p.root()
	if err != nil {
		return err
	}
	for _, comps := range paths {
		fd := int(root.Fd())
		owned := -1
		for _, c := range comps {
			next, err := unix.Openat(fd, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if owned >= 0 {
				_ = unix.Close(owned) // read-only directory descriptor
			}
			if err != nil {
				return fmt.Errorf("open %s through the data root: %w", filepath.Join(comps...), err)
			}
			fd, owned = next, next
		}
		var st unix.Stat_t
		err := unix.Fstat(fd, &st)
		if owned >= 0 {
			_ = unix.Close(owned) // read-only directory descriptor
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", filepath.Join(comps...), err)
		}
		if uint64(st.Dev) != dev {
			return fmt.Errorf("%s is %w", filepath.Join(comps...), errDataRootMoved)
		}
	}
	return nil
}

// sameDeviceFiles refuses a held log whose device is not the pass's data
// root's.
func (p *dataRootPass) sameDeviceFiles(files ...keystore.LogFileID) error {
	_, dev, err := p.root()
	if err != nil {
		return err
	}
	for _, f := range files {
		if f.Dev != dev {
			return fmt.Errorf("a reopened log is %w", errDataRootMoved)
		}
	}
	return nil
}

// end closes the pass's data-root descriptor, if one is open.
func (p *dataRootPass) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.f != nil {
		_ = p.f.Close() // read-only descriptor
		p.f, p.dev = nil, 0
	}
}

// socketInstallDirs are the directories the install check judges, as
// components under the data root, each re-checked on the pass's device.
var socketInstallDirs = [][]string{
	{keystorepaths.SockDir},
	{keystore.LogsDirName},
	{keystore.LogsDirName, keystore.AuditDirName},
	{keystore.LogsDirName, keystore.FloorDirName},
}

// checkInstallOn is the store's install check, then each directory it
// judged re-opened through the pass's data root and refused when it is on
// another device: the store's check opens by path, so the device is what
// ties what it judged to the data root whose flags were read.
func checkInstallOn(pass *dataRootPass, check func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := check(ctx); err != nil {
			return err
		}
		return pass.sameDevice(socketInstallDirs...)
	}
}

// keystoreSocketDeps is what the user socket's wiring takes from the server,
// so a test can fake each part.
type keystoreSocketDeps struct {
	// workDir is the server's work dir; layout derives the store and the
	// data root from it (keystoreLayout in production).
	workDir string
	layout  func(work string) keystore.Config
	// opened, when set, is handed the store the config builds, where a
	// test inspects it.
	opened func(*keystore.FileStore)
	// client is the admin client the server count lists nodes through.
	client kubernetes.Interface
	// listen supplies the listening socket. How it is obtained is the
	// caller's: this wiring never binds, unlinks or activates one.
	listen socket.ListenerSource
	// nodeRole is the role this Mac is installed as; an installed agent
	// starts nothing.
	nodeRole func() (install.Role, bool)
	// euid is the process's effective uid; serviceIDs resolves the service
	// user.
	euid       func() int
	serviceIDs func() (uid, gid uint32, err error)
	// openDataRoot opens the data root's descriptor afresh for each
	// start-check pass; ignoresOwnership reads its mount flags.
	openDataRoot     func(path string) (*os.File, error)
	ignoresOwnership func(dir *os.File) (bool, error)
	// creds and sandbox are the listener's peer sources; sandboxCheck is
	// the start-time control on the sandbox source (socket.SandboxSelfCheck).
	creds        socket.PeerCredSource
	sandbox      socket.PeerSandboxSource
	sandboxCheck func() error
	// podProfile renders the Pod profile this node's runtime gives a pod
	// (keystorePodProfile over serverPodPosture in production); the
	// supervisor asks once, before it serves, whether that text denies the
	// socket under the data root layout derives (podProfileCheck).
	podProfile func() (string, error)
	clock      socket.Clock
	log        *slog.Logger
}

// keystoreSocket is a built supervisor and what it holds open: the server's
// log descriptors, and a pass's data-root descriptor if Run stopped inside
// one, closed once Run has returned.
// log receives the stop's line when Run outlives keystoreSocketStopTimeout.
type keystoreSocket struct {
	sup   *socket.Supervisor
	close func()
	log   *slog.Logger
}

// newKeystoreSocket builds the user socket's supervisor for this server
// without starting it (keystoreSocketConfig). An installed agent gets nil
// and an error-free return: a worker runs no listener.
func newKeystoreSocket(deps keystoreSocketDeps) (*keystoreSocket, error) {
	if role, installed := deps.nodeRole(); installed && role == install.RoleAgent {
		return nil, nil
	}
	cfg, closeAll, err := keystoreSocketConfig(deps)
	if err != nil {
		return nil, err
	}
	sup, err := socket.NewSupervisor(cfg)
	if err != nil {
		closeAll()
		return nil, err
	}
	return &keystoreSocket{sup: sup, close: closeAll, log: deps.log}, nil
}

// keystoreSocketConfig is the supervisor's config for this server: the
// store (its lock wait the socket's), its server log surface and refusal
// auditor, the peer sources, the operations' handler over the store's
// bridge, and the start checks (the effective uid, the service uid, the
// mount flags of a data-root descriptor opened afresh for each pass and
// closed when it ends, the store's install check and the log reopen, each
// held to that descriptor's device, the maintenance marker read, the
// server count and the store's start step). The returned func closes the
// descriptors the config holds.
func keystoreSocketConfig(deps keystoreSocketDeps) (socket.SupervisorConfig, func(), error) {
	if deps.listen == nil {
		return socket.SupervisorConfig{}, nil, errors.New("no listener source")
	}
	work := filepath.Clean(deps.workDir)
	if !filepath.IsAbs(work) {
		return socket.SupervisorConfig{}, nil, errors.New("the work dir is not absolute")
	}
	uid, gid, err := deps.serviceIDs()
	if err != nil {
		return socket.SupervisorConfig{}, nil, err
	}
	storeCfg := deps.layout(work)
	storeCfg.UID, storeCfg.GID = uid, gid
	// The server's waits for the store lock are the socket's bound: past
	// it a request is answered busy.
	storeCfg.LockWait = socket.LockWait
	store := keystore.New(storeCfg)
	if deps.opened != nil {
		deps.opened(store)
	}
	logs := store.ServerLogs()
	audit, err := socket.NewStoreAuditor(logs, deps.log)
	if err != nil {
		return socket.SupervisorConfig{}, nil, err
	}
	if deps.clock == nil {
		return socket.SupervisorConfig{}, nil, errors.New("no clock")
	}
	bridge, err := socket.NewFileStoreBridge(store, deps.clock.Now)
	if err != nil {
		return socket.SupervisorConfig{}, nil, err
	}
	handler, err := socket.NewOpsHandler(deps.clock.Now, bridge)
	if err != nil {
		return socket.SupervisorConfig{}, nil, err
	}
	if deps.openDataRoot == nil || deps.ignoresOwnership == nil {
		return socket.SupervisorConfig{}, nil, errors.New("no data-root opener or mount-flag check")
	}
	if deps.podProfile == nil {
		return socket.SupervisorConfig{}, nil, errors.New("no Pod profile source")
	}
	pass := &dataRootPass{path: storeCfg.DataRoot, open: deps.openDataRoot, ignores: deps.ignoresOwnership}
	closeAll := func() {
		_ = logs.Close() // the listener is stopped: nothing appends any more
		pass.end()
	}
	cs := deps.client
	return socket.SupervisorConfig{
		Listen:            deps.listen,
		EUID:              deps.euid,
		ServiceUID:        uid,
		IgnoresOwnership:  pass.ignoresOwnership,
		EndPass:           pass.end,
		CheckInstall:      checkInstallOn(pass, store.CheckSocketInstall),
		ServerCount:       func(ctx context.Context) (int, error) { return countKeystoreServers(ctx, cs) },
		MaintenanceMarked: logs.MaintenanceMarked,
		StoreDir:          serverStoreDir(store, storeCfg),
		OpenLogs: func(ctx context.Context) error {
			if err := logs.Reopen(ctx); err != nil {
				return err
			}
			audit, floor := logs.Files()
			if err := pass.sameDeviceFiles(audit, floor); err != nil {
				_ = logs.Close() // never append through a log off the judged data root
				return err
			}
			return nil
		},
		SandboxCheck: deps.sandboxCheck,
		PodProfile:   podProfileCheck(deps.podProfile, keystorepaths.SocketPath(storeCfg.DataRoot)),
		StartScopes:  startUserScopesStep(store, deps.log),
		Creds:        deps.creds,
		Sandbox:      deps.sandbox,
		Audit:        audit,
		Handler:      handler,
		Clock:        deps.clock,
		Log:          deps.log,
	}, closeAll, nil
}

// storeDirRepair opens the remedy a refused store directory names
// (storeDirRefusedRepair): the server creates a missing one, but never
// repairs one that exists.
const storeDirRepair = "the server never repairs an existing store directory"

// storeDirRefusedRepair is the remedy for err, a refusal of what is at the
// store directory's path (keystore.StoreDirRefused). Anything but a
// directory is only to be removed (storeDirRemoveOnly). A directory of an
// owner that is neither root nor the service user is to be inspected and
// moved aside, never adopted (storeDirForeignRepair). Any other directory is
// to be made the service user's at mode 0700 with no extended ACL, by steps that
// check it first (guardedRepair), or removed if it holds nothing.
func storeDirRefusedRepair(err error, cfg keystore.Config) string {
	if keystore.StoreDirNotDir(err) {
		return storeDirRemoveOnly(cfg.Dir, cfg.UID)
	}
	if owner, ok := keystore.StoreDirForeign(err); ok {
		return storeDirForeignRepair(cfg.Dir, owner, cfg.UID)
	}
	dir := install.ShellQuote(cfg.Dir)
	steps := []string{
		"chmod -h -N " + dir,
		fmt.Sprintf("chown -h %d:%d %s", cfg.UID, cfg.GID, dir),
		"chmod -h 700 " + dir,
	}
	return fmt.Sprintf("%s: as root, make it the service user's at mode 0700 with no extended ACL, or remove it if it holds nothing, and the next start check creates it: %s",
		storeDirRepair, repairOrRemove(cfg.UID, guardedRepair(cfg.Dir, cfg.UID, steps), cfg.Dir))
}

// storeDirRemoveOnly is the remedy for something other than a directory at
// path, the store directory's: remove that one name, and never change its
// owner or mode. The service user can write the parent, so it can plant a
// hard link there to a file of root's, and -h does not help: a hard link is
// the file, so the change would hand that file to the service user. rm takes
// the name away and leaves the file, and removes no directory.
func storeDirRemoveOnly(path string, uid uint32) string {
	return fmt.Sprintf("%s is not a directory, so remove it and change nothing on it (a hard link there is another file, which root would change), and the next start check creates the directory: %s", path, numberedRemedy(uid, stoppedStep(uid, "rm "+install.ShellQuote(path))))
}

// storeDirForeignRepair is the remedy for a store directory at path whose
// owner is neither root nor the service user uid, whether or not the server
// can open it: nothing in it has been checked, so it is never handed to the
// service user. It may be the only copy of the keystore, left by a service
// user that had another uid, so it is moved aside and never deleted.
func storeDirForeignRepair(path string, owner, uid uint32) string {
	return fmt.Sprintf("the store directory is owned by uid %d, neither root nor the service user, so nothing in it has been checked: as root, inspect it, then move it aside, with the server stopped, and the next start check creates a new one: %s", owner, inspectRemedy(uid, path))
}

// storeDirAsideSuffix ends the name, beside the store directory's own, that
// inspectRemedy moves what is there to.
const storeDirAsideSuffix = ".aside"

// inspectRemedy is numberedRemedy for what is at path when only the operator
// can judge it: stop and check, look at it, then move it to a name beside it
// that nothing, a link included, has yet. mv would move it into a directory
// there, or the one a link names, with -n too. The look can take a while, so
// the move is a stoppedStep of its own, which checks again. Nothing is
// deleted.
func inspectRemedy(uid uint32, path string) string {
	from, to := install.ShellQuote(path), install.ShellQuote(path+storeDirAsideSuffix)
	return numberedRemedy(uid, fmt.Sprintf("`sudo k3sm stop && ! pgrep -u %d` and, if it prints no process ID, inspect %s, then move it aside, which deletes nothing, with %s (if %s is already there, it moves nothing: use another name beside it)",
		uid, from, stoppedStep(uid, fmt.Sprintf("test ! -e %s && sudo test ! -L %s && sudo mv -n %s %s", to, to, from, to)), to))
}

// numberedRemedy is a remedy's commands: first, one or more stoppedStep
// lines to choose from, then the start of the node on its own, so a first
// command that stops at its check never leaves the node with no way back.
// It says that the stop is the whole node's, and what to do when the check
// still finds processes of the service user uid. k3sm stop ends k3sm's own
// processes, not every one of that user's: launchd keeps a domain for the
// user and restarts the agents in it (distnoted, say) when they are killed,
// so the domain is booted out before the kill, as uninstall --purge does.
// Running first again is safe: k3sm stop of a stopped node succeeds.
func numberedRemedy(uid uint32, first string) string {
	return fmt.Sprintf("(1) run %s; k3sm stop stops the whole node, its pods included; "+
		"(2) run `sudo k3sm start`, which brings the node back at any point, even if (1) failed. "+
		"If (1) prints process IDs, processes of the service user are still running and it repaired nothing: "+
		"list them with `ps -f -u %d`, end them with `sudo launchctl bootout user/%d; sudo pkill -u %d`, then run (1) again", first, uid, uid, uid)
}

// repairOrRemove is numberedRemedy for a directory at path: repair, or its
// removal if it holds nothing.
func repairOrRemove(uid uint32, repair, path string) string {
	return numberedRemedy(uid, repair+", or, to remove it, "+stoppedStep(uid, "rmdir "+install.ShellQuote(path)))
}

// stoppedStep is step as root after a stop of the node, run only when no
// process of the service user uid is left: any of them, not only k3sm's,
// can write the store directory's parent and so replace the name step acts
// on. Each part runs only if the one before it succeeded.
func stoppedStep(uid uint32, step string) string {
	return fmt.Sprintf("`sudo k3sm stop && ! pgrep -u %d && sudo %s`", uid, step)
}

// guardedRepair is steps, each an owner, mode, ACL or flag change of path,
// as one command line that runs them only with the server stopped
// (stoppedStep) and only once path is seen to be a directory and no
// symlink: a change to any other file there would be root's change to a
// file the service user chose. Each step names path quoted for the shell.
func guardedRepair(path string, uid uint32, steps []string) string {
	q := install.ShellQuote(path)
	checked := append([]string{"test -d " + q, "test ! -L " + q}, steps...)
	return stoppedStep(uid, strings.Join(checked, " && sudo "))
}

// storeDirRaceText is what a first pass that cannot open the store
// directory names when it may be the race with a root put
// (keystore.StoreDirRace): nothing to repair yet, the next pass retries.
const storeDirRaceText = "a root keys put may be creating it; retried"

// storeDirAccessRepair is what a store directory the server cannot open names
// when it is not, or no longer may be, the race with a root put
// (keystore.StoreDirDenied and not, or no longer, StoreDirRace). It is built
// from what EnsureDir read without opening the directory
// (keystore.StoreDirDenial): a parent that denies the walk names that parent;
// a third uid's directory is to be inspected and moved aside, never adopted,
// since nothing in it has been checked; one whose owner could not be read
// (its Lstat failed) names the same, and no change of its owner or mode,
// since it may not be there; anything but a directory is only to be removed,
// or, on the way to the store directory, inspected; a directory root or the
// service user owns names each repair what was read calls for, and every one
// of them when nothing read explains the denial. Every repair is guarded
// (guardedRepair). uid and gid are the service user's.
func storeDirAccessRepair(d keystore.DirDenial, uid, gid uint32) string {
	switch {
	case d.NotDir && d.Cause == keystore.DeniedParent:
		return fmt.Sprintf("%s, on the way to the store directory, is not a directory, so no repair is named: as root, inspect it", d.Path)
	case d.NotDir:
		return storeDirRemoveOnly(d.Path, uid)
	case d.Cause == keystore.DeniedParent && d.Unreachable:
		up := filepath.Dir(d.Path)
		q := install.ShellQuote(up)
		steps := []string{"chown -h root:wheel " + q, "chmod -h 755 " + q}
		return fmt.Sprintf("%s cannot be reached: the data root above it denies the service user its search, and a root keys put never changes it: as root, make %s root:wheel at mode 0755, as the installer makes it: %s", d.Path, up, numberedRemedy(uid, guardedRepair(up, uid, steps)))
	case d.Cause == keystore.DeniedParent:
		return fmt.Sprintf("%s denies the service user its search or read, so the store directory cannot be reached, and a root keys put never changes it: as root, make it the service user's at mode 0700, as the installer makes it: %s", d.Path, numberedRemedy(uid, dirRepair(d, uid, gid)))
	case d.Cause == keystore.DeniedForeign:
		return storeDirForeignRepair(d.Path, d.Owner, uid)
	case !d.Known:
		return fmt.Sprintf("%s could not be examined, so it may have been removed or replaced since its open and no repair is named: the next start check retries, and creates it if it is missing; if this persists, as root, inspect it, then move it aside, with the server stopped, and the next start check creates a new one: %s", d.Path, inspectRemedy(uid, d.Path))
	}
	why := "the service user cannot open it"
	if d.Owner == 0 {
		why = "root owns it: a root keys put died before handing it over, or root made it"
	}
	return fmt.Sprintf("if this persists, it is not the race: %s; as root, repair it, or remove it if it holds nothing: %s", why, repairOrRemove(uid, dirRepair(d, uid, gid), d.Path))
}

// dirRepair is the guarded command line (guardedRepair) that repairs d.Path,
// a directory that must be the service user's at mode 0700 with no extended
// ACL, from what was read of it, with why for a step that needs one: the
// flags first where an immutable one would fail every other step, the ACL
// where one is there or could not be read, then the owner and the mode where
// they are wrong. When nothing read explains the denial (the owner, the mode
// and the flags are right and no ACL is there), every step that can deny an
// open is named. Every step takes -h too, so a symlink put there after the
// check is changed itself, never followed.
func dirRepair(d keystore.DirDenial, uid, gid uint32) string {
	var steps, why []string
	path := install.ShellQuote(d.Path)
	if d.Immutable {
		steps = append(steps, "chflags -h nouchg,noschg "+path)
		why = append(why, "it is immutable, and every later step fails on it until then")
	}
	acl := "chmod -h -N " + path
	switch {
	case d.ACL:
		steps = append(steps, acl)
		why = append(why, "its extended ACL can deny the open")
	case d.ACLUnknown:
		steps = append(steps, acl)
		why = append(why, "its ACL could not be read, and one can deny the open")
	}
	chown := fmt.Sprintf("chown -h %d:%d %s", uid, gid, path)
	chmod := "chmod -h 700 " + path
	if !d.Known || d.Owner != uid {
		steps = append(steps, chown)
	}
	if !d.Known || d.Mode&0o700 != 0o700 {
		steps = append(steps, chmod)
	}
	if len(steps) == 0 {
		steps = []string{acl, chown, chmod}
	}
	line := guardedRepair(d.Path, uid, steps)
	if len(why) > 0 {
		line += " (" + strings.Join(why, "; ") + ")"
	}
	return line
}

// serverStoreDir is the server's store-directory step: the store directory
// created if it is missing, with the store's own helper, and judged as
// every open judges it (keystore.FileStore.EnsureDir). It runs on every
// pass, so a directory a racing root put has made but not yet handed to
// the service user is refused for that pass only; one that stays wrong is
// refused on every pass and never repaired. A refusal on what the
// directory is names the repair (storeDirRefusedRepair). A directory it cannot
// open is worded as the race (storeDirRaceText) only on the first of
// consecutive passes that run this step and are denied, and only when
// root owns it, as a racing put's does; from the second such pass, or for
// any other owner or one whose owner could not be read, it names the
// repair (storeDirAccessRepair). Any
// pass that is not denied resets the count. Any other error stands on its
// own text. The returned step keeps that count, so it is one supervisor's,
// called from its one start-check loop. cfg is the store's.
func serverStoreDir(store *keystore.FileStore, cfg keystore.Config) func(context.Context) error {
	denied := 0
	return func(context.Context) error {
		err := store.EnsureDir()
		if !keystore.StoreDirDenied(err) {
			denied = 0
		}
		switch {
		case err == nil:
			return nil
		case keystore.StoreDirDenied(err):
			denied++
			if keystore.StoreDirRace(err) && denied == 1 {
				return fmt.Errorf("%w (%s)", err, storeDirRaceText)
			}
			d, _ := keystore.StoreDirDenial(err)
			return fmt.Errorf("%w (%s)", err, storeDirAccessRepair(d, cfg.UID, cfg.GID))
		case keystore.StoreDirRefused(err):
			return fmt.Errorf("%w (%s)", err, storeDirRefusedRepair(err, cfg))
		case keystore.StoreDirRace(err):
			return fmt.Errorf("%w (%s)", err, storeDirRaceText)
		}
		return err
	}
}

// doctorStoreDir is doctor's store-directory step: the server's judgement,
// read-only (keystore.FileStore.CheckDir). A missing directory is one the
// server has not created yet, since it creates it at start. Only a denial
// (EACCES, keystore.StoreDirDenied) names sudo, never an EPERM, which no
// ownership change clears. A refusal names
// the server's repair (storeDirRefusedRepair); any other error stands on its
// own text. cfg is the store's.
func doctorStoreDir(store *keystore.FileStore, cfg keystore.Config) func(context.Context) error {
	return func(context.Context) error {
		err := store.CheckDir()
		switch {
		case err == nil:
			return nil
		case errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%w (the server creates the store directory at start, and has not yet: a server that is running logs why it could not)", err)
		case keystore.StoreDirDenied(err):
			return fmt.Errorf("%w (sudo k3sm doctor: the store directory is the service user's)", err)
		case keystore.StoreDirRefused(err):
			return fmt.Errorf("%w (%s)", err, storeDirRefusedRepair(err, cfg))
		}
		return err
	}
}

// postureProfile renders the Pod profile (keystorePodProfile) for the
// posture derive returns. A derivation that fails because a path the
// flags name resolves on disk somewhere other than its spelling (the
// provider's ErrStatusRecordDirNotCanonical or ErrDataRootNotCanonical,
// the symlink resolution of the data root, its trees and the state dir
// included) is what is on disk: it is returned wrapping
// socket.ErrPodProfilePath, cleared by fixing the path. Any other failure
// is the flags' shape, as the provider refuses the same flags at the
// node's start: it is returned wrapping socket.ErrPodProfileConfig.
func postureProfile(derive func() (sandbox.Posture, error)) func() (string, error) {
	return func() (string, error) {
		posture, err := derive()
		switch {
		case err == nil:
			return keystorePodProfile(posture)
		case errors.Is(err, provider.ErrStatusRecordDirNotCanonical), errors.Is(err, provider.ErrDataRootNotCanonical):
			return "", fmt.Errorf("%w: derive the runtime's posture: %w", socket.ErrPodProfilePath, err)
		}
		return "", fmt.Errorf("%w: derive the runtime's posture: %w", socket.ErrPodProfileConfig, err)
	}
}

// podPostureErrors are the generator's refusals of a posture value the
// server's flags set (serverPodPosture): the pod root, the pod logs dir,
// the status record dir, the data root (a pods root under a keystore name
// included) and the state dir. A render that fails with one of them is the
// node's configuration, not the build's.
var podPostureErrors = []error{
	sandbox.ErrInvalidWorkDir,
	sandbox.ErrWorkDirEscapesHome,
	sandbox.ErrInvalidPodLogsDir,
	sandbox.ErrInvalidStatusRecordDir,
	sandbox.ErrInvalidDataRoot,
	sandbox.ErrInvalidStateDir,
}

// podProfileCheck is the supervisor's Pod-profile check: the profile render
// returns, read for a deny of the socket at socketPath
// (socket.ProfileDeniesSocket). A render the generator refuses for a
// posture value the flags set (podPostureErrors) is the node's
// configuration (socket.ErrPodProfileConfig), cleared by fixing the flag
// and restarting, and so is a render already wrapping it (a posture
// derivation that failed, postureProfile); any other render error is the build's, as a profile that
// does not deny the socket is (socket.ErrPodProfileOpen).
func podProfileCheck(render func() (string, error), socketPath string) func() error {
	return func() error {
		profile, err := render()
		if err != nil {
			if errors.Is(err, socket.ErrPodProfileConfig) {
				return err
			}
			for _, target := range podPostureErrors {
				if errors.Is(err, target) {
					return fmt.Errorf("%w: render the Pod profile: %w", socket.ErrPodProfileConfig, err)
				}
			}
			return fmt.Errorf("%w: render the Pod profile: %w", socket.ErrPodProfileOpen, err)
		}
		return socket.ProfileDeniesSocket(profile, socketPath)
	}
}

// startUserScopesStep is the supervisor's last start check: the store's
// start step (the log bounds check, then the delivery catch-up), run on
// every pass, so a failed one is retried. Only an error naming scopes it
// could not catch up while the bounds check passed and every other scope
// started (keystore.ScopesNotCaughtUp) is logged at Warn and the listener
// serves; any other error (the log bounds check failed, or the catch-up
// failed as a whole) keeps the listener off with the store's reason on
// every pass, the first or a later one alike (docs/design/keystore.md §
// "The user-scope floor").
func startUserScopesStep(store *keystore.FileStore, log *slog.Logger) func(context.Context) error {
	return func(ctx context.Context) error {
		err := store.StartUserScopes(ctx)
		if err != nil && keystore.ScopesNotCaughtUp(err) && store.UserScopesStarted() {
			log.Warn("keystore user scope started, but its start step named scopes it could not catch up", "err", err)
			return nil
		}
		return err
	}
}

// superviseKeystoreSocket builds the listener's supervisor with build and
// runs it, in one goroutine, and returns the stop. A build that fails (the
// service-user lookup, say) is logged and retried on the supervisor's
// backoff, from socket.MinBackoff doubling to socket.MaxBackoff on clock,
// so the user scope is not left off for the life of the process; a build
// that returns nil (an installed agent) runs nothing. A panic out of Run,
// or out of build, is recovered in that goroutine and never ends the
// process: it is logged, socket.MinBackoff passes on clock, and the same
// supervisor runs again (a panicking build counts as a failed build). What
// the supervisor holds is closed by that goroutine once Run has returned
// without panicking. The stop cancels it and waits at most
// keystoreSocketStopTimeout: past that it logs and returns, so the server's
// shutdown is never held by the listener, and the descriptors stay open
// until Run returns or the process exits.
func superviseKeystoreSocket(ctx context.Context, build func() (*keystoreSocket, error), clock socket.Clock, log *slog.Logger) (stop func()) {
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var ks *keystoreSocket
		defer func() {
			if ks != nil {
				ks.close()
			}
		}()
		backoff := socket.MinBackoff
		for {
			wait := socket.MinBackoff
			if ks == nil {
				built, err := recoveredBuild(build)
				if err == nil {
					if built == nil {
						return // an installed agent runs nothing
					}
					ks = built
				} else {
					log.Error("keystore user scope is off: the socket listener was not built", "err", err, "retry", backoff)
					wait = backoff
					backoff = min(2*backoff, socket.MaxBackoff)
				}
			}
			if ks != nil {
				v, panicked := recoveredRun(rctx, ks)
				if !panicked {
					return
				}
				log.Error("keystore socket: recovered a panic out of the supervisor; it runs again", "panic", fmt.Sprint(v), "retry", wait)
			}
			tick, stopTick := clock.After(wait)
			select {
			case <-rctx.Done():
				stopTick()
				return
			case <-tick:
			}
		}
	}()
	return func() {
		cancel()
		t := time.NewTimer(keystoreSocketStopTimeout)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
			log.Warn("keystore socket: the listener did not stop in time; shutdown goes on without it", "waited", keystoreSocketStopTimeout)
		}
	}
}

// recoveredBuild calls build, turning a panic in it into an error.
func recoveredBuild(build func() (*keystoreSocket, error)) (ks *keystoreSocket, err error) {
	defer func() {
		if v := recover(); v != nil {
			ks, err = nil, fmt.Errorf("keystore socket: the build panicked: %v", v)
		}
	}()
	return build()
}

// recoveredRun runs ks's supervisor until it returns, reporting a panic out
// of it, with the value, instead of letting it end the process.
func recoveredRun(ctx context.Context, ks *keystoreSocket) (v any, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			v, panicked = r, true
		}
	}()
	ks.sup.Run(ctx)
	return nil, false
}

// wallClock is the supervisor's production clock.
type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

func (wallClock) After(d time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(d)
	return t.C, t.Stop
}

// keystoreActivationHolder holds the process's one activation of the
// keystore socket: it never calls launch_activate_socket twice (a second
// call's answer would be <launch.h>'s documented EALREADY, not measured),
// so every listener source this process builds shares it, and its socket lives until the process exits.
// It records the work dir of the first call; a later call naming another
// work dir gets a source that refuses, never the first one's listener.
type keystoreActivationHolder struct {
	mu      sync.Mutex // guards workDir and v
	workDir string
	v       *socket.Activation
}

// errActivationWorkDir is a listener source asked for a work dir other
// than the one the process's activation was made for.
var errActivationWorkDir = errors.New("the keystore socket was activated for another work dir")

// source returns the activation's listener source for workDir, making the
// activation with a on the first call.
func (h *keystoreActivationHolder) source(workDir string, a socket.Activator) socket.ListenerSource {
	h.mu.Lock()
	defer h.mu.Unlock()
	workDir = filepath.Clean(workDir)
	if h.v == nil {
		h.workDir = workDir
		h.v = socket.NewActivation(install.KeystoreSocketsEntry, keystoreSocketPath(workDir), a, checkKeystoreSocketPath)
	}
	if workDir != h.workDir {
		err := &socket.ActivationError{Reason: socket.OffActivatedWrong, Err: fmt.Errorf("%w: %s, not %s", errActivationWorkDir, workDir, h.workDir)}
		return func(context.Context) (net.Listener, error) { return nil, err }
	}
	return h.v.Source()
}

// keystoreActivation is the process's holder.
var keystoreActivation keystoreActivationHolder

// checkKeystoreSocketPath is the activation's check of the path clients
// connect to: doctor's rule (lstatKeystoreSocket), a root:daemon socket at
// the plist's mode in a root:wheel 0755 directory. It checks that only
// root could have put a socket at the clients' path; the descriptor's own
// address is launchd's private bind name, so the descriptor cannot be
// tied to the path.
func checkKeystoreSocketPath(path string) error {
	return lstatKeystoreSocket(path, launchdSocketOwner)
}

// keystoreSocketListener is the server's listener source: the socket
// launchd activated for the server plist's Sockets entry
// (install.KeystoreSocketsEntry), through the process's one activation. A
// server launchd did not start, or whose plist predates the entry, gets
// socket.ErrNotActivated, and the user scope stays off for the life of the
// process; the server never binds keys.sock itself.
//
//lint:ignore U1000 runServer passes it to startKeystoreSocket again in a release that serves the user socket; until then the tests hold it.
func keystoreSocketListener(workDir string) socket.ListenerSource {
	return keystoreActivation.source(workDir, socket.LaunchdActivator{})
}

// keystoreSocketPath is the keystore socket's path for the server whose
// work dir is workDir: the path the server plist's Sockets entry names.
func keystoreSocketPath(workDir string) string {
	return keystorepaths.SocketPath(keystoreLayout(filepath.Clean(workDir)).DataRoot)
}

// notePodProfileCheckScope logs, at start, when the socket's Pod-profile
// check does not apply to the node's Pods: under --runtime hostprocess
// they run unconfined, under no Seatbelt profile, so the profile the check
// reads is one no Pod runs under. They run as the server's uid, which the
// listener refuses (socket.NewListener), and that, not the profile, keeps
// them off the socket. That uid owns the store files, so such a Pod can
// read them directly: the line says the keystore gives no confidentiality
// against a hostprocess Pod. Any other runtime logs nothing.
func notePodProfileCheckScope(runtime string, log *slog.Logger) {
	if runtime != runtimeHostProcess {
		return
	}
	log.Info("keystore socket: the Pod-profile start check does not apply under --runtime hostprocess; hostprocess Pods run unconfined, under no Seatbelt profile, as the service uid, and the listener refuses them by uid; but that uid owns the store files, so a hostprocess Pod can read them directly, and the keystore gives no confidentiality against it", "runtime", runtime)
}

// startKeystoreSocket is the server's one entry point for the keystore's
// user socket: it builds the supervisor over the real primitives and runs
// it, returning the stop runServer defers beside keystore-delivery's, so
// LIFO drains it before the control plane stops. listen is how the
// listening socket is obtained (keystoreSocketListener in runServer), and
// posture derives the server runtime's Seatbelt posture (serverPodPosture),
// whose Pod profile must deny the socket before the listener serves; it is
// asked when the supervisor's Run starts and again on its backoff only
// until it first holds, never after. A derivation that fails is off and
// retried, the server not stopped: as a path on disk that resolves
// elsewhere (socket.ErrPodProfilePath), or else as the flags' shape
// (socket.ErrPodProfileConfig). A
// build failure is logged and retried with backoff
// (superviseKeystoreSocket); the stop is never nil. Everything it runs is
// in its own goroutine with recover, so nothing it does stops the
// apiserver or kine. runServer does not call it in this release, which
// does not serve the user socket.
//
//lint:ignore U1000 runServer calls it again in a release that serves the user socket; until then the tests hold it.
func startKeystoreSocket(ctx context.Context, workDir string, posture func() (sandbox.Posture, error), cs kubernetes.Interface, listen socket.ListenerSource, logger *slog.Logger) (stop func()) {
	deps := keystoreSocketDeps{
		workDir:          workDir,
		layout:           keystoreLayout,
		client:           cs,
		listen:           listen,
		nodeRole:         installedRole,
		euid:             func() int { return euidSeam() },
		serviceIDs:       lookupServiceIDs,
		openDataRoot:     openKeystoreDataRoot,
		ignoresOwnership: socket.DataRootIgnoresOwnership,
		creds:            socket.KernelPeerCreds{},
		sandbox:          socket.KernelPeerSandbox{},
		sandboxCheck:     socket.SandboxSelfCheck,
		podProfile:       postureProfile(posture),
		clock:            wallClock{},
		log:              logger,
	}
	return superviseKeystoreSocket(ctx, func() (*keystoreSocket, error) { return newKeystoreSocket(deps) }, deps.clock, logger)
}

// doctorOpenLogs is doctor's log step: the server's reopen judgement,
// read-only (keystore.FileStore.CheckServerLogs), then the same check
// that both logs lie on the pass's data root. It takes no store lock and
// writes nothing.
func doctorOpenLogs(store *keystore.FileStore, pass *dataRootPass) func(context.Context) error {
	return func(ctx context.Context) error {
		audit, floor, err := store.CheckServerLogs(ctx)
		if err != nil {
			return err
		}
		return pass.sameDeviceFiles(audit, floor)
	}
}

// doctorStartScopes is doctor's start step: the read-only half of the
// server's (a staged restore, keystore.FileStore.MergePending, then
// keystore.FileStore.CheckLogBounds), whose refusal leaves the server's
// user scope unstarted with the same reason. The catch-up, which writes, is
// the server's alone.
func doctorStartScopes(store *keystore.FileStore) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := store.MergePending(); err != nil {
			return err
		}
		_, _, err := store.CheckLogBounds(ctx)
		return err
	}
}

// doctorUserScope is what doctor's user-scope row reads: the start checks
// as doctor re-runs them, the release of what they hold, the servers the
// count saw and its error, and the one fact doctor can establish about the
// listener without connecting to it (a connection from root or the service
// user would be refused and write a refusal line): what is at the socket's
// path.
type doctorUserScope struct {
	pre     socket.Preconditions
	release func()
	// servers is the last count's sorted node names, and countErr its
	// error.
	servers  func() ([]string, error)
	sockPath string
	// sockState lstats sockPath and its directory, never following or
	// connecting: nil when launchd's socket is there (root:daemon, at
	// install.KeystoreSocketMode, in a root:wheel 0755 directory).
	sockState func() error
	// plistHasSockets reports whether the installed server plist carries
	// the keystore's Sockets entry, which tells doctor's two no-socket
	// remedies apart.
	plistHasSockets func() (bool, error)
}

// errNoListeningSocket is a socket path that holds no socket of
// launchd's.
var errNoListeningSocket = errors.New("no listening socket")

// launchdSocketOwner and launchdSocketGroup are the owner and group of a
// socket launchd creates for a job's Sockets entry: root:daemon, whatever
// the job's UserName (measured on macOS 27.2.1, in a root:wheel 0755
// directory).
const (
	launchdSocketOwner = 0
	launchdSocketGroup = 1
)

// lstatKeystoreSocket judges what is at path by lstat alone: nil for a
// socket owned by owner (launchdSocketOwner in production) at
// install.KeystoreSocketMode, else an error wrapping errNoListeningSocket
// (or the lstat's error) that says what is there.
func lstatKeystoreSocket(path string, owner uint32) error {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: nothing is at the path", errNoListeningSocket)
		}
		return fmt.Errorf("lstat the socket path: %w", err)
	}
	if err := judgeKeystoreSocket(uint32(st.Mode), st.Uid, st.Gid, owner); err != nil {
		return err
	}
	if err := unix.Lstat(filepath.Dir(path), &st); err != nil {
		return fmt.Errorf("lstat the socket's directory: %w", err)
	}
	return judgeKeystoreSockDir(uint32(st.Mode), st.Uid, st.Gid)
}

// judgeKeystoreSockDir is the rule for the socket's directory: root:wheel
// 0755, a directory.
func judgeKeystoreSockDir(mode, owner, group uint32) error {
	switch {
	case mode&unix.S_IFMT != unix.S_IFDIR:
		return fmt.Errorf("%w: the socket's directory is not a directory", errNoListeningSocket)
	case owner != 0 || group != 0:
		return fmt.Errorf("%w: the socket's directory is owned by %d:%d, not root:wheel", errNoListeningSocket, owner, group)
	case mode&0o7777 != 0o755:
		return fmt.Errorf("%w: the socket's directory is at mode %04o, not 0755", errNoListeningSocket, mode&0o7777)
	}
	return nil
}

// judgeKeystoreSocket is lstatKeystoreSocket's rule over an lstat's mode
// and owner. A socket of the service user's is the self-bind form, which
// does not ship, so it is no listening socket either.
func judgeKeystoreSocket(mode, owner, group, want uint32) error {
	switch {
	case mode&unix.S_IFMT != unix.S_IFSOCK:
		return fmt.Errorf("%w: the path is not a socket", errNoListeningSocket)
	case group != launchdSocketGroup:
		return fmt.Errorf("%w: the socket's group is %d, not daemon's %d, which launchd's socket's is", errNoListeningSocket, group, launchdSocketGroup)
	case owner != want:
		return fmt.Errorf("%w: the socket is owned by uid %d, not root's, which launchd's socket is (run sudo k3sm install, which renders the server plist's Sockets entry)", errNoListeningSocket, owner)
	case mode&0o7777 != install.KeystoreSocketMode:
		return fmt.Errorf("%w: the socket is at mode %04o, not %04o", errNoListeningSocket, mode&0o7777, install.KeystoreSocketMode)
	}
	return nil
}

// installedPlistHasSockets reports whether the installed io.k3sm.server
// plist names the keystore's Sockets entry.
func installedPlistHasSockets() (bool, error) {
	b, err := os.ReadFile(filepath.Join(install.DefaultLaunchDaemonDir, install.ServerLabel+".plist"))
	if err != nil {
		return false, err
	}
	return bytes.Contains(b, []byte("<key>Sockets</key>")) && bytes.Contains(b, []byte("<key>"+install.KeystoreSocketsEntry+"</key>")), nil
}

// readAdminKubeconfig loads the admin kubeconfig at path, opening it first
// so that a file this user may not read is an error wrapping
// fs.ErrPermission (adminKubeconfigClient).
func readAdminKubeconfig(path string) (kubernetes.Interface, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read the admin kubeconfig: %w", err)
	}
	_ = f.Close() // opened only to learn whether this user may read it
	_, cs, err := adminKubeconfigClient(path)
	if err != nil {
		return nil, fmt.Errorf("load the admin kubeconfig: %w", err)
	}
	return cs, nil
}

// adminKubeconfigClient builds the doctor's admin client. The service user can
// rewrite the admin kubeconfig, so as root the file gives only the address and an
// inline credential, and the root-only cluster CA and kubeclient.APIServerName
// give the trust, as lifecycleClient does. A copy that cannot be read, or holds
// no usable certificate, is an error naming clusterAnchorRemedy, not a fall back
// to the file's own CA. Another account keeps rootCheckedClient's full loader.
func adminKubeconfigClient(path string) (*rest.Config, kubernetes.Interface, error) {
	if processEuid() != 0 {
		return rootCheckedClient(path)
	}
	caPEM, err := readClusterAnchor(install.AgentClusterCAPath, clusterAnchorFile)
	if err != nil {
		return nil, nil, fmt.Errorf("%w; %s", err, clusterAnchorRemedy)
	}
	cfg, cs, err := kubeclient.FromCheckedPathWithCA(path, caPEM)
	if errors.Is(err, kubeclient.ErrCAUnusable) {
		return nil, nil, fmt.Errorf("%w; %s", err, clusterAnchorRemedy)
	}
	return cfg, cs, err
}

// doctorKeystoreUserScope is doctor's view of the user scope's start checks
// for the server whose work dir is workDir. Doctor runs as its own process,
// so where the server's supervisor reads its own state doctor reads the
// installed one: the server's effective uid is the service uid when this
// Mac is installed as a server (its LaunchDaemon runs as the service user),
// and doctor's own otherwise, the uid a rootless server started from the
// same account runs as; the marker is read without reopening anything, and
// the logs are judged read-only (CheckServerLogs: the reopen's flag,
// owner, size and recount checks, no lock, no write) where the server reopens
// them; the data root is opened afresh by the pass, as the server's is, and
// closed when it ends (release closes it too); the servers are listed through the work dir's admin
// kubeconfig; and the socket path is only lstat'd. A failure to open the
// data root or to load the kubeconfig is that check's error, so it is
// reported in its place in the order.
func doctorKeystoreUserScope(workDir string) (doctorUserScope, error) {
	uid, gid, err := lookupServiceIDs()
	if err != nil {
		return doctorUserScope{}, err
	}
	storeCfg := keystoreLayout(workDir)
	storeCfg.UID, storeCfg.GID = uid, gid
	store := keystore.New(storeCfg)
	pass := &dataRootPass{path: storeCfg.DataRoot, open: openKeystoreDataRoot, ignores: socket.DataRootIgnoresOwnership}
	euid := func() int {
		if role, installed := installedRole(); installed && role == install.RoleServer {
			return int(uid)
		}
		return euidSeam()
	}
	var names []string
	var countErr error
	count := func(ctx context.Context) (int, error) {
		cs, err := readAdminKubeconfig(executor.KubeconfigPath(workDir))
		if err == nil {
			names, err = listKeystoreServers(ctx, cs)
		}
		countErr = err
		return len(names), err
	}
	sock := keystorepaths.SocketPath(storeCfg.DataRoot)
	return doctorUserScope{
		pre: socket.Preconditions{
			EUID:              euid,
			ServiceUID:        uid,
			MaintenanceMarked: store.MaintenanceMarked,
			StoreDir:          doctorStoreDir(store, storeCfg),
			OpenLogs:          doctorOpenLogs(store, pass),
			SandboxCheck:      socket.SandboxSelfCheck,
			IgnoresOwnership:  pass.ignoresOwnership,
			EndPass:           pass.end,
			CheckInstall:      checkInstallOn(pass, store.CheckSocketInstall),
			ServerCount:       count,
			StartScopes:       doctorStartScopes(store),
		},
		release:         pass.end,
		servers:         func() ([]string, error) { return names, countErr },
		sockPath:        sock,
		sockState:       func() error { return lstatKeystoreSocket(sock, launchdSocketOwner) },
		plistHasSockets: installedPlistHasSockets,
	}, nil
}
