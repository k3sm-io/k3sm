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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"

	"k3sm.io/darwin-net/pkg/netd/wire"
	"k3sm.io/k3sm/pkg/dataroot"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/kubeclient"
	"k3sm.io/k3sm/pkg/provider"
)

// The lifecycle verbs: `k3sm stop`, `k3sm start`, `k3sm restart`. The
// sequences live in pkg/install (Stop, Start, Restart); this file owns the
// flags, the exit codes, and the three cluster-facing calls the sequences make
// through Config: cordoning the Node, asking netd to remove the mesh, and
// counting the workers joined to a server.

// The lifecycle exit codes. A stop that left something behind exits with
// install.StopExitLeftoverBase plus one bit per class (see stopUsage).
const (
	exitLifecycleFailed = 1
	exitLifecycleUsage  = 2
	// exitNeedsRoot is a lifecycle verb run without root: nothing was done.
	exitNeedsRoot = 3
)

// StoppedByUserAnnotation is the Node annotation a stop sets and a start
// clears. Its value is a stopAnnotation, JSON-encoded.
const StoppedByUserAnnotation = "k3sm.io/stopped-by-user"

// stopAnnotation is the value of StoppedByUserAnnotation. Cordoned records
// whether the stop did the cordon (the Node was schedulable before it), so a
// start never uncordons a Node an administrator cordoned for another reason.
type stopAnnotation struct {
	Actor    string    `json:"actor"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
	Cordoned bool      `json:"cordoned"`
}

// lifecycleGeteuid is os.Geteuid, a seam so the root refusal is testable.
var lifecycleGeteuid = os.Geteuid

// netdRemoveMeshVerb is the hidden subcommand `k3sm stop` runs, as the k3sm
// service user, to send netd its RemoveMesh RPC: netd admits only that uid on
// its socket, and the stop runs as root.
const netdRemoveMeshVerb = "__netd-remove-mesh"

func stopUsage() string {
	return fmt.Sprintf(`Usage: sudo k3sm stop [--reason TEXT] [--actor user|auto]

Stop k3sm on this Mac completely, and keep it stopped across reboots until
'sudo k3sm start'. In order: mark the node stopping, cordon and annotate it
(best effort), disable and stop the node daemon, remove the wireguard mesh,
stop every pod (SIGTERM, 10s grace, then SIGKILL) and any vm helper, remove
k3sm's addresses from lo0 and the interconnect, disable and stop netd, and
mark the node stopped. The daemon plists stay installed. Re-running it is
safe: it finishes an interrupted stop, and does nothing on a stopped node.

On a server this stops the cluster's control plane: joined workers lose it
until 'sudo k3sm start'.

Time bound: at most %s on a server (cordon 15s, the node daemon's 80s
ExitTimeOut plus 15s for launchd, RemoveMesh 15s, pod grace 10s, vm pod
grace 45s plus 5s for any helper it kills, netd 30s); a worker's is no
longer. The stop is cut off at that bound
plus 30s, or by SIGINT, SIGTERM or SIGHUP; it then exits naming what it left
behind, and re-running it converges.

Exit codes:
  0      stopped, or already stopped
  1      refused or failed before anything was stopped
  2      usage
  3      not run as root (nothing was done)
  32+N   stopped part-way: the node stays marked stopping and N names what was
         left behind, one bit each: 1 the node daemon, 2 pods or vm helpers or
         control-plane processes, 4 the mesh, 8 lo0/interconnect/pf state,
         16 netd, 32 the stop marker. Re-run 'sudo k3sm stop' to converge.

Flags:
  --reason TEXT   why, recorded in the stop marker and the logs
  --actor WHO     user (default), or auto for an automatic stop
`, install.StopTimeBound())
}

// lifecycleFlags parses the flags every lifecycle verb shares, plus the
// verb's own flags, which extra (when non-nil) registers. A parse failure has
// already been printed.
func lifecycleFlags(verb string, args []string, stderr io.Writer, usage string, extra func(fs *flag.FlagSet)) (actor, reason string, ok bool) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	fs.StringVar(&reason, "reason", "k3sm "+verb, "why, recorded in the logs")
	fs.StringVar(&actor, "actor", install.ActorUser, "user or auto")
	if extra != nil {
		extra(fs)
	}
	if err := fs.Parse(args); err != nil {
		return "", "", false
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "k3sm %s: unexpected arguments %q\n", verb, fs.Args())
		return "", "", false
	}
	return actor, reason, true
}

// lifecycleExit prints err and maps it to the verb's exit code.
func lifecycleExit(verb string, err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	fmt.Fprintf(stderr, "k3sm %s: %v\n", verb, err)
	reportStillCordoned(err, stderr)
	reportStillStarting(err, stderr)
	var serr *install.StopIncompleteError
	if errors.As(err, &serr) {
		return serr.ExitCode()
	}
	return exitLifecycleFailed
}

// reportStillCordoned prints the marker line a caller reads when err says the
// node is still cordoned, and nothing otherwise.
func reportStillCordoned(err error, stderr io.Writer) {
	if errors.Is(err, install.ErrNodeStillCordoned) {
		fmt.Fprintf(stderr, "%s: the daemons are up; re-run 'sudo k3sm start' to uncordon it\n", install.StillCordonedMarker)
	}
}

// reportStillStarting prints the marker line a caller reads when err says a
// restarted server is still coming up, and nothing otherwise.
func reportStillStarting(err error, stderr io.Writer) {
	if errors.Is(err, install.ErrServerStillStarting) {
		fmt.Fprintf(stderr, "%s: no failure is recorded; do not restart it again, check 'k3sm status' and %s\n", install.StillStartingMarker, install.ServerLogPath())
	}
}

// requireRoot refuses a lifecycle verb run without root.
func requireRoot(verb string, stderr io.Writer) bool {
	if lifecycleGeteuid() == 0 {
		return true
	}
	fmt.Fprintf(stderr, "k3sm %s must run as root: use 'sudo k3sm %s' (nothing was done)\n", verb, verb)
	return false
}

// runStop is `k3sm stop`.
func runStop(args []string, stdout, stderr io.Writer) int {
	actor, reason, ok := lifecycleFlags("stop", args, stderr, stopUsage(), nil)
	if !ok {
		return exitLifecycleUsage
	}
	if !requireRoot("stop", stderr) {
		return exitNeedsRoot
	}
	sys := install.NewDarwinSystem()
	ctx, cancel := lifecycleContext(install.StopTimeBound())
	defer cancel()
	return lifecycleExit("stop", install.Stop(ctx, sys, lifecycleConfig(sys, stdout, stderr), actor, reason), stderr)
}

// lifecycleConfig wires a lifecycle verb's Config: the logger and the
// cluster-facing calls, and stdout for the result lines a verb prints (a stop
// names each vm pod whose grace its bound cut). A nil stdout discards them.
func lifecycleConfig(sys install.System, stdout, stderr io.Writer) install.Config {
	return install.Config{
		Out:           stdout,
		Logger:        newDaemonLogger(stderr, slog.LevelInfo),
		MarkNode:      nodeMarker(sys, install.DefaultDataRoot),
		RemoveMesh:    netdRemoveMesh(install.DefaultNetdSocket),
		JoinedWorkers: joinedWorkers(sys, install.DefaultDataRoot),
		StayAwakeOptions: install.StayAwakeOptions{
			StayAwake:  provider.SleepBlocker{},
			APIServing: apiServing(sys, install.DefaultDataRoot),
			// The marker lines at once; lifecycleExit prints them again at the end.
			Verdict: func(err error) {
				reportStillCordoned(err, stderr)
				reportStillStarting(err, stderr)
			},
		},
	}
}

// apiServingTimeout bounds one readyz request of apiServing.
const apiServingTimeout = 5 * time.Second

// apiServing returns the Config.APIServing call a server restart makes: one
// readyz request through the credential and trust a stop's cordon uses. Each
// call reads the kubeconfig again, because the restarted server rewrites it.
func apiServing(sys install.System, dataRoot string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		kubeconfig, _, err := lifecycleNodeIdentity(sys, dataRoot)
		if err != nil {
			return fmt.Errorf("%w: %w", install.ErrNodeIdentity, err)
		}
		_, cs, err := lifecycleClient(dataRoot, kubeconfig)
		if err != nil {
			return fmt.Errorf("load kubeconfig %s: %w", kubeconfig, err)
		}
		return askReadyz(ctx, cs)
	}
}

// askReadyz makes one bounded readyz request through cs. A server certificate
// that another CA issued is install.ErrNodeIdentity, like a missing CA copy, and
// install.ErrForeignCA: once the server has restarted, what is wrong is this
// Mac's copy, and asking again cannot fix it. Every other
// certificate failure (an expired leaf, say, which a restart replaces) is an
// ordinary one.
func askReadyz(ctx context.Context, cs kubernetes.Interface) error {
	ctx, cancel := context.WithTimeout(ctx, apiServingTimeout)
	defer cancel()
	_, err := cs.Discovery().RESTClient().Get().AbsPath("/readyz").DoRaw(ctx)
	var otherCA x509.UnknownAuthorityError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &otherCA):
		return fmt.Errorf("%w: %w (%s): %w; %s", install.ErrNodeIdentity, install.ErrForeignCA, install.AgentClusterCAPath, err, clusterAnchorRemedy)
	}
	return fmt.Errorf("readyz: %w", err)
}

// joinedWorkers returns the Config.JoinedWorkers call a server stop makes:
// the Nodes the control plane knows, through the admin kubeconfig, other
// than this server's own.
func joinedWorkers(sys install.System, dataRoot string) func(ctx context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		kubeconfig, self, err := lifecycleNodeIdentity(sys, dataRoot)
		if err != nil {
			return 0, err
		}
		_, cs, err := lifecycleClient(dataRoot, kubeconfig)
		if err != nil {
			return 0, fmt.Errorf("load kubeconfig %s: %w", kubeconfig, err)
		}
		return countJoinedWorkers(ctx, cs, self)
	}
}

// countJoinedWorkers counts the Nodes other than self.
func countJoinedWorkers(ctx context.Context, cs kubernetes.Interface, self string) (int, error) {
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return 0, fmt.Errorf("list nodes: %w", err)
	}
	n := 0
	for _, node := range nodes.Items {
		if node.Name != self {
			n++
		}
	}
	return n, nil
}

// lifecycleContext is the context a stop or start runs under: cancelled by
// SIGINT, SIGTERM or SIGHUP, and by a deadline of bound plus
// install.LifecycleMargin,
// so the bound the help states is enforced. An interrupted stop leaves its
// marker at stopping, and a rerun converges.
func lifecycleContext(bound time.Duration) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	ctx, cancel := context.WithTimeout(ctx, bound+install.LifecycleMargin)
	return ctx, func() { cancel(); stop() }
}

// nodeMarker returns the Config.MarkNode call: it finds this Mac's Node and
// the credential to reach it with, then cordons/annotates it or undoes that
// (markNodeObject).
//
// A worker uses its own node credential, which may patch only its own Node
// (the Node authorizer); its name is the credential's certificate CN. A server
// uses the admin kubeconfig its control plane writes, and the node name the
// installed server runs with (--node-name, else the hostname-derived default).
func nodeMarker(sys install.System, dataRoot string) func(ctx context.Context, stopped bool, actor, reason string) error {
	return func(ctx context.Context, stopped bool, actor, reason string) error {
		kubeconfig, name, err := lifecycleNodeIdentity(sys, dataRoot)
		if err != nil {
			// Read from local files, so a start's uncordon does not retry it.
			return fmt.Errorf("%w: %w", install.ErrNodeIdentity, err)
		}
		return markNodeThroughKubeconfig(ctx, func(path string) (kubernetes.Interface, error) {
			_, cs, err := lifecycleClient(dataRoot, path)
			return cs, err
		}, kubeconfig, name, stopped, actor, reason)
	}
}

// lifecycleClient builds the client for the kubeconfig lifecycleNodeIdentity chose.
// As root, on either role, the file gives the address and the credential, and the
// root-only cluster CA and kubeclient.APIServerName the trust. A copy that cannot be
// read is install.ErrNodeIdentity, since retrying cannot fix a local file. Another
// account uses the file's own CA, a worker's credential with that name.
func lifecycleClient(dataRoot, kubeconfig string) (*rest.Config, kubernetes.Interface, error) {
	if processEuid() == 0 {
		caPEM, err := readClusterAnchor(install.AgentClusterCAPath, clusterAnchorFile)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w; %s", install.ErrNodeIdentity, err, clusterAnchorRemedy)
		}
		cfg, cs, err := kubeclient.FromCheckedPathWithCA(kubeconfig, caPEM)
		if errors.Is(err, kubeclient.ErrCAUnusable) {
			return nil, nil, fmt.Errorf("%w: %w; %s", install.ErrNodeIdentity, err, clusterAnchorRemedy)
		}
		return cfg, cs, err
	}
	if kubeconfig == install.AgentCredentialPath(dataRoot) {
		return kubeclient.FromCheckedWorkerPath(kubeconfig)
	}
	return kubeclient.FromCheckedPath(kubeconfig)
}

// markNodeThroughKubeconfig is one MarkNode attempt. It loads the kubeconfig
// afresh every time because a start's uncordon retries a 401 while the server
// restarts, and the server rewrites this file during that window: a client kept
// from the first attempt would hold the old token for the whole retry.
func markNodeThroughKubeconfig(ctx context.Context, load func(string) (kubernetes.Interface, error), kubeconfig, name string, stopped bool, actor, reason string) error {
	cs, err := load(kubeconfig)
	if err != nil {
		return fmt.Errorf("load kubeconfig %s: %w", kubeconfig, err)
	}
	return markNodeObject(ctx, cs, name, stopped, actor, reason, time.Now())
}

// lifecycleNodeIdentity returns the kubeconfig and node name nodeMarker uses.
func lifecycleNodeIdentity(sys install.System, dataRoot string) (kubeconfig, name string, err error) {
	if _, agent, err := install.RoleInstalled(sys, install.RoleAgent); err != nil {
		return "", "", err
	} else if agent {
		store := nodeCredentialStore{dir: filepath.Dir(install.AgentCredentialPath(dataRoot))}
		_, cred, err := store.Status(time.Now())
		if err != nil {
			return "", "", fmt.Errorf("read this node's credential: %w", err)
		}
		if cred == nil {
			return "", "", errors.New("this node holds no usable credential")
		}
		name, err := nodeNameFromClientCert(cred.ClientCertPEM)
		if err != nil {
			return "", "", err
		}
		return install.AgentCredentialPath(dataRoot), name, nil
	}
	args, err := install.InstalledServerArgs(sys.ReadFile, filepath.Join(install.DefaultLaunchDaemonDir, install.ServerLabel+".plist"), dataroot.DefaultServerArgsRecordPath)
	if err != nil {
		return "", "", err
	}
	name = install.ServerArgValue(args, "node-name")
	if name == "" {
		name = defaultNodeName()
	}
	return filepath.Join(dataRoot, "server", "k3sm.kubeconfig"), name, nil
}

// markNodeObject cordons the Node and sets StoppedByUserAnnotation (stopped),
// or removes the annotation and uncordons the Node if, and only if, the stop
// did the cordon (!stopped). A start on a Node with no annotation changes
// nothing. A rerun of a stop keeps the first stop's Cordoned answer.
//
// The patch carries the resourceVersion the decision was made on, so a
// concurrent writer (the node daemon's own status updates, an administrator's
// cordon) turns it into a 409 instead of a patch over a Node the decision no
// longer describes; the Get-decide-Patch is then re-run.
func markNodeObject(ctx context.Context, cs kubernetes.Interface, name string, stopped bool, actor, reason string, now time.Time) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		return markNodeOnce(ctx, cs, name, stopped, actor, reason, now)
	})
}

// markNodeOnce is one Get-decide-Patch of markNodeObject.
func markNodeOnce(ctx context.Context, cs kubernetes.Interface, name string, stopped bool, actor, reason string, now time.Time) error {
	node, err := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get node %s: %w", name, err)
	}
	var prior *stopAnnotation
	if raw, ok := node.Annotations[StoppedByUserAnnotation]; ok {
		var a stopAnnotation
		if json.Unmarshal([]byte(raw), &a) == nil {
			prior = &a
		}
	}
	var patch map[string]any
	if stopped {
		a := stopAnnotation{Actor: actor, Reason: reason, At: now.UTC(), Cordoned: !node.Spec.Unschedulable}
		if prior != nil {
			a.Cordoned = prior.Cordoned
		}
		value, err := json.Marshal(a)
		if err != nil {
			return err
		}
		patch = map[string]any{
			"metadata": map[string]any{
				"resourceVersion": node.ResourceVersion,
				"annotations":     map[string]any{StoppedByUserAnnotation: string(value)},
			},
			"spec": map[string]any{"unschedulable": true},
		}
	} else {
		if _, ok := node.Annotations[StoppedByUserAnnotation]; !ok {
			return nil
		}
		patch = map[string]any{"metadata": map[string]any{
			"resourceVersion": node.ResourceVersion,
			"annotations":     map[string]any{StoppedByUserAnnotation: nil},
		}}
		if prior != nil && prior.Cordoned {
			patch["spec"] = map[string]any{"unschedulable": false}
		}
	}
	data, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	if _, err := cs.CoreV1().Nodes().Patch(ctx, name, types.MergePatchType, data, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch node %s: %w", name, err)
	}
	return nil
}

// netdRemoveMesh returns the Config.RemoveMesh call. netd's peer verifier
// admits only the k3sm service user, so the root stop runs this binary's
// hidden netdRemoveMeshVerb as that user (serviceCredential: none of root's
// groups), from /, with an empty environment, and the child sends the RPC. The child's output is the error text on failure.
func netdRemoveMesh(socket string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		u, err := user.Lookup(install.DefaultServiceUser)
		if err != nil {
			return fmt.Errorf("look up %s: %w", install.DefaultServiceUser, err)
		}
		uid, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return fmt.Errorf("uid of %s: %w", install.DefaultServiceUser, err)
		}
		gid, err := strconv.ParseUint(u.Gid, 10, 32)
		if err != nil {
			return fmt.Errorf("gid of %s: %w", install.DefaultServiceUser, err)
		}
		self, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate this binary: %w", err)
		}
		cmd := exec.CommandContext(ctx, self, netdRemoveMeshVerb, "--socket", socket)
		cmd.Env = []string{}
		cmd.Dir = "/"
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: serviceCredential(uint32(uid), uint32(gid))}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// serviceCredential is the identity the RemoveMesh child runs as: the
// service user's uid, its own primary gid, and a supplementary group list of
// exactly that gid. NoSetGroups stays false so the child does NOT inherit
// root's supplementary groups (wheel, admin and the rest).
func serviceCredential(uid, gid uint32) *syscall.Credential {
	return &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}, NoSetGroups: false}
}

// runNetdRemoveMesh is the hidden netdRemoveMeshVerb: one RemoveMesh RPC to
// the netd socket, bounded. It grants nothing: netd decides by the caller's
// uid whether to answer.
func runNetdRemoveMesh(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet(netdRemoveMeshVerb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", install.DefaultNetdSocket, "netd socket")
	if err := fs.Parse(args); err != nil {
		return exitLifecycleUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := wire.NewClient(*socket).RemoveMesh(ctx); err != nil {
		fmt.Fprintln(stderr, "netd RemoveMesh:", err)
		return exitLifecycleFailed
	}
	return 0
}

// startUsage is `k3sm start --help`.
var startUsage = fmt.Sprintf(`Usage: sudo k3sm start [--reason TEXT] [--actor user|auto]
       k3sm start --print-time-bound

Start k3sm on this Mac after 'k3sm stop': clear what a stop may have left
(finishing an interrupted one), remove the stop marker, enable and start netd
and then the node daemon, and uncordon the node a stop cordoned, retrying
until the apiserver answers (at most %s). On a node that is already running
it restarts nothing: it finishes an uncordon an earlier start ran out of time
for, and otherwise makes one best-effort uncordon attempt.

It is cut off after %s, or by SIGINT, SIGTERM or SIGHUP; the stop marker
stays until the daemons are up, so re-running it is safe.

--print-time-bound prints that cut-off as a whole number of seconds and
exits 0, without root and without doing anything else, so a caller can wait
on a start for exactly as long as the start itself runs.

Exit codes: 0 started or already running; 1 failed, or the daemons are up but
the node is still cordoned (stderr then carries the line "%s: ...";
re-run 'sudo k3sm start' to uncordon it); 2 usage; 3 not run as root.
`, install.UncordonBound(), install.StartCutoff(), install.StillCordonedMarker)

// restartUsage is `k3sm restart --help`.
var restartUsage = fmt.Sprintf(`Usage: sudo k3sm restart [--start] [--reason TEXT] [--actor user|auto]

Restart the k3sm daemons and wait until they are healthy; pods keep running.
Healthy means that the daemons run and the network helper's local socket is
there and, on a server, that the API server answers within %s. On a worker,
whether the node joins its cluster again is not checked: see 'k3sm status'.
On a node stopped with 'k3sm stop' it refuses, unless --start is given, which
starts the node instead.

On AC power the Mac is held awake until the node daemon does that itself. On
battery macOS ignores the hold, and a Mac with its lid closed may sleep.

Exit codes: 0 restarted; 1 failed, refused or not healthy in time; 2 usage;
3 not run as root. A server that is only slow to start exits 1 too, and stderr
then carries the line "%s: ...": do not restart it again.
`, install.APIServingBound, install.StillStartingMarker)

// startTimeBoundSeconds is what `k3sm start --print-time-bound` prints:
// install.StartCutoff, the deadline lifecycleContext enforces on a start, in
// whole seconds rounded up.
func startTimeBoundSeconds() int64 {
	return int64((install.StartCutoff() + time.Second - 1) / time.Second)
}

// runStart is `k3sm start`.
func runStart(args []string, stdout, stderr io.Writer) int {
	var printBound bool
	actor, reason, ok := lifecycleFlags("start", args, stderr, startUsage, func(fs *flag.FlagSet) {
		fs.BoolVar(&printBound, "print-time-bound", false, "print the start's cut-off in seconds and exit")
	})
	if !ok {
		return exitLifecycleUsage
	}
	if printBound {
		// Before the root check, and nothing after it: no daemon is contacted.
		if _, err := fmt.Fprintf(stdout, "%d\n", startTimeBoundSeconds()); err != nil {
			return exitLifecycleFailed
		}
		return 0
	}
	if !requireRoot("start", stderr) {
		return exitNeedsRoot
	}
	sys := install.NewDarwinSystem()
	ctx, cancel := lifecycleContext(install.StartTimeBound())
	defer cancel()
	cfg := lifecycleConfig(sys, stdout, stderr)
	cfg.AppLauncher = appLauncher(cfg.Logger)
	return lifecycleExit("start", install.Start(ctx, sys, cfg, actor, reason), stderr)
}

// appLauncher is the launcher a start (or restart --start) opens the menu bar
// app with, hidden, once the node is up. It is nil, and the app is not
// opened, when the running binary's path cannot be resolved: its signature is
// what the app's is checked against.
func appLauncher(logger *slog.Logger) install.AppLauncher {
	self, err := install.Executable()
	if err != nil {
		logger.Warn("not opening the k3sm app: the running k3sm could not be located", "err", err)
		return nil
	}
	return install.NewAppLauncher(logger, self)
}

// runRestart is `k3sm restart`.
func runRestart(args []string, stderr io.Writer) int {
	var start bool
	actor, reason, ok := lifecycleFlags("restart", args, stderr, restartUsage, func(fs *flag.FlagSet) {
		fs.BoolVar(&start, "start", false, "start the node if the user stopped it")
	})
	if !ok {
		return exitLifecycleUsage
	}
	if !requireRoot("restart", stderr) {
		return exitNeedsRoot
	}
	sys := install.NewDarwinSystem()
	cfg := lifecycleConfig(sys, nil, stderr)
	cfg.Start = start
	if start {
		cfg.AppLauncher = appLauncher(cfg.Logger)
	}
	ctx := context.Background()
	if start {
		// --start may be a start: the same bound, and the same signals, as
		// `k3sm start`, so its help and its behaviour agree.
		var cancel context.CancelFunc
		ctx, cancel = lifecycleContext(install.StartTimeBound())
		defer cancel()
	}
	return lifecycleExit("restart", install.Restart(ctx, sys, cfg, actor, reason), stderr)
}
