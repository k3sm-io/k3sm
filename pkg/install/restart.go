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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"k3sm.io/k3sm/internal/termsafe"
	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/install/order"
	"k3sm.io/k3sm/pkg/nodecred"
)

// The daemon restart sequence, and why it is a sequence at all.
//
// `launchctl bootout` returns BEFORE launchd has finished removing the label from
// the system domain. Install used to pair it with an immediate `launchctl
// bootstrap` on the stated assumption that "bootout blocks until the old job
// unloads" — which is false, and was observed to be false on a live install: the
// bootstrap that lands milliseconds later races the still-running teardown and is
// rejected with errno 37 (EINPROGRESS, "Operation already in progress" — the
// removal is still in flight) or errno 5 (EIO, returned while the label drains;
// the window was measured at 1.77s). Install then returned mid-loop, which left
// netd booted out and DOWN, the server never restarted, and nothing in the path to
// retry, roll back, or even notice.
//
// So each label is restarted as bootout → await-unloaded → bootstrap (retrying
// exactly that transient class) → await-running. The await idiom is
// executor.awaitRestartedInstance's, reused rather than reinvented: poll
// LaunchctlServicePID, whose two answer shapes ARE the two states this needs — a
// label that is no longer in the domain fails the read (that is "unloaded"), and a
// job that is loaded but has not spawned reports pid 0 (that is "not up yet").

// ErrLaunchctlTransient marks a launchctl failure that is a race against launchd's
// own bookkeeping rather than a verdict on the job: the identical command succeeds
// once the domain settles. It is the discriminator the bootstrap retry below keys
// on, and it is decided at the darwin boundary (install_darwin.go), the only place
// launchctl's output text is visible — the orchestration compares sentinels with
// errors.Is and never matches strings.
var ErrLaunchctlTransient = errors.New("launchctl reported a transient system-domain state")

// restartBudget bounds one label's restart. unload also bounds the bootstrap
// retry, because both wait out the same teardown; running bounds the wait for the
// fresh instance to report a pid; poll is the interval between launchd reads.
type restartBudget struct {
	unload  time.Duration
	running time.Duration
	poll    time.Duration
}

// The per-daemon budgets. They are vars, not consts, so a unit test can shrink
// them to microseconds; nothing in the product writes them.
//
// netd is a single Go process with no orderly teardown to perform, so 30s is
// generous. A node daemon is not: its plist sets the ExitTimeOut derived above
// (launchd's SIGTERM → SIGKILL grace), and it runs its whole teardown serially
// inside that window, so any unload budget at or below the grace would time out
// on precisely the slow-but-healthy shutdown the wait exists to tolerate.
//
// So the node budget is DERIVED from that same grace rather than chosen: the
// larger of the two node plists (the server's) plus a margin for launchd to
// finish removing the label from its domain after the process is gone. Pinned by
// TestRestartBudgetByLabel, which is what catches a grace that grows past it.
const nodeUnloadMargin = 15 * time.Second

var (
	netdRestartBudget   = restartBudget{unload: 30 * time.Second, running: 30 * time.Second, poll: 250 * time.Millisecond}
	serverRestartBudget = restartBudget{unload: time.Duration(serverExitTimeOut)*time.Second + nodeUnloadMargin, running: 60 * time.Second, poll: 250 * time.Millisecond}
	// agentJoinBudget bounds the wait for a FIRST join to produce a credential
	// (see verifyDaemons). It is a different question from a restart, so it is a
	// different budget: nothing is being unloaded, and the clock is the join
	// round-trip — a bootstrap dial, two CSRs signed by the control plane, and
	// the write. 60s is the same order as the server's, and comfortably longer
	// than the agent's own 30s terminal backoff, so a token the server rejects
	// is observed as the failure it is rather than as an install that ran out of
	// patience.
	agentJoinBudget = restartBudget{unload: 60 * time.Second, running: 60 * time.Second, poll: 250 * time.Millisecond}
)

// restartBudgetFor returns the budget for a label. The two NODE daemons get the
// long one; every other daemon (netd today) gets the short one, so a daemon
// added to the manifest later inherits the conservative default rather than the
// node's.
//
// The agent is in the long class for the reason its own plist sets a raised
// ExitTimeOut: its teardown is not instantaneous either (it closes its embedded
// runtime's supervision, stops the managed-update watcher and the runtimed
// socket, and closes the mesh device; agentTeardownSteps in plist.go), so any
// unload budget at or below that SIGTERM-to-SIGKILL grace would time out on precisely the slow-but-healthy
// shutdown the wait exists to tolerate — and the install would then refuse to
// bootstrap into a label it had just asked to stop.
func restartBudgetFor(label string) restartBudget {
	if label == ServerLabel || label == AgentLabel {
		return serverRestartBudget
	}
	return netdRestartBudget
}

// restartDaemons (re)starts every daemon in the manifest, in manifest order (netd
// before the server that depends on it), each through the full sequence above.
//
// On a failure part-way through it does NOT simply return: whatever it has already
// booted out is, by definition, down because of this install. It re-bootstraps
// every such label best-effort and names the outcome in the error, so an operator
// reading one sentence knows which daemons are running — the state-honesty the old
// mid-loop return had none of.
//
// It returns the bootstrap fence of every label it started (restartDaemon), which
// the install's verification counts bring-up failures from.
func restartDaemons(ctx context.Context, sys System, cfg Config, m []artifact) (bootstrapFences, error) {
	logger := cfg.Logger
	var touched []string
	fences := bootstrapFences{}
	// stateHonestly turns any failure in this sequence into the one-sentence
	// report the whole function exists for: what went wrong, what was
	// re-bootstrapped, and which daemons are up right now.
	stateHonestly := func(err error) error {
		recovery := recoverBootedOut(sys, touched)
		states, _ := daemonStates(sys, longRunningDaemonLabels(m))
		return fmt.Errorf("%w; %s; daemon state: %s", err, recovery, strings.Join(states, ", "))
	}
	// A node the user stopped stays stopped: while a stop marker is present (in
	// either phase) no long-running label is enabled or bootstrapped, unless
	// the caller was asked to --start. This is the one place every path that
	// starts daemons goes through (install, an install's rollback, start,
	// restart), so the rule cannot be skipped by one of them. A oneshot (the
	// data-volume mount) is not a daemon a stop disables and still restarts.
	stop, userStopped, _ := readStopMarker(sys, cfg)
	holdStopped := userStopped && !cfg.Start
	netdRestarted := false
	for _, a := range m {
		if a.kind != kindDaemon {
			continue
		}
		if holdStopped && !a.oneshot {
			logger.Warn("left stopped: this node was stopped by the user, so its daemon is neither enabled nor started (pass --start to start it)",
				append([]any{"label", a.label}, stopAttrs(stop, cfg)...)...)
			continue
		}
		// The node daemon dials netd before it does anything else, so it does not
		// go until netd ANSWERS. Nothing used to wait here at all: the only socket
		// check was verifyDaemons', which runs after both daemons are already up.
		if netdRestarted && isNodeDaemon(a.label) {
			if err := awaitNetdServing(ctx, sys, cfg.NetdSocket, a.label, restartBudgetFor(NetdLabel)); err != nil {
				return nil, stateHonestly(err)
			}
			logger.Info("netd answered on the helper socket; starting the node daemon", "socket", cfg.NetdSocket, "label", a.label)
		}
		// Recorded BEFORE the attempt: the bootout is the first thing restartDaemon
		// does, so a failure anywhere in the sequence — including in the bootout
		// itself — can have left this label down.
		touched = append(touched, a.label)
		fence, err := restartDaemon(ctx, sys, cfg, a.label, a.oneshot)
		if err != nil {
			return nil, stateHonestly(err)
		}
		fences[a.label] = fence
		if a.label == NetdLabel {
			netdRestarted = true
		}
	}
	return fences, nil
}

// bootstrapFences maps each label restartDaemons started to its bootstrap fence:
// the instant, read from System.Now, between the old process leaving the domain
// and the new one being bootstrapped (restartDaemon).
type bootstrapFences map[string]time.Time

// bringUpWindow is where the post-restart verification starts counting a
// daemon's bring-up failures as this install's own.
//
// It is the label's bootstrap fence, not the moment the install began. On an
// in-place install the running daemon is still alive between the two: it is the
// install's own bootout that stops it, and a daemon stopped during its bring-up
// used to record the bring-up it cancelled ("apiserver not healthy: context
// canceled"), dated after the install began. Counted from startedAt, that entry
// was read as the NEW daemon's failure and the install rolled itself back over a
// control plane that was coming up. Every entry the new daemon writes is dated at
// or after the fence, and every entry the old one wrote is dated before it,
// because awaitUnloaded has seen the old process gone before the fence is read.
// The daemon no longer records a stop-cancelled bring-up at all (cmd/k3sm); the
// fence is what keeps a record written by an older binary, or by any other
// stop-time path, out of the count.
//
// startedAt is the fallback for a label this install did not bootstrap, which
// verifyDaemons does not reach today: a held-stopped install returns before it.
type bringUpWindow struct {
	startedAt time.Time
	fences    bootstrapFences
}

// since returns the instant label's bring-up failures are counted from.
func (w bringUpWindow) since(label string) time.Time {
	if t, ok := w.fences[label]; ok {
		return t
	}
	return w.startedAt
}

// isNodeDaemon reports whether label is the role's node daemon — the one that
// dials netd on the way up. It is derived from the two labels rather than from
// the manifest position, because the manifest carries whichever of the two this
// role installs and a positional rule would silently mean something else on the
// other role.
func isNodeDaemon(label string) bool { return order.IsNodeDaemon(label) }

// awaitNetdServing blocks until the netd helper ANSWERS on its unix socket, and
// is the gap between the two daemons the restart sequence used to leave open.
//
// On 2026-09-17 an install bootstrapped io.k3sm.netd and then io.k3sm.agent 24ms
// later. The agent's first start dialed the helper socket, got "no such file",
// recorded a bring-up failure and backed off; launchd's KeepAlive retry brought
// it up ten seconds later against a netd that by then was listening. Nothing was
// broken afterwards — but the install had recorded a failure it caused, and the
// join verification reads that record. The server role never hit it only because
// its own bring-up takes some 37 seconds, which is luck, not ordering.
//
// NEITHER PRESENCE NOR A CONNECT IS THE QUESTION. verifyDaemons' awaitPath
// (which still runs, on the far side of both restarts) asks whether the socket
// file is there; a bound socket exists on the filesystem from the moment netd
// binds it, which is before it accepts. And a connect is barely better: the
// kernel completes it into the listen backlog with no involvement from the
// process that bound the socket, so a netd that is listening and wedged passes a
// dial-only check while serving nothing. So this wait asks netd to ANSWER — one
// framed request, one reply (System.ProbeNetd) — and only an answer ends it.
//
// The bound is netd's own restart budget — the same window the caller already
// allows that daemon to come up in — so a helper that never answers fails the
// install here, naming the socket and the log that says why, instead of letting
// the node daemon start into the failure and record it as its own.
func awaitNetdServing(ctx context.Context, sys System, socket, label string, b restartBudget) error {
	deadline := time.Now().Add(b.running)
	var last error
	for {
		err := sys.ProbeNetd(socket)
		if err == nil {
			return nil
		}
		last = err
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not answer on %s within %s of its restart, so %s would start against a helper that is not serving and record the bring-up failure as its own (last probe: %v); the reason is the last lines of %s",
				NetdLabel, socket, b.running, label, last, NetdLogPath())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.poll):
		}
	}
}

// restartDaemon runs one label's bootout → await-unloaded → bootstrap → await-running.
//
// A ONESHOT (io.k3sm.datavol) ends at await-LOADED instead. It mounts and exits,
// so waiting for a live pid would be waiting for a state the job is designed not
// to be in: on a fast machine it has already finished by the time the wait
// starts, and the install would fail on a job that did exactly what it was asked
// to do. Loaded is the whole claim install makes about it -- the mount itself was
// performed, synchronously and with its own retry, before any of this ran.
//
// It returns the label's bootstrap FENCE: System.Now read after awaitUnloaded and
// immediately before the first bootstrap attempt. The old process is gone by then
// and the new one does not exist yet, so a crash-record entry dated before the
// fence cannot be the new daemon's (bringUpWindow).
//
// cfg supplies the logger and the verb the log lines name (Config.verb).
func restartDaemon(ctx context.Context, sys System, cfg Config, label string, oneshot bool) (fence time.Time, err error) {
	logger := cfg.Logger
	b := restartBudgetFor(label)
	if err := sys.LaunchctlBootout(label); err != nil {
		return time.Time{}, stopFailure{fmt.Errorf("bootout stale %s before (re)bootstrap: %w", label, err)}
	}
	if err := awaitUnloaded(ctx, sys, label, b); err != nil {
		return time.Time{}, stopFailure{err}
	}
	// Enable before bootstrap, every time. restartDaemons, the only caller, has
	// already refused to come here for a label a user stop disabled (unless
	// asked to --start), so the enable below never undoes a stop. launchd refuses to bootstrap a label
	// disabled in the system domain with EIO, the same errno it returns while a
	// booted-out label drains, so the retry below cannot tell the two apart and
	// would spend its whole budget on a refusal that never clears. Enabling first
	// removes that case instead of reclassifying the errno. It is a no-op on an
	// enabled label; on a disabled one it overrides an earlier operator disable,
	// because running this command is the newer statement of intent.
	if err := sys.LaunchctlEnable(label); err != nil {
		return time.Time{}, fmt.Errorf("enable %s in the system domain before bootstrapping it (to clear it by hand, run: sudo launchctl enable system/%s): %w", label, label, err)
	}
	if cfg.verb != "" {
		logger.Info("enabled the daemon in launchd before loading it again (this overrides an earlier launchctl disable, if any)", "label", label)
	} else {
		logger.Info("ensured the label is enabled in the system domain before bootstrap (an earlier operator disable, if any, is overridden: k3sm install is the newer intent)", "label", label)
	}
	fence = sys.Now()
	if err := bootstrapWithRetry(ctx, sys, label, b); err != nil {
		return time.Time{}, err
	}
	if oneshot {
		if err := awaitLoaded(ctx, sys, label, b); err != nil {
			return time.Time{}, err
		}
		logger.Info("oneshot daemon loaded on the freshly installed binary", "label", label)
		return fence, nil
	}
	pid, err := awaitRunning(ctx, sys, label, b)
	if err != nil {
		return time.Time{}, err
	}
	if cfg.verb != "" {
		logger.Info("daemon "+cfg.verb+"ed", "label", label, "pid", pid)
	} else {
		logger.Info("daemon restarted on the freshly installed binary", "label", label, "pid", pid)
	}
	return fence, nil
}

// bootoutDaemons stops the long-running daemons, in REVERSE manifest order --
// the server before the netd helper it drives -- and waits for each to leave the
// system domain. A label that is not loaded is a no-op success, so it is safe on
// a first install.
//
// The data-root migration needs it: copying a live datastore is copying a file
// being written, and the verification that follows would be comparing a moving
// target. Oneshots are skipped; there is nothing to stop.
func bootoutDaemons(ctx context.Context, sys System, m []artifact, logger *slog.Logger) error {
	for i := len(m) - 1; i >= 0; i-- {
		a := m[i]
		if a.kind != kindDaemon || a.oneshot {
			continue
		}
		if err := sys.LaunchctlBootout(a.label); err != nil {
			return fmt.Errorf("bootout %s: %w", a.label, err)
		}
		if err := awaitUnloaded(ctx, sys, a.label, restartBudgetFor(a.label)); err != nil {
			return err
		}
		logger.Info("daemon stopped for the data-root migration", "label", a.label)
	}
	return nil
}

// stopRunningDaemons stops, before the state tree is re-owned, the long-running
// daemons an EARLIER install left running — the k3s installer's order: stop the
// service, then change what it runs on. It probes each long-running daemon in
// reverse manifest order (the node daemon before the netd helper it drives) and
// boots out only the ones launchd has loaded, so a first install makes read-only
// probes and nothing else.
//
// Why it cannot wait for step 4's restart: the old binaries keep running while
// this install re-owns the data root and moves the keys, and launchd's KeepAlive
// respawns them in that window. An old netd re-chowns the root to the service
// user (its old alignment) and reads its keys from the legacy path this install
// is emptying; an old server that has to rebuild kine creates <home>/go under a
// root it can no longer write. Step 4's restartDaemons bootstraps the new ones
// exactly as before; its bootout of a label that is no longer loaded is a no-op.
//
// It returns the labels it stopped. A failure between here and step 4 leaves
// them stopped (restarting the OLD binaries over a half re-owned tree is the
// hazard this exists to avoid); Install names them in its error, and re-running
// `sudo k3sm install` is the remedy.
func stopRunningDaemons(ctx context.Context, sys System, m []artifact, logger *slog.Logger) ([]string, error) {
	var loaded []string
	for i := len(m) - 1; i >= 0; i-- {
		a := m[i]
		if a.kind != kindDaemon || a.oneshot {
			continue
		}
		if _, err := sys.LaunchctlServicePID(a.label); err == nil {
			loaded = append(loaded, a.label)
		}
	}
	if len(loaded) == 0 {
		return nil, nil
	}
	logger.Info("stopping the running daemons before the state tree is re-owned", "labels", strings.Join(loaded, ","))
	for i, label := range loaded {
		if err := sys.LaunchctlBootout(label); err != nil {
			return loaded[:i+1], fmt.Errorf("bootout %s: %w", label, err)
		}
		if err := awaitUnloaded(ctx, sys, label, restartBudgetFor(label)); err != nil {
			return loaded[:i+1], err
		}
	}
	return loaded, nil
}

// awaitLoaded blocks until launchd has the label in the system domain, whether
// or not it has a process. It is the oneshot's success condition: pid 0 is the
// ordinary state of a job that ran and exited, and LaunchctlServicePID's ERROR
// is the only thing that means "not there".
func awaitLoaded(ctx context.Context, sys System, label string, b restartBudget) error {
	deadline := time.Now().Add(b.running)
	var last error
	for {
		_, err := sys.LaunchctlServicePID(label)
		if err == nil {
			return nil
		}
		last = err
		if time.Now().After(deadline) {
			return fmt.Errorf("%s was not loaded within %s of its bootstrap: %w", label, b.running, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.poll):
		}
	}
}

// awaitUnloaded blocks until launchd no longer has the label in the system domain.
// The verdict is LaunchctlServicePID's ERROR: a label that is gone has no job to
// print, and that failure is the only positive evidence the teardown finished
// (pid 0 does not mean unloaded — it is the ordinary loaded-but-not-running state).
func awaitUnloaded(ctx context.Context, sys System, label string, b restartBudget) error {
	deadline := time.Now().Add(b.unload)
	for {
		pid, err := sys.LaunchctlServicePID(label)
		if err != nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s was still loaded %s after its bootout (launchd reports pid %d); refusing to bootstrap into a draining label", label, b.unload, pid)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.poll):
		}
	}
}

// bootstrapWithRetry bootstraps the label, re-attempting ONLY the transient class
// (ErrLaunchctlTransient). Everything else — a malformed plist, a missing
// executable, a refused domain — is a verdict that will not change, and retrying
// it would turn a legible install failure into a minute of silence.
func bootstrapWithRetry(ctx context.Context, sys System, label string, b restartBudget) error {
	deadline := time.Now().Add(b.unload)
	for attempt := 1; ; attempt++ {
		err := sys.LaunchctlBootstrap(label)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrLaunchctlTransient) {
			return fmt.Errorf("bootstrap %s: %w", label, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("bootstrap %s: launchd kept reporting a transient system-domain state across %d attempts in %s (if 'launchctl print-disabled system' lists %s, run: sudo launchctl enable system/%s): %w", label, attempt, b.unload, label, label, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.poll):
		}
	}
}

// awaitRunning blocks until launchd reports a live pid for the label and returns
// it. A read error (the label is not loaded — the bootstrap did not take) and a
// zero pid (the ordinary respawn window) are both tolerated until the deadline;
// the LAST reason is wrapped into the timeout so the caller can tell "never
// loaded" from "loaded but never spawned".
func awaitRunning(ctx context.Context, sys System, label string, b restartBudget) (int, error) {
	deadline := time.Now().Add(b.running)
	var last error
	for {
		pid, err := sys.LaunchctlServicePID(label)
		switch {
		case err != nil:
			last = fmt.Errorf("reading the launchd pid of %s: %w", label, err)
		case pid == 0:
			last = fmt.Errorf("%s is loaded but has not spawned", label)
		default:
			return pid, nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("%s did not come up within %s of its bootstrap: %w", label, b.running, last)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(b.poll):
		}
	}
}

// revertInstallRoot is the rollback for a failure that happened AFTER the staged
// install root was published and BEFORE the previous tree was reaped — the one
// window in which a rollback is both possible and correct.
//
// It does two things, in order, and both are best-effort: one reverse swap, which
// puts the previous tree back at the live path and this install's tree back at
// the staging path, and then a re-run of the restart against the reverted tree,
// because the daemons may already have been booted out (or worse, bootstrapped)
// onto the new binary. Neither failure is returned on its own — the caller is
// already failing, and this function's only job is to make the failure state
// truthful.
//
// The report is stateHonestly's shape deliberately, not a second vocabulary: one
// sentence carrying the original cause, what was rolled back, and which daemons
// are running right now. An operator reading an upgrade that failed needs those
// three facts and no others.
//
// swappedBack, when not nil, runs right after the reverse swap succeeds and
// before the restart.
//
// stuckMarker says the developer-mode marker could be neither removed nor
// handed to nobody (markerRemoval.stillOn). If the reverse swap then fails,
// the new tree stays live beside a marker that still reads on, and the
// installed LaunchDaemon plists name paths inside it, so the next respawn or
// reboot runs it with the app's signing checks off. The error says so.
//
// previous is the publish's own answer to "was there a tree here before". When it
// is false the publish was a plain rename onto an absent install root — a first
// install — so there is nothing to revert TO, and saying so is more useful than
// swapping the new tree out and leaving the Mac with no install root at all.
func revertInstallRoot(ctx context.Context, sys System, cfg Config, m []artifact, previous bool, cause error, stuckMarker bool, swappedBack func()) error {
	states := func() string {
		s, _ := daemonStates(sys, longRunningDaemonLabels(m))
		return strings.Join(s, ", ")
	}
	if !previous {
		return fmt.Errorf("%w; the install root %s is this install's tree and there is no previous one to roll back to (first install); daemon state: %s", cause, cfg.InstallDir, states())
	}
	staging := cfg.swapDir()
	if _, err := sys.SwapInstallRoot(staging, filepath.Clean(cfg.InstallDir)); err != nil {
		if stuckMarker {
			return fmt.Errorf("%w; ROLLBACK FAILED, the install root %s still holds the NEW signed tree and the previous one is at %s: %v; DEVELOPER MODE IS STILL ON: the developer-mode marker %s is beside the new tree and the installed LaunchDaemon plists name paths inside it, so the next respawn or reboot runs it with the signing checks off; clear the marker before anything restarts (%s), and if it cannot be cleared, run `sudo launchctl bootout system/<label>` and `sudo launchctl disable system/<label>` for each io.k3sm.* daemon, a stop-gap until the marker is cleared and the install is re-run; daemon state: %s", cause, cfg.InstallDir, staging, err, DeveloperModeMarkerPath, stuckMarkerRemedy(DeveloperModeMarkerPath), states())
		}
		return fmt.Errorf("%w; ROLLBACK FAILED, the install root %s still holds the NEW tree and the previous one is at %s: %v; daemon state: %s", cause, cfg.InstallDir, staging, err, states())
	}
	cfg.Logger.Warn("rolled the install root back to the previous tree", "live", filepath.Clean(cfg.InstallDir), "failed-tree", staging, "cause", cause)
	// What the install changed beside the tree for the new one (the
	// developer-mode marker) goes back before the daemons restart on the old.
	if swappedBack != nil {
		swappedBack()
	}
	// The daemons are restarted against what is live NOW. Whatever the failure
	// was, this install may have booted a label out, or bootstrapped it onto the
	// tree that has just been swapped away; only a restart makes the running
	// processes agree with the tree on disk again.
	if _, err := restartDaemons(ctx, sys, cfg, m); err != nil {
		return fmt.Errorf("%w; rolled back to the previous install root (the failed tree is at %s), but restarting the daemons on it also failed: %v; daemon state: %s", cause, staging, err, states())
	}
	return fmt.Errorf("%w; rolled back to the previous install root and restarted the daemons on it (the failed tree is at %s, remove it with `sudo rm -rf -- %s`); daemon state: %s", cause, staging, shellQuote(staging), states())
}

// recoverBootedOut re-bootstraps, best effort, every label this install booted out
// that launchd no longer has loaded, and returns one clause describing what it
// found and did. A label that is still loaded is skipped: this install took
// nothing away from it. Errors are reported, never returned — the caller is
// already failing, and the recovery's only job is to make the failure state
// truthful.
//
// Each label is enabled before its bootstrap, for the reason restartDaemon does
// it: a label disabled in the system domain refuses bootstrap, and the recovery
// would otherwise report STILL DOWN for a state the code can clear itself. An
// enable failure is noted, never fatal; the bootstrap is still attempted.
func recoverBootedOut(sys System, labels []string) string {
	var recovered, down, notEnabled []string
	for _, l := range labels {
		if _, err := sys.LaunchctlServicePID(l); err == nil {
			continue
		}
		if err := sys.LaunchctlEnable(l); err != nil {
			notEnabled = append(notEnabled, l)
		}
		if err := sys.LaunchctlBootstrap(l); err != nil {
			down = append(down, l)
			continue
		}
		recovered = append(recovered, l)
	}
	var clause string
	switch {
	case len(recovered) == 0 && len(down) == 0:
		clause = "no daemon was left booted out"
	case len(down) == 0:
		clause = "re-bootstrapped after the failure: " + strings.Join(recovered, ", ")
	case len(recovered) == 0:
		clause = "STILL DOWN, re-bootstrap failed: " + strings.Join(down, ", ")
	default:
		clause = "re-bootstrapped " + strings.Join(recovered, ", ") + "; STILL DOWN: " + strings.Join(down, ", ")
	}
	for _, l := range notEnabled {
		clause += "; could not enable " + l + " (run: sudo launchctl enable system/" + l + ")"
	}
	return clause
}

// verifyDaemons is the assertion the install path never used to make: after the
// restarts, BOTH daemons report a live pid and the netd unix socket the two
// rendezvous on is on disk. Without it an install could return success having left
// netd down — the exact outcome the racing bootstrap produced, and the reason it
// went unnoticed until a cluster's DNS stopped answering.
//
// The socket is polled rather than sampled once: netd binds it after its own
// startup, so a single read immediately after the bootstrap tests the wrong thing.
// The error names the state of EVERY component, not just the first bad one — an
// operator needs to know what IS running as much as what is not.
//
// window says, per label, from when a recorded bring-up failure is this
// install's own (bringUpWindow).
func verifyDaemons(ctx context.Context, sys System, cfg Config, m []artifact, window bringUpWindow) error {
	states, healthy := daemonStates(sys, longRunningDaemonLabels(m))
	switch err := awaitPath(ctx, sys, cfg.NetdSocket, "netd is not serving the helper socket the control plane dials", restartBudgetFor(NetdLabel)); {
	case err == nil:
		states = append(states, cfg.NetdSocket+" present")
	default:
		states = append(states, err.Error())
		healthy = false
	}
	if !healthy {
		return fmt.Errorf("the restarted daemons are not all healthy: %s", strings.Join(states, "; "))
	}
	// A live pid is not the whole claim on the server role either: a daemon whose
	// crash-loop breaker has tripped is resident, idle, and serving nothing.
	if err := verifyServerNotParked(sys, cfg, m, window.since(ServerLabel)); err != nil {
		return err
	}
	if err := verifyAgentJoined(ctx, sys, cfg, window.since(AgentLabel)); err != nil {
		return err
	}
	cfg.Logger.Info("verified the daemons after the restart", "state", strings.Join(states, "; "))
	return nil
}

// ErrServerParked marks an install that restarted the server daemon into its
// crash-loop give-up: the breaker is tripped, so the daemon parks instead of
// bringing the control plane up. It is a sentinel so a caller can tell this
// verdict from an ordinary "daemon is down" one — the remedy is an operator
// action, not a retry.
var ErrServerParked = errors.New("the k3sm server daemon is parked by its crash-loop breaker")

// ErrServerNotComingUp marks an install whose OWN restart produced at least one
// bring-up failure: the control plane this install started did not come up, and
// launchd is respawning it into the same fault. The breaker has not given up
// yet, and that is precisely why this is a separate sentinel — install does not
// wait for it to.
var ErrServerNotComingUp = errors.New("the k3sm server daemon did not bring the control plane up")

// verifyServerNotParked is the assertion a pid cannot make on the server role,
// and it makes it in two tenses.
//
// A control plane that keeps failing trips its own breaker, and a tripped daemon
// does not exit — it PARKS: resident, idle, answering nothing, because the
// server plist's KeepAlive is a bare `true` and any exit would just be another
// lap of the loop (pkg/executor's crash-loop record). launchd reports a perfectly
// healthy pid for it. So an install that verified the pid alone would report
// success over a cluster that is not running and will not start, which is the
// same class of lie the netd socket check exists to prevent.
//
// But a trip is a state that takes MINUTES to reach: five failures inside the
// window. A fault that fails SLOWLY — a component that times out after 30s on
// every attempt — has produced one or two entries by the time the 60s restart
// budget is up, so an install that asked only "is it tripped?" would pass on
// exactly the persistent fault it exists to catch, and the daemon would give up
// unattended some minutes later with nobody watching. Hence the second, stricter
// question: has the control plane failed to come up AT ALL since this install
// bootstrapped it? One bring-up failure dated at or after since — the server
// label's bootstrap fence (bringUpWindow) — fails the install, tripped or not:
// this install started that daemon, so that failure is this install's to report.
//
// The timestamp is what keeps a reinstall honest in the other direction: an
// OLDER record, from the very fault an operator may be reinstalling to fix, does
// not fail anything by itself. Only a trip does, because a tripped daemon is
// parked right now whatever its history. Crash-origin entries are not counted
// by the fresh check either way: a component that came up and later died is a
// different and survivable story, and launchd's restart of it is the design.
//
// An absent record is the ordinary case, and a malformed one is bookkeeping,
// not a verdict: it is logged and passes, because refusing an install over a
// corrupt marker would be a second way to lose a control plane, the same
// reason the daemon treats it as empty. A record the read REFUSES — a
// symlink, a FIFO or other non-regular entry, or one over the size bound —
// fails the install closed (readCrashRecordFile): it is something planted in
// the record's place, and passing over it would hide a parked daemon. So does
// a record that exists but cannot be read for any other reason; this is a
// single read, so unlike the agent's polled one it is not retried.
//
// A restart asks the same question (Config.verb), and the errors then name the
// restart instead of an install.
func verifyServerNotParked(sys System, cfg Config, m []artifact, since time.Time) error {
	if !slices.Contains(longRunningDaemonLabels(m), ServerLabel) {
		return nil // an agent-only install runs no control plane of its own
	}
	path := executor.CrashLoopPath(cfg.serverWorkDir())
	command, again := "install", "reinstall"
	if cfg.verb != "" {
		command, again = cfg.verb, cfg.verb+" again"
	}
	raw, ok, err := readCrashRecordFile(sys, "server", path)
	var unread *crashRecordReadError
	if cfg.verb != "" && errors.As(err, &unread) {
		return fmt.Errorf("the server's crash-loop record %s could not be read, so this %s cannot tell whether the daemon is parked (%w); remove the record and %s: sudo rm -r -- %s",
			path, command, errors.Unwrap(unread.err), again, shellQuote(path))
	}
	if err != nil || !ok {
		return err
	}
	rec, err := executor.ParseCrashRecord(raw)
	if err != nil {
		cfg.Logger.Warn("the server's crash-loop record is unreadable; treating it as empty", "path", path, "err", err)
		return nil
	}
	if rec.Tripped() {
		last, _ := rec.Last()
		return fmt.Errorf("%w: %s, so it is resident and serving nothing (tripped at %s; %s: %s; record: %s). Clear it and %s: sudo k3sm server --clear-crashloop",
			ErrServerParked, parkedSummary(last), rec.TrippedAt.Format(time.RFC3339), crashOrigin(last.Origin), termsafe.Component(last.Component), path, again)
	}
	// The daemon and this process read the same machine's clock, so comparing
	// the record's timestamps with the bootstrap fence compares a clock with
	// itself.
	fresh, last := freshBringUpFailures(rec, since)
	if fresh == 0 {
		return nil
	}
	return fmt.Errorf("%w: the control plane failed to come up %d times since this %s began (last: %s at %s); launchd keeps respawning it into the same fault and the breaker parks the daemon after %d. The reason is the last lines of %s, with the redacted tails in %s; fix it and %s (clear a parked daemon first: sudo k3sm server --clear-crashloop)",
		ErrServerNotComingUp, fresh, command, termsafe.Component(last.Component), last.At.Format(time.RFC3339), executor.CrashLoopThreshold, ServerLogPath(), path, again)
}

// freshBringUpFailures counts the bring-up failures dated at or after since, and
// returns the last of them. It is the one counting rule both role verifiers use;
// an entry dated strictly before since is not counted.
func freshBringUpFailures(rec executor.CrashRecord, since time.Time) (int, executor.Crash) {
	n := 0
	var last executor.Crash
	for _, c := range rec.Crashes {
		if c.Origin != executor.CrashOriginBringUp || c.At.Before(since) {
			continue
		}
		n++
		last = c
	}
	return n, last
}

// crashOrigin is a crash-loop record's origin as an install error may show it.
// Origin belongs to a closed set, the executor.CrashOrigin* constants (or empty);
// the record is writable by the service uid and this runs as root, so any other
// value is data, not an origin, and the fixed word "unknown" stands in, as
// termsafe.Component does for a component.
func crashOrigin(origin string) string {
	switch origin {
	case "", executor.CrashOriginCrash, executor.CrashOriginBringUp,
		executor.CrashOriginLeaderLost, executor.CrashOriginBringUpSlow:
		return origin
	}
	return "unknown"
}

// parkedSummary says which of the three failures the breaker counted last, in the
// words an operator needs to start looking: a control plane that came up and
// then died is a different search through the log than one that never came up.
// The component is read through termsafe.Component, as on `k3sm status`: the
// record is writable by the service uid and this runs as root.
func parkedSummary(last executor.Crash) string {
	component := termsafe.Component(last.Component)
	switch last.Origin {
	case executor.CrashOriginBringUp:
		return "the control plane never came up (last: " + component + ")"
	case executor.CrashOriginBringUpSlow:
		return "the control plane kept timing out on an overloaded host (last: " + component + ")"
	case executor.CrashOriginLeaderLost:
		return "the control plane kept losing its leader lease (last: " + component + ")"
	}
	return "the control plane kept crashing (last: " + component + ")"
}

// verifyAgentJoined is the extra assertion an agent install needs, and the
// reason a pid is not enough on this role.
//
// `k3sm agent` treats its terminal start failures as things to back off from
// rather than to die of: a token the cluster rejects, a token file that is not
// there when no credential is either, a corrupt credential, a node-password it
// cannot persist. That is right for a KeepAlive daemon (the alternative is a
// spawn loop), and it means a broken worker presents launchd with a perfectly
// healthy pid for 30 seconds at a time. An install that verified the pid alone
// would report success and hand the operator a node that never appears in
// `kubectl get nodes`.
//
// THE PRESENCE OF A FILE IS NOT A WITNESS. This check used to wait only for
// AgentCredentialPath to exist — and a credential is exactly what a Mac that
// has been installed before already has. On 2026-09-17 that passed instantly on
// a reinstall while the agent was crash-looping on "persist node-password:
// permission denied", so the install reported "the agent joined the cluster"
// about a daemon that had joined nothing. A file says only that SOME start, at
// some point in the past, succeeded; it cannot attest this install's daemon.
//
// So the claim is made from two witnesses instead, polled together over the
// join budget:
//
//   - THE CRASH RECORD, the same evidence the server role already uses
//     (verifyServerNotParked). The agent now records every start failure it
//     backs off from as a bring-up entry under its work dir, so a failure dated
//     at or after THIS install's start is this install's to report and fails it
//     immediately, quoting what the daemon recorded. Older entries fail
//     nothing — they are the fault an operator may well be reinstalling to fix.
//     An absent or malformed record passes, for the reason the server's does:
//     bookkeeping is not a verdict. A record the read refuses (non-regular or
//     oversize) fails the install closed at once, as the server's does. A
//     record that exists but cannot be read (EIO, EACCES) is retried on each
//     tick until the deadline, and then fails the install closed with the
//     last such error; a tick that could not read it never proves a join.
//   - THE CREDENTIAL'S CLUSTER, not its existence. The credential counts only
//     when it parses as a complete node credential (pkg/nodecred — the same
//     reader the daemon and `k3sm status` use) AND its cluster-CA pin is the one
//     the token this install staged pins. A credential with a different pin is a
//     leftover from another cluster, so the wait continues: the daemon will
//     re-join over it. This half is FAIL-CLOSED: if the staged token cannot be
//     read back or does not parse, the install fails rather than falling back to
//     existence-and-parse, because a comparison with nothing to compare against
//     is exactly the check this function was written to stop making.
//
// The second witness is also what keeps a REINSTALL honest in the other
// direction. A worker that is simply being upgraded resumes from the credential
// it already holds and writes nothing new, so requiring a fresh write would
// fail every reinstall; requiring the right CLUSTER passes that case without
// accepting a stale file.
//
// A FRESH FAILURE IS NOT A VERDICT ON ITS OWN, and this is the half that
// changed. The check used to return on the first tick that saw a bring-up entry
// dated at or after this install began — before the daemon's own retry could
// land. But the agent is a KeepAlive job that backs off rather than exiting, so
// a failure is the beginning of a story launchd finishes: on 2026-09-17 the
// worker failed its first start 1.3s after the install bootstrapped it (netd
// was not yet serving), and launchd's retry ten seconds later joined the
// cluster. The install had already failed. So a fresh failure is now REMEMBERED
// — its detail is kept for the message — and the verification waits for the
// recovery it might be the start of: the join must be proved AND the daemon's
// pid must be observed alive on two ticks at least agentRecoveryObservation
// apart with no further entry appearing between them. A pid that goes away, or
// that comes back as a different process, restarts that window; another entry
// restarts it too. At the budget's end the newest failure is what the error
// quotes.
//
// The one thing that still fails at once is a TRIPPED record: the breaker has
// counted CrashLoopThreshold failures inside its window, which is not a start
// that is about to recover but a loop, and waiting out a budget on it only
// delays the same answer.
//
// When no token was staged there is nothing to verify: either the node already
// holds a credential, in which case the pid IS the whole claim, or it holds none
// and the daemon is backing off with an error the log names, which is not
// something this install caused and not something it can fix.
//
// since is the agent label's bootstrap fence (bringUpWindow): the "this install"
// above means the daemon this install bootstrapped.
func verifyAgentJoined(ctx context.Context, sys System, cfg Config, since time.Time) error {
	return verifyAgentJoinedOn(ctx, sys, cfg, since, wallClock())
}

// agentJoinClock is the time verifyAgentJoinedOn reads and the way it waits
// between ticks. Production reads the wall clock and sleeps; a test supplies a
// clock it steps itself, so the observation window is crossed by ticks rather
// than by the scheduler.
//
// The seam exists because the alternative is a test whose verdict depends on how
// busy the machine is. Shrinking the window to a millisecond and racing it
// against a real poll loop made the "the daemon failed again and went away" row
// pass under -race: the window elapsed before the fake had delivered the failure
// and the pid drop. A window measured in the verification's OWN time cannot be
// won by a fast machine or lost by a slow one.
type agentJoinClock struct {
	now func() time.Time
	// tick waits d, or returns ctx's error. It is the only place this
	// verification blocks.
	tick func(ctx context.Context, d time.Duration) error
}

// wallClock is the production clock: real time, real sleeps.
func wallClock() agentJoinClock {
	return agentJoinClock{
		now: time.Now,
		tick: func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
				return nil
			}
		},
	}
}

func verifyAgentJoinedOn(ctx context.Context, sys System, cfg Config, since time.Time, clk agentJoinClock) error {
	if cfg.Role != RoleAgent || cfg.TokenFile == "" {
		return nil
	}
	cred := AgentCredentialPath(cfg.DataRoot)
	record := executor.CrashLoopPath(cfg.agentWorkDir())
	pin, err := stagedTokenPin(sys, cfg)
	if err != nil {
		return err
	}
	deadline := clk.now().Add(agentJoinBudget.running)
	var (
		seen        agentFailureWitness // the fresh bring-up failures observed so far
		aliveSince  time.Time           // when the current uninterrupted run of this pid began
		alivePID    int
		why         string // why the last tick was not yet a join
		loggedState nodecred.State
	)
	for {
		rec, fresh, err := readAgentFailures(sys, cfg, since)
		if err != nil {
			// A refused record (not a regular file, over the bound) is planted,
			// and waiting does not change that. Any other read failure may be
			// momentary, so it is retried until the deadline — but a tick that
			// could not read the record proves nothing, and at the deadline the
			// last such failure is the install's error.
			if isCrashRecordRefused(err) || clk.now().After(deadline) {
				return err
			}
			cfg.Logger.Warn("the agent's crash-loop record could not be read; retrying until the join deadline",
				"record", record, "err", err)
			if err := clk.tick(ctx, agentJoinBudget.poll); err != nil {
				return err
			}
			continue
		}
		if rec.Tripped() {
			return fmt.Errorf("the agent daemon is not joining the cluster: its crash-loop breaker tripped at %s after %d start failures inside %s (last: %s), so this is a loop rather than a start that is about to recover. The reason is the last lines of %s; the agent's own record is %s",
				rec.TrippedAt.Format(time.RFC3339), executor.CrashLoopThreshold, executor.CrashLoopWindow, agentFailureDetail(lastCrash(rec)), AgentLogPath(), record)
		}
		if fresh.newerThan(seen) {
			// The daemon failed again while this verification was watching, so
			// whatever run of live pids preceded it did not survive.
			seen = fresh
			aliveSince = time.Time{}
			cfg.Logger.Warn("the agent recorded a start failure during this install; waiting for the retry launchd will make rather than failing on it",
				"detail", agentFailureDetail(fresh.last), "failures", fresh.count, "record", record)
		}
		switch pid, perr := sys.LaunchctlServicePID(AgentLabel); {
		case perr != nil:
			aliveSince, alivePID = time.Time{}, 0
		case pid == 0:
			aliveSince, alivePID = time.Time{}, 0
		case pid != alivePID:
			// A pid this verification has not seen before: either the first
			// observation, or launchd respawning the daemon after a start that
			// gave up. Either way the run starts here.
			aliveSince, alivePID = clk.now(), pid
		}
		joined, credWhy, state := agentCredentialProvesJoin(sys, cfg, pin)
		if joined && state != nodecred.Valid && state != loggedState {
			loggedState = state
			// The state is named rather than described, because it is no longer
			// only about dates: a credential can also be complete and in date
			// and name an address this node is not assigned.
			cfg.Logger.Warn("the agent's stored credential is for this cluster but is not usable as it stands; the daemon re-joins with the staged token or reports why",
				"credential", cred, "state", state)
		}
		steady := !aliveSince.IsZero() && clk.now().Sub(aliveSince) >= agentRecoveryObservation
		switch {
		case joined && steady:
			if seen.count > 0 {
				cfg.Logger.Warn("the agent recovered from a start failure recorded during this install",
					"credential", cred, "failures", seen.count, "detail", agentFailureDetail(seen.last), "observedRunningFor", agentRecoveryObservation, "pid", alivePID)
			}
			cfg.Logger.Info("the agent joined the cluster", "credential", cred, "pid", alivePID)
			return nil
		case !joined:
			why = credWhy
		case aliveSince.IsZero():
			why = fmt.Sprintf("%s is a credential for this cluster, but the agent daemon is not running (launchd reports no live process for %s), so nothing has presented it", cred, AgentLabel)
		default:
			why = fmt.Sprintf("%s is a credential for this cluster, but the agent daemon (pid %d) has not yet been running steadily for %s", cred, alivePID, agentRecoveryObservation)
		}
		if clk.now().After(deadline) {
			if seen.count > 0 {
				return fmt.Errorf("the agent daemon did not recover from a start failure this install caused: it failed to start %d times since this install began (last at %s: %s), and %s within %s. It backs off for %s between attempts rather than exiting, so launchd reports a healthy pid either way; the rest is in the last lines of %s — a rejected or expired token is the common one, and `k3sm token create` on the server mints a fresh one. The agent's own record is %s",
					seen.count, seen.last.At.Format(time.RFC3339), agentFailureDetail(seen.last), why, agentJoinBudget.running, agentTerminalBackoffNote, AgentLogPath(), record)
			}
			return fmt.Errorf("the agent daemon is running but has not joined the cluster within %s: %s (it backs off for %s between attempts rather than exiting, so launchd reports a healthy pid either way; the reason is the last lines of %s — a rejected or expired token is the common one, and `k3sm token create` on the server mints a fresh one)",
				agentJoinBudget.running, why, agentTerminalBackoffNote, AgentLogPath())
		}
		if err := clk.tick(ctx, agentJoinBudget.poll); err != nil {
			return err
		}
	}
}

// agentRecoveryObservation is how long the agent daemon must be observed
// running as ONE uninterrupted process — two ticks at least this far apart,
// with no new bring-up entry between them — before its credential is accepted
// as proof of a join.
//
// It is the thing a single tick cannot tell apart: an agent that failed once
// and was restarted by launchd into a healthy run looks, at any one instant,
// exactly like an agent that is about to fail again. Ten seconds is chosen
// against launchd's own respawn throttle (about ten seconds between KeepAlive
// restarts): a daemon that survives longer than the interval at which it would
// be relaunched has got past its start, and a daemon that has not will be
// caught by the next entry it writes. It is comfortably inside the 60s join
// budget, so the ordinary install pays it once and still has fifty seconds of
// patience left for the join itself.
//
// It is a var, not a const, so a unit test can shrink it; nothing in the
// product writes it.
var agentRecoveryObservation = 10 * time.Second

// agentFailureWitness is what one tick learned about the agent's fresh start
// failures: how many there have been since this install began, and the newest.
type agentFailureWitness struct {
	count int
	last  executor.Crash
}

// newerThan reports whether w holds a bring-up entry the previously observed
// witness did not. The count alone is not sufficient on its own — the record is
// pruned, so an entry can age out of the window while another arrives — so the
// newest timestamp decides whenever the count has not grown.
func (w agentFailureWitness) newerThan(prev agentFailureWitness) bool {
	if w.count == 0 {
		return false
	}
	return w.count > prev.count || w.last.At.After(prev.last.At)
}

// readAgentFailures reads the agent's crash-loop record and reports it together
// with the bring-up failures dated at or after since, the agent label's
// bootstrap fence.
//
// An absent record is the ordinary case, and a malformed one is bookkeeping
// rather than a verdict, for the same reason the daemon treats a corrupt
// record as empty: refusing an install over a marker nobody can parse would be
// a second way to lose a node. A record the read refuses — non-regular or over
// the size bound — or cannot read for any other reason is the error return
// (readCrashRecordFile, whose crashRecordReadError says which), because
// passing over it would hide a crash-looping agent.
func readAgentFailures(sys System, cfg Config, since time.Time) (executor.CrashRecord, agentFailureWitness, error) {
	path := executor.CrashLoopPath(cfg.agentWorkDir())
	raw, ok, err := readCrashRecordFile(sys, "agent", path)
	if err != nil || !ok {
		return executor.CrashRecord{}, agentFailureWitness{}, err
	}
	rec, err := executor.ParseCrashRecord(raw)
	if err != nil {
		cfg.Logger.Warn("the agent's crash-loop record is unreadable; treating it as empty", "path", path, "err", err)
		return executor.CrashRecord{}, agentFailureWitness{}, nil
	}
	// The daemon and this process read the same machine's clock, so comparing
	// the record's timestamps with the bootstrap fence compares a clock with
	// itself.
	n, last := freshBringUpFailures(rec, since)
	return rec, agentFailureWitness{count: n, last: last}, nil
}

// crashRecordReadError is readCrashRecordFile's error. Its text is the whole
// operator-facing message; refused says which of the two classes it is, so a
// caller branches with errors.As rather than on the wording:
//
//   - refused: the entry is not a regular file, or is over
//     executor.CrashRecordMaxBytes. Something was planted in the record's
//     place, and no amount of waiting turns it into a record, so every caller
//     fails at once.
//   - otherwise: a record that exists but could not be read this time (EIO,
//     EACCES, a failed fstat). verifyAgentJoined, which polls, retries it until
//     its deadline; verifyServerNotParked, which reads once, fails at once.
type crashRecordReadError struct {
	refused bool
	err     error
}

func (e *crashRecordReadError) Error() string { return e.err.Error() }
func (e *crashRecordReadError) Unwrap() error { return e.err }

// isCrashRecordRefused reports whether err is a refused crash-record read
// (crashRecordReadError.refused).
func isCrashRecordRefused(err error) bool {
	var re *crashRecordReadError
	return errors.As(err, &re) && re.refused
}

// readCrashRecordFile reads a daemon's crash-loop record for the install-time
// checks. ok is false, with a nil error, only when there is no record to judge:
// the file does not exist (fs.ErrNotExist), the ordinary case.
//
// The read runs as root in a work dir the service uid (and so every pod) can
// write, so it goes through ReadOwnedRegularFile: a symlink is refused rather
// than followed, a FIFO is refused rather than blocked on (the open is
// O_NONBLOCK and the type is judged on the descriptor), and the size is
// bounded. Each of those refusals is an ERROR, not "no record": an entry a
// writer there planted in the record's place would otherwise hide a parked
// daemon and the install would report a healthy one. Any other read failure —
// EACCES, EIO, a failed fstat — is an error for the same reason: a record that
// exists but cannot be read cannot vouch that the daemon is not parked.
//
// Both callers run after restartDaemons has bootstrapped the new binary, so
// the error says the new binary is already running and that re-running the
// install once the record is fixed or removed is safe: install boots each
// label out and bootstraps it again, which is idempotent.
func readCrashRecordFile(sys System, role, path string) ([]byte, bool, error) {
	raw, _, err := sys.ReadOwnedRegularFile(path, executor.CrashRecordMaxBytes)
	switch {
	case err == nil:
		return raw, true, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case errors.Is(err, ErrNotRegularFile):
		return nil, false, &crashRecordReadError{refused: true, err: fmt.Errorf("the %s's crash-loop record %s is not a regular file, so this install cannot tell whether the daemon is parked (%w); %s",
			role, path, err, crashRecordRemedy("remove it", "rm -r", path))}
	case errors.Is(err, ErrFileTooLarge):
		// A regular file over the bound, by its fstat size or by what the read
		// found: a record the daemon did not write.
		return nil, false, &crashRecordReadError{refused: true, err: fmt.Errorf("the %s's crash-loop record %s could not be read within %d bytes, so this install cannot tell whether the daemon is parked (%w); %s",
			role, path, executor.CrashRecordMaxBytes, err, crashRecordRemedy("remove it", "rm", path))}
	default:
		// Any other failure, including one after the entry was opened and
		// judged regular, is the unreadable case, not the size bound.
		return nil, false, &crashRecordReadError{err: fmt.Errorf("the %s's crash-loop record %s could not be read, so this install cannot tell whether the daemon is parked (%w); %s",
			role, path, err, crashRecordRemedy("fix or remove it", "rm", path))}
	}
}

// crashRecordRemedy is the shared tail of readCrashRecordFile's errors. fix
// names what the operator does to the record ("remove it", "fix or remove
// it"); rm is the command that removes it, "rm -r" when the entry is not a
// regular file and so may be a directory (on a link, it removes the link only);
// path is quoted for the shell, since the data root is operator-chosen.
func crashRecordRemedy(fix, rm, path string) string {
	return "the new binary is already running, and re-running install after you " + fix + " is safe: sudo " + rm + " -- " + shellQuote(path)
}

// shellQuote quotes s as ONE POSIX shell word: single quotes around it, each
// embedded single quote replaced by the four ASCII characters below, which
// close the quoting, escape a quote and reopen it (kept in a code block:
// gofmt rewrites two adjacent single quotes in doc text as a curly quote):
//
//	'\''
//
// Inside single quotes the shell expands nothing, so a path with spaces, $,
// backticks or globs pastes back as the path it names. The remedy puts `--`
// before it so a path that begins with "-" is never read as an rm option.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShellQuote is shellQuote for the commands other packages print.
func ShellQuote(s string) string { return shellQuote(s) }

// lastCrash is the newest entry of any origin, for the tripped message — which
// is about the breaker rather than about this install, so it quotes what the
// breaker last counted.
func lastCrash(rec executor.CrashRecord) executor.Crash {
	if len(rec.Crashes) == 0 {
		return executor.Crash{}
	}
	return rec.Crashes[len(rec.Crashes)-1]
}

// agentFailureDetail is the recorded, already-redacted reason the agent could
// not start, or a stand-in when the entry carried none (a record left by a
// build that did not write details). The record is writable by the service uid
// and this runs as root, so the detail goes through termsafe.Strip, as on
// `k3sm status`: an ESC, CR or newline in it is data, not terminal or log input.
// Strip deletes CR, LF and TAB outright, which would fuse the lines of a log
// tail together, so each run of them becomes one space first. The record file
// may be up to 1 MiB, so the detail is cut at agentFailureDetailMax runes, with
// an ellipsis marking the cut.
func agentFailureDetail(c executor.Crash) string {
	d := strings.TrimSpace(termsafe.Strip(collapseLineBreaks(c.Detail)))
	if d == "" {
		return "no detail recorded"
	}
	return capRunes(d, agentFailureDetailMax)
}

// agentFailureDetailMax is the most runes of a recorded detail an install
// error or log line shows.
const agentFailureDetailMax = 512

// capRunes returns s whole when it has at most limit runes, and otherwise its
// first limit runes followed by "…".
func capRunes(s string, limit int) string {
	n := 0
	for i := range s {
		if n == limit {
			return s[:i] + "…"
		}
		n++
	}
	return s
}

// collapseLineBreaks replaces each run of CR, LF and TAB in s with one space.
func collapseLineBreaks(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inRun := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			if !inRun {
				b.WriteByte(' ')
				inRun = true
			}
			continue
		}
		inRun = false
		b.WriteRune(r)
	}
	return b.String()
}

// agentCredentialProvesJoin reports whether the stored node credential is proof
// that this node belongs to the cluster the staged token names, the clause the
// failure message quotes when it is not, and the credential's own state.
//
// The state is RETURNED rather than logged here because the caller polls this
// several times a second: a warning emitted per tick would print the same
// sentence forty times over one join budget, so the caller logs each state once.
//
// The validation is pkg/nodecred's, never a second looser reader: `k3sm status`
// and the daemon already reach a verdict about these five files, and an
// installer that reached a different one about the same directory would send an
// operator to the wrong Mac.
//
// A credential that parses but is out of date still counts. Expiry is the
// daemon's decision — it re-joins with the staged token, or it fails and the
// record says so on the next tick — and an installer that failed here would be
// pre-empting a daemon that is about to fix it.
func agentCredentialProvesJoin(sys System, cfg Config, pin string) (joined bool, why string, state nodecred.State) {
	path := AgentCredentialPath(cfg.DataRoot)
	state, cred, err := nodecred.Status(sysFS{sys: sys}, cfg.agentWorkDir(), time.Now())
	switch {
	case cred == nil && err != nil:
		return false, fmt.Sprintf("%s did not parse as a node credential (%v)", path, err), state
	case cred == nil:
		return false, fmt.Sprintf("%s is ABSENT (the agent has not written the credential a completed join produces)", path), state
	case cred.ClusterCAPin != pin:
		return false, fmt.Sprintf("%s is a credential for a DIFFERENT cluster (it pins cluster CA %s; the token this install staged pins %s), so it is a file an earlier install left behind rather than proof of this join", path, cred.ClusterCAPin, pin), state
	}
	return true, "", state
}

// stagedTokenPin returns the cluster-CA pin carried by the join token THIS
// install staged, read from the STAGED COPY (agentTokenPath) rather than from
// the operator's source file.
//
// The copy is the right source for two reasons. It is the exact bytes the agent
// daemon reads, so the pin compared against the credential is the pin the join
// was actually attempted with. And it is a file this install wrote and owns:
// the operator's own token is theirs to delete the moment they like — they are
// told to, once the node is Ready — so reading it here would make the
// verification fail on a file that legitimately vanished mid-run. The SOURCE is
// still parsed, once, at staging time (stageJoinToken), which is where a
// malformed token is refused before anything is written.
//
// The pin comes from pkg/bootstrap's own parser; the hash is never recomputed
// here, because a second implementation of a pin is a second answer to "which
// cluster is this".
//
// It is FAIL-CLOSED, and deliberately not symmetric with the crash record's
// fail-open. An unreadable record costs a diagnostic; an unreadable token costs
// the comparison itself — without a pin, every self-consistent credential on
// the disk satisfies the check, including the one from the cluster this Mac
// used to belong to. That is the 2026-09-17 failure restored by a side door, so
// it is an error rather than a warning, and it names both files: the copy that
// could not be used and the source it was made from.
func stagedTokenPin(sys System, cfg Config) (string, error) {
	staged := cfg.agentTokenPath()
	raw, err := sys.ReadFile(staged)
	if err != nil {
		return "", fmt.Errorf("cannot verify this node's join: the staged join token %s could not be read back (%v), so there is nothing to compare the stored node credential's cluster against — a credential left by an earlier install would otherwise pass for a join that never happened (it is staged from %s on every install)", staged, err, cfg.TokenFile)
	}
	tok, err := bootstrap.ParseToken(string(raw))
	if err != nil {
		return "", fmt.Errorf("cannot verify this node's join: the staged join token %s is not a k3sm join token (%v), so there is no cluster-CA pin to compare the stored node credential against — it is staged from %s, so write the token `k3sm token create` printed on the server into that file and reinstall", staged, err, cfg.TokenFile)
	}
	return tok.CAHash, nil
}

// sysFS adapts the installer's privileged file seam to pkg/nodecred's read
// surface, so the credential is validated by that package rather than by a
// second reader written here.
//
// Stat is answered by READING, because System exposes no stat and its
// PathExists deliberately answers without opening the file — which is the wrong
// question for a credential: one that cannot be read has not been verified. The
// five artifacts are a few kilobytes between them and the poll is a quarter of a
// second, so reading twice costs nothing worth a seam change.
type sysFS struct{ sys System }

func (s sysFS) Stat(name string) (fs.FileInfo, error) {
	b, err := s.sys.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return statResult{name: filepath.Base(name), size: int64(len(b))}, nil
}

func (s sysFS) ReadFile(name string) ([]byte, error) { return s.sys.ReadFile(name) }

// statResult is the minimum fs.FileInfo pkg/nodecred's existence check consumes:
// it asks whether Stat succeeded, never what it said.
type statResult struct {
	name string
	size int64
}

func (s statResult) Name() string       { return s.name }
func (s statResult) Size() int64        { return s.size }
func (s statResult) Mode() fs.FileMode  { return 0 }
func (s statResult) ModTime() time.Time { return time.Time{} }
func (s statResult) IsDir() bool        { return false }
func (s statResult) Sys() any           { return nil }

// agentTerminalBackoffNote is how long `k3sm agent` waits between terminal start
// attempts, quoted in the message above so an operator reading it knows why the
// log repeats on a fixed interval. It is prose, not a control: the agent owns
// the value (cmd/k3sm's agentTerminalBackoff), and this is the installer saying
// what it observed rather than setting it.
const agentTerminalBackoffNote = "30s"

// awaitPath polls for path to appear, within the budget's running window. Its
// error text is a state clause, because verifyDaemons reports it alongside the
// pid clauses rather than wrapping it.
//
// absent is what the caller says the absence MEANS — the file is generic, the
// conclusion is not. It stays a parameter rather than a sentence baked in here
// because the conclusion belongs to whoever is waiting: the netd socket is the
// only such wait today (the agent join is no longer one — a credential file's
// presence is not proof of a join; see verifyAgentJoined), and the next one
// will not be about a socket.
func awaitPath(ctx context.Context, sys System, path, absent string, b restartBudget) error {
	deadline := time.Now().Add(b.running)
	for {
		ok, err := sys.PathExists(path)
		switch {
		case err != nil:
			// Unverifiable is not absent, and must not be reported as either
			// present or absent.
			return fmt.Errorf("%s unverifiable: %v", path, err)
		case ok:
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s ABSENT after %s (%s)", path, b.running, absent)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.poll):
		}
	}
}

// daemonStates reports one clause per daemon — "up (pid N)" or "DOWN (<why>)" —
// and whether every one of them is up. It is the single home of that vocabulary,
// used both by the post-restart verification and by the mid-restart failure path,
// so an operator reading either error reads the same sentence about the same
// machine and never has to guess which daemon survived.
//
// The labels come from the caller, which derives them from the MANIFEST
// (longRunningDaemonLabels) rather than from a list typed here: the node daemon
// is io.k3sm.server on a control plane and io.k3sm.agent on a worker, and a
// hard-coded pair would report an agent install as a control plane that never
// came up, failing the install over a daemon it was never asked to lay down.
//
// It names the LONG-RUNNING daemons only. The datavol oneshot is deliberately
// absent: its healthy state is "ran and exited", which this function would report
// as DOWN and verifyDaemons would then fail the install over. `k3sm status` reads
// its last exit code, which is the question that actually has an answer.
func daemonStates(sys System, labels []string) ([]string, bool) {
	states := make([]string, 0, len(labels))
	healthy := true
	for _, label := range labels {
		pid, err := sys.LaunchctlServicePID(label)
		switch {
		case err != nil:
			states = append(states, label+" DOWN (not loaded in the system domain)")
			healthy = false
		case pid == 0:
			states = append(states, label+" DOWN (loaded, no process)")
			healthy = false
		default:
			states = append(states, fmt.Sprintf("%s up (pid %d)", label, pid))
		}
	}
	return states, healthy
}

// longRunningDaemonLabels returns the labels of the manifest's long-running
// daemons, in manifest order: netd, then the role's node daemon. The oneshot
// (io.k3sm.datavol) is excluded, because it is designed to exit and "has a live
// pid" is therefore not its health.
func longRunningDaemonLabels(m []artifact) []string {
	out := make([]string, 0, 2)
	for _, a := range m {
		if a.kind == kindDaemon && !a.oneshot {
			out = append(out, a.label)
		}
	}
	return out
}

// refuseBesideStuckMarker ends an install whose marker still reads on after
// the publish (markerRemoval.stillOn): an upgrade reverts the swap, and a
// first install, with nothing to revert to, withdraws the new tree.
func refuseBesideStuckMarker(ctx context.Context, sys System, cfg Config, m []artifact, previous bool, cause error, swappedBack func()) error {
	if !previous {
		return withdrawFirstInstallTree(sys, cfg, cause)
	}
	return revertInstallRoot(ctx, sys, cfg, m, previous, cause, true, swappedBack)
}

// withdrawFirstInstallTree is the first-install refusal beside a marker that
// still reads on (markerRemoval.stillOn). There is no previous tree to swap
// back, and the new one must not stay at the install root: k3sm.app's root
// steps run the installed CLI there as root, and with the marker on they skip
// its signature check. So it renames the new tree from the install root to the
// staging path, which the next install removes (prepareStagingDir), and
// refuses if anything is already there. Nothing was wired or restarted on it.
func withdrawFirstInstallTree(sys System, cfg Config, cause error) error {
	live, staging := filepath.Clean(cfg.InstallDir), cfg.swapDir()
	// One way only: a swap would put whatever occupies the staging path at
	// the install root, so a staging path that exists is refused instead.
	if err := sys.MoveInstallRootAside(live, staging); err != nil {
		return fmt.Errorf("%w; first install: moving the new tree from the install root %s to %s failed too (%v), so it is still there beside the developer-mode marker %s, which still reads on; remove it with `sudo rm -rf -- %s` before k3sm.app runs anything as root", cause, live, staging, err, DeveloperModeMarkerPath, shellQuote(live))
	}
	cfg.Logger.Warn("moved the new tree out of the install root: the developer-mode marker still reads on", "install-root", live, "moved-to", staging)
	return fmt.Errorf("%w; first install: the new tree was moved from the install root %s to %s (the next install removes it), and nothing was wired or started", cause, live, staging)
}
