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
	"slices"
	"time"

	"k3sm.io/k3sm/pkg/executor"
)

// ErrUserStopped is returned by Restart on a node the user stopped, when
// --start was not given.
var ErrUserStopped = errors.New("this node was stopped by the user")

// userStopState is a stop marker as Install read it: the content, or the
// error that made it unreadable (an unreadable marker still means stopped).
// flush is the lo0 flush scope the start precondition of an install with
// Start uses, read from the installed netd plist when the marker is read:
// step 3b rewrites that plist, and the aliases on lo0 are the range the old
// one recorded, not the one this install renders.
type userStopState struct {
	marker StopMarker
	err    error
	flush  flushPrefixes
}

// startPrecondition makes the host safe for a fresh netd after a stop: any
// daemon an interrupted stop left loaded is booted out (so nothing re-adds
// what the flush removes), an interrupted stop's workloads are torn down, and
// the host network flush is re-run over fp. What it cannot remove is logged;
// it never refuses the start.
func startPrecondition(ctx context.Context, sys System, cfg Config, d installedDaemons, m StopMarker, merr error, fp flushPrefixes) {
	for _, label := range slices.Concat(d.node, []string{NetdLabel}) {
		if label == NetdLabel && !d.netd {
			continue
		}
		if !loaded(sys, label) {
			continue
		}
		if err := sys.LaunchctlBootout(label); err != nil {
			cfg.Logger.Warn("could not boot out a daemon an interrupted stop left loaded", "label", label, "err", err)
			continue
		}
		if err := awaitUnloaded(ctx, sys, label, restartBudgetFor(label)); err != nil {
			cfg.Logger.Warn("a daemon an interrupted stop left loaded did not unload", "label", label, "err", err)
		}
	}
	var left []LeftoverItem
	if merr != nil || m.Phase != StopPhaseStopped {
		left = teardownWorkloads(ctx, sys, cfg)
	}
	hostLeft, _ := flushHostNetwork(sys, cfg, fp, interconnectNodeIndex(sys))
	for _, item := range append(left, hostLeft...) {
		cfg.Logger.Warn("start: the pre-start teardown left state behind; starting anyway", "what", item.Kind, "err", item.Err)
	}
}

// Start is `k3sm start`: on a stopped node it re-runs the stop's host flush
// (and, after an interrupted stop, its workload teardown) as a precondition,
// enables and bootstraps netd and then the node daemon through the restart
// sequence (await unloaded, retrying bootstrap, await running, netd answering
// before the node daemon goes), removes the stop marker only once they are
// up, and uncordons the node, retrying until the apiserver answers within
// uncordonBudget (ErrNodeStillCordoned, and the uncordon-pending marker, when
// it does not). A node with no stop marker and every daemon running is
// already started: Start restarts nothing. With the uncordon-pending marker
// it re-runs the full uncordon (the repair); without it, one best-effort
// attempt, which changes nothing on a node no stop annotated. Either way, a
// successful start opens the menu bar app hidden (Config.AppLauncher).
func Start(ctx context.Context, sys System, cfg Config, actor, reason string) error {
	cfg = cfg.withDefaults()
	actor, reason, err := lifecycleIdentity(actor, reason)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	d, err := readInstalledDaemons(sys, cfg)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	cfg.Role = d.role
	marker, present, merr := readStopMarker(sys, cfg)
	if !present && !slices.ContainsFunc(d.labels(), func(l string) bool {
		pid, err := sys.LaunchctlServicePID(l)
		return err != nil || pid == 0
	}) {
		// A start whose uncordon ran out of budget left the running node
		// cordoned and recorded it; re-running the start is the repair, with
		// the full budget. Otherwise one bounded, best-effort attempt: on a
		// node no stop annotated it changes nothing, and an apiserver that is
		// down must not turn a harmless re-run into a failure.
		if uncordonPendingPresent(sys, cfg) {
			if err := uncordonAfterStart(ctx, sys, cfg, actor, reason, false); err != nil {
				return fmt.Errorf("start: %w", err)
			}
		} else {
			markNode(ctx, cfg, false, actor, reason)
		}
		msg := "k3sm start: already running, nothing to do"
		if wait := serverBringUpWait(sys, cfg, d); wait != "" {
			msg += "; " + wait
			_, _ = fmt.Fprintln(cfg.Out, msg)
		}
		lifecycleLog(ctx, sys, cfg, slog.LevelInfo, msg, "actor", actor, "reason", reason, "result", "already-running")
		launchApp(ctx, cfg, "start")
		return nil
	}
	lifecycleLog(ctx, sys, cfg, slog.LevelInfo, "k3sm start: starting", "actor", actor, "reason", reason)
	if present {
		if merr != nil {
			cfg.Logger.Warn("the stop marker is unreadable; treating the node as stopped part-way", "err", merr)
		}
		startPrecondition(ctx, sys, cfg, d, marker, merr, recordedFlushPrefixes(sys, cfg))
		// The explicit override past the marker: the marker itself stays until
		// the daemons are up, so a start that fails leaves the node reported
		// as stopped, which is what it is.
		cfg.Start = true
	}
	if _, err := restartDaemons(ctx, sys, cfg, d.manifest(cfg)); err != nil {
		lifecycleLog(ctx, sys, cfg, slog.LevelError, "k3sm start: failed", "actor", actor, "reason", reason, "result", "failed", "err", err)
		return fmt.Errorf("start: %w (the stop marker is kept, so the node still reads as stopped; re-run `sudo k3sm start`)", err)
	}
	if present {
		if err := sys.RemoveStopMarker(cfg.StopMarker); err != nil {
			lifecycleLog(ctx, sys, cfg, slog.LevelError, "k3sm start: failed", "actor", actor, "reason", reason, "result", "failed", "err", err)
			return fmt.Errorf("start: the daemons are running but the stop marker %s could not be removed (re-run `sudo k3sm start`): %w", cfg.StopMarker, err)
		}
	}
	if err := uncordonAfterStart(ctx, sys, cfg, actor, reason, true); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	lifecycleLog(ctx, sys, cfg, slog.LevelInfo, "k3sm start: started", "actor", actor, "reason", reason, "result", "started")
	launchApp(ctx, cfg, "start")
	return nil
}

// maxCrashRecordFile bounds the read of the server's crash record, a file the
// service user can replace, in a command that runs as root. The daemon prunes
// the record to its window, where the thresholds hold it to some two dozen
// entries of about 4 KiB each; this leaves room for JSON escaping on top.
const maxCrashRecordFile = 256 << 10

// serverBringUpWait is what an already-running start adds about a server
// that is holding off its next bring-up after slow ones: the attempt that is
// next and when it is due, read from the server's crash record. It is empty
// on an agent-only node, on a parked server, with no back-off pending, and when
// the record is absent, unreadable, oversize, malformed or holds a streak no
// waiting server has: the record is bookkeeping, and a start that has nothing
// to do must not fail over it. It only reads the record.
func serverBringUpWait(sys System, cfg Config, d installedDaemons) string {
	if !slices.Contains(d.node, ServerLabel) {
		return ""
	}
	// The record lives in the service user's work dir and this runs as root,
	// so it is read with the bounded no-follow regular-file read: a symlink, any
	// non-regular file or an oversize one is refused, and a refusal reads as no
	// record. The owner is not judged: the service user is the rightful one.
	path := executor.CrashLoopPath(cfg.serverWorkDir())
	raw, _, err := sys.ReadOwnedRegularFile(path, maxCrashRecordFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ""
	case err != nil:
		cfg.Logger.Debug("could not read the server's crash-loop record", "path", path, "err", err)
		return ""
	}
	rec, err := executor.ParseCrashRecord(raw)
	if err != nil {
		cfg.Logger.Debug("the server's crash-loop record is unreadable; treating it as empty", "path", path, "err", err)
		return ""
	}
	// The daemon trips the breaker on the lap that reaches the limit, so a
	// waiting server's streak is always below it; anything else is not a record
	// the daemon wrote.
	if rec.SlowStreak < 1 || rec.SlowStreak >= executor.BringUpSlowStreakLimit {
		return ""
	}
	// A tripped breaker is parked, not waiting, whatever back-off the record
	// still holds: no further attempt follows it.
	wait, until := rec.BringUpBackoff(sys.Now())
	if rec.Tripped() || wait <= 0 {
		return ""
	}
	return fmt.Sprintf("the server is waiting to retry a slow start (attempt %d of %d at %s)",
		rec.SlowStreak+1, executor.BringUpSlowStreakLimit, until.Format(time.RFC3339))
}

// uncordonAfterStart undoes what a stop did to the Node (awaitMarkNode within
// uncordonBudget), for Start and for install --start. Success removes the
// uncordon-pending marker. Running out of budget writes it, so a later
// `k3sm start` on the running node repairs the cordon. A failure is one Error
// line naming the last error's class, and is returned: the daemons are up,
// but a node left cordoned is not started. restarted says this command has just
// restarted the daemons: on a control plane that gives a 401 uncordonRestartGrace,
// and a worker's restart restarted no apiserver, so its 401 stays definitive.
func uncordonAfterStart(ctx context.Context, sys System, cfg Config, actor, reason string, restarted bool) error {
	var authGrace time.Duration
	if restarted && cfg.Role != RoleAgent {
		authGrace = uncordonRestartGrace
	}
	err := awaitMarkNode(ctx, cfg, false, actor, reason, uncordonBudget, authGrace)
	if err == nil {
		if cerr := clearUncordonPending(sys, cfg); cerr != nil {
			cfg.Logger.Warn("the node is uncordoned, but the uncordon-pending marker stays; the next start retries an uncordon that is already done", "err", cerr)
		}
		return nil
	}
	if errors.Is(err, ErrNodeStillCordoned) {
		if werr := writeUncordonPending(sys, cfg, actor, time.Now()); werr != nil {
			err = errors.Join(err, werr)
		}
	}
	class, _ := markNodeErrorClass(err)
	lifecycleLog(ctx, sys, cfg, slog.LevelError, "k3sm start: the node is still cordoned", "actor", actor, "reason", reason, "result", "still-cordoned", "class", class, "err", err)
	return err
}

// uncordonInstalledNode is the uncordon of an install --start over a stopped
// node, after the install has kept its new tree and written the kubeconfig. The
// daemons are verified up, and a cordon is what `k3sm start` repairs, so a failure
// discards nothing: the node keeps the new release, the uncordon-pending marker
// makes that start insist on the repair whatever the failure's class, and the
// install reports ErrNodeStillCordoned, which exits non-zero as a start does
// because a script must not take the node as schedulable.
func uncordonInstalledNode(ctx context.Context, sys System, cfg Config) error {
	if cfg.userStop == nil || cfg.stayStopped {
		return nil
	}
	err := uncordonAfterStart(ctx, sys, cfg, ActorUser, "k3sm install --start", true)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrNodeStillCordoned) {
		// Out of budget wrote the marker already. A class that was not retried,
		// a rejected credential say, did not.
		if werr := writeUncordonPending(sys, cfg, ActorUser, time.Now()); werr != nil {
			err = errors.Join(err, werr)
		}
		err = fmt.Errorf("%w: %w", ErrNodeStillCordoned, err)
	}
	cfg.Logger.Warn("k3sm installed, but the node is still cordoned; run `sudo k3sm start` to uncordon it", "install-dir", cfg.InstallDir, "uncordon-pending", cfg.UncordonPendingMarker)
	return fmt.Errorf("install: --start: the new release is installed and running, nothing was rolled back: %w", err)
}

// Restart is `k3sm restart`: the daemons are restarted through the restart
// sequence and pods keep running (a node daemon restart re-attaches to them).
// On a node the user stopped it refuses with ErrUserStopped, unless cfg.Start,
// in which case it is Start. With cfg.Start it also opens the app
// (Config.AppLauncher) once the daemons are back; a plain restart does not.
func Restart(ctx context.Context, sys System, cfg Config, actor, reason string) error {
	cfg = cfg.withDefaults()
	marker, present, merr := readStopMarker(sys, cfg)
	if present {
		if cfg.Start {
			return Start(ctx, sys, cfg, actor, reason)
		}
		if merr != nil {
			return fmt.Errorf("restart: %w (%v); run `sudo k3sm start`, or `sudo k3sm restart --start`", ErrUserStopped, merr)
		}
		return fmt.Errorf("restart: %w (%s, %q, at %s; marker %s); run `sudo k3sm start`, or `sudo k3sm restart --start`",
			ErrUserStopped, marker.Actor, marker.Reason, marker.At.UTC().Format(time.RFC3339), marker.Phase)
	}
	d, err := readInstalledDaemons(sys, cfg)
	if err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	cfg.Role = d.role
	if _, err := restartDaemons(ctx, sys, cfg, d.manifest(cfg)); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	// Only `restart --start` asks for the app: a plain restart is a repair,
	// not a start, and opens nothing.
	if cfg.Start {
		launchApp(ctx, cfg, "restart")
	}
	return nil
}

// clearUserStop is uninstall's half of the lifecycle: when a stop marker is
// present, each daemon label in m is enabled (clearing the disable a stop
// left in launchd's override database) and then the marker is removed. With
// no marker it does nothing. A failed enable keeps the marker, so a re-run of
// uninstall retries.
func clearUserStop(sys System, cfg Config, m []artifact) error {
	if _, present, _ := readStopMarker(sys, cfg); !present {
		return nil
	}
	var errs error
	for _, a := range m {
		if a.kind != kindDaemon || a.oneshot {
			continue
		}
		if err := sys.LaunchctlEnable(a.label); err != nil {
			errs = errors.Join(errs, fmt.Errorf("clear the stop's disable of %s (run: sudo launchctl enable system/%s): %w", a.label, a.label, err))
		}
	}
	if errs != nil {
		return errs
	}
	if err := sys.RemoveStopMarker(cfg.StopMarker); err != nil {
		return fmt.Errorf("remove the stop marker %s: %w", cfg.StopMarker, err)
	}
	cfg.Logger.Info("cleared the user stop: labels enabled, stop marker removed", "marker", cfg.StopMarker)
	return nil
}

// manifest returns the long-running daemons as the artifacts restartDaemons
// walks, netd first.
func (d installedDaemons) manifest(cfg Config) []artifact {
	var m []artifact
	for _, l := range d.labels() {
		m = append(m, artifact{kind: kindDaemon, label: l, path: cfg.plistPath(l), disp: dispRemove})
	}
	return m
}

// UncordonBound is the longest a start retries the uncordon for.
func UncordonBound() time.Duration { return uncordonBudget.running }

// StartTimeBound is the longest a server start can take: booting out what an
// interrupted stop left loaded, that stop's workload teardown, then the
// restart sequence for netd (await unloaded, retrying bootstrap, await
// running, then answering) and for the node daemon, and the uncordon's whole
// retry window (uncordonBudget, which bounds every attempt inside it).
func StartTimeBound() time.Duration {
	precondition := serverRestartBudget.unload + netdRestartBudget.unload + podGroupStopGrace + vmHelperStopBound + vmHostKillWait
	netd := 2*netdRestartBudget.unload + 2*netdRestartBudget.running
	node := 2*serverRestartBudget.unload + serverRestartBudget.running
	return precondition + netd + node + uncordonBudget.running
}

// LifecycleMargin is the slack the overall deadline of a stop or start adds
// to its computed bound, for the launchctl and file calls no budget counts.
const LifecycleMargin = 30 * time.Second

// StartCutoff is when `k3sm start` is cut off: StartTimeBound plus
// LifecycleMargin. `k3sm start --print-time-bound` prints it, so a caller
// waiting on a start uses the deadline the start itself enforces.
func StartCutoff() time.Duration { return StartTimeBound() + LifecycleMargin }
