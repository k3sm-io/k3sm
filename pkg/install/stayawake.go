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
	"slices"
	"time"

	"k3sm.io/k3sm/internal/termsafe"
	"k3sm.io/k3sm/pkg/executor"
)

// Staying awake across a stop and start.
//
// The node daemon holds the Mac awake with a power assertion that ends with its
// process. A command that stops the daemon and starts it again therefore opens
// a gap, and a Mac on AC power with the lid closed can sleep in it at once: the
// new daemon then runs only in brief dark wakes, and the node stays down until
// the Mac wakes. So the command holds an assertion of its own from before the
// stop until the new daemon holds one. A command that fails while the daemon is
// still coming up waits for that too, within a bound, because a node in trouble
// is the one that needs it. It lets go at once only when there is nothing to
// wait for: the daemon is parked or stopped, or the stop itself failed.

// StayAwake is the power seam of a command that stops and starts the node
// daemon (provider.SleepBlocker in production).
type StayAwake interface {
	// PreventSleep takes a system-sleep assertion named name and returns the
	// function that releases it.
	PreventSleep(name string) (release func() error, err error)
	// HoldsPreventSleep reports whether process pid holds such an assertion.
	HoldsPreventSleep(pid int) (bool, error)
	// OnBattery reports whether this Mac runs on its battery, where macOS
	// ignores the assertion.
	OnBattery() bool
}

// stayAwakeName is the assertion's name, as `pmset -g assertions` lists it.
const stayAwakeName = "k3sm: the node daemon is being restarted on this Mac"

const (
	// APIServingBound is how long a restart waits for the API server to answer,
	// as long as a certificate rotation waits for the same control plane.
	APIServingBound = executor.DefaultRotateHealthTimeout
	apiServingPoll  = executor.DefaultRotateHealthPoll
	// handOverBound is how long a command waits for the new daemon's own
	// assertion when it has not seen the API server answer: the daemon may have
	// its whole bring-up ahead of it.
	handOverBound = executor.DefaultRotateHealthTimeout
	// handOverAfterAPIBound is the same wait once this Mac's API server has
	// answered, when only the node is left to start.
	handOverAfterAPIBound = 60 * time.Second
	handOverPoll          = time.Second
)

var (
	// ErrRestartUnverified is a Restart that did bring the daemons back up, and
	// then did not see the API server answer. A caller with evidence of its own
	// can go on to read it.
	ErrRestartUnverified = errors.New("the daemons were restarted, but the API server is not confirmed healthy")
	// ErrAPINotServing is a restarted server whose API server did not answer
	// within APIServingBound and which has recorded a failure since.
	ErrAPINotServing = errors.New("the API server did not come back")
	// ErrServerStillStarting is a restarted server whose API server did not
	// answer within APIServingBound, with no failure recorded: it needs time, not
	// another restart.
	ErrServerStillStarting = errors.New("the k3sm server is still starting")
)

// StillStartingMarker is the fixed token `k3sm restart` writes to stderr, beside
// the human sentence, when it exits 1 on ErrServerStillStarting. A caller matches
// this token, never the sentence.
const StillStartingMarker = "k3sm: server is still starting"

// stopFailure marks an error as the failure to stop a daemon, without changing
// its text.
type stopFailure struct{ error }

func (e stopFailure) Unwrap() error { return e.error }

// isStopFailure reports whether err says a daemon could not be stopped.
func isStopFailure(err error) bool {
	var f stopFailure
	return errors.As(err, &f)
}

// awakeHold is one command's stay-awake hold. drop is nil when nothing is held:
// no seam, a refused assertion, or already released.
type awakeHold struct {
	cfg  Config
	drop func() error
}

// holdAwake takes the hold. It is best effort: a Mac that refuses the assertion
// still gets its restart, with a warning, and so does one on battery, where the
// assertion has no effect.
func holdAwake(cfg Config) *awakeHold {
	h := &awakeHold{cfg: cfg}
	if cfg.StayAwake == nil {
		return h
	}
	drop, err := cfg.StayAwake.PreventSleep(stayAwakeName)
	if err != nil {
		cfg.Logger.Warn("could not hold this Mac awake while the node daemon is down; it may sleep before the daemon is back", "err", err)
		return h
	}
	h.drop = drop
	if cfg.StayAwake.OnBattery() {
		cfg.Logger.Warn("this Mac is on battery power, where macOS ignores a stay-awake hold: with the lid closed it may sleep before the node daemon is back")
	}
	return h
}

// holdAwakeOverRunning is holdAwake for an install, which stops a daemon only
// when one of labels is loaded; a first install holds nothing.
func holdAwakeOverRunning(sys System, cfg Config, labels []string) *awakeHold {
	if cfg.StayAwake == nil || !slices.ContainsFunc(labels, func(l string) bool { return loaded(sys, l) }) {
		return &awakeHold{cfg: cfg}
	}
	return holdAwake(cfg)
}

// release drops the hold, once.
func (h *awakeHold) release() {
	if h.drop == nil {
		return
	}
	drop := h.drop
	h.drop = nil
	if err := drop(); err != nil {
		h.cfg.Logger.Warn("could not release the stay-awake hold; it ends with this process", "err", err)
	}
}

// handOver waits, for at most bound, until the daemon behind label holds an
// assertion itself, so the release that follows leaves no gap: the daemon takes
// its own only once its node runs, which is later than its API server answering.
// A daemon that is parked or that launchd no longer has loaded will not take
// one, so it ends the wait at once. Running out of time is a warning, never a
// failure. It does nothing when there is no hold to hand over.
func (h *awakeHold) handOver(ctx context.Context, sys System, label string, bound time.Duration) {
	if h.drop == nil {
		return
	}
	clk := h.cfg.clock
	deadline := clk.now().Add(bound)
	for waiting := false; ; waiting = true {
		pid, err := sys.LaunchctlServicePID(label)
		if err != nil || daemonParked(sys, h.cfg, label) {
			return
		}
		if pid != 0 {
			var held bool
			if held, err = h.cfg.StayAwake.HoldsPreventSleep(pid); held {
				return
			}
		}
		if !waiting {
			h.cfg.Logger.Info("waiting for the node daemon to take its own stay-awake hold before this command lets go of its hold", "label", label, "bound", bound)
		}
		if !clk.now().Before(deadline) {
			h.cfg.Logger.Warn("the node daemon has not taken its own stay-awake hold yet; this Mac may sleep before the node is ready", "label", label, "waited", bound, "err", err)
			return
		}
		if err := clk.tick(ctx, handOverPoll); err != nil {
			h.cfg.Logger.Warn("stopped waiting for the node daemon to take its own stay-awake hold", "label", label, "err", err)
			return
		}
	}
}

// KeepAwakeAcross runs restart, which stops and starts the server daemon behind
// label and returns nil once its API server answers, under a stay-awake hold
// (cfg.StayAwake). It is for a restart this package does not sequence itself. A
// restart that fails hands the hold over too when it did replace the process.
func KeepAwakeAcross(ctx context.Context, sys System, cfg Config, label string, restart func() error) error {
	cfg = cfg.withDefaults()
	hold := holdAwake(cfg)
	defer hold.release()
	prior, priorErr := sys.LaunchctlServicePID(label)
	if err := restart(); err != nil {
		if pid, perr := sys.LaunchctlServicePID(label); priorErr == nil && perr == nil && pid != prior {
			hold.handOver(ctx, sys, label, handOverBound)
		}
		return err
	}
	hold.handOver(ctx, sys, label, handOverAfterAPIBound)
	return nil
}

// awaitAPIServing is the half of a server restart's verification a pid cannot
// answer: it asks cfg.APIServing until the API server answers, for at most
// APIServingBound. A parked daemon ends the wait at once, since it will not come
// up. An ErrNodeIdentity ends it too, but as a warning: it is about a local file
// the restart does not need, so the daemons' own verification stands. since is
// the server's bootstrap fence (bringUpWindow). answered is true only when the
// API server answered.
func awaitAPIServing(ctx context.Context, sys System, cfg Config, m []artifact, since time.Time) (answered bool, err error) {
	cfg.Logger.Info("waiting for the API server to answer", "bound", APIServingBound)
	clk := cfg.clock
	deadline := clk.now().Add(APIServingBound)
	for {
		err := cfg.APIServing(ctx)
		if err == nil {
			cfg.Logger.Info("the API server answers")
			return true, nil
		}
		if errors.Is(err, ErrNodeIdentity) {
			warnAPINotAsked(cfg, err)
			return false, nil
		}
		parked := daemonParked(sys, cfg, ServerLabel)
		if parked || !clk.now().Before(deadline) {
			recorded := recordedFailure(sys, cfg, m, since)
			switch {
			case parked && recorded != nil:
				return false, recorded
			case recorded != nil:
				return false, fmt.Errorf("%w within %s: %s is running, but its API server is not healthy (last answer: %w); %w",
					ErrAPINotServing, APIServingBound, ServerLabel, err, recorded)
			}
			return false, fmt.Errorf("%w: its API server is not ready after %s (last answer: %w), and no failure has been recorded since the restart; do not restart it again, check `k3sm status` and the last lines of %s",
				ErrServerStillStarting, APIServingBound, err, ServerLogPath())
		}
		if err := clk.tick(ctx, apiServingPoll); err != nil {
			return false, fmt.Errorf("stopped waiting for the API server to answer: %w", err)
		}
	}
}

// warnAPINotAsked says a restart checks only the daemons, and why. err carries
// the remedy.
func warnAPINotAsked(cfg Config, err error) {
	cfg.Logger.Warn("the API server could not be asked whether it is healthy, so this restart checks only the daemons", "err", err)
}

// daemonParked reports whether the crash-loop record of the node daemon behind
// label is tripped, so the daemon is resident and will not come up. A record
// that is absent or cannot be judged is not evidence of that.
func daemonParked(sys System, cfg Config, label string) bool {
	role, dir := "server", cfg.serverWorkDir()
	if label == AgentLabel {
		role, dir = "agent", cfg.agentWorkDir()
	}
	rec, ok := judgeableCrashRecord(sys, role, executor.CrashLoopPath(dir))
	return ok && rec.Tripped()
}

// judgeableCrashRecord reads a crash-loop record, and is false for one that is
// absent, refused, unreadable or malformed.
func judgeableCrashRecord(sys System, role, path string) (executor.CrashRecord, bool) {
	raw, ok, err := readCrashRecordFile(sys, role, path)
	if err != nil || !ok {
		return executor.CrashRecord{}, false
	}
	rec, err := executor.ParseCrashRecord(raw)
	return rec, err == nil
}

// recordedFailure is what the server's crash-loop record says against it since
// its restart: verifyServerNotParked's verdict, or any other failure dated at or
// after since (a slow bring-up, a component that died), which that verdict
// leaves to launchd. Nil means nothing is recorded.
func recordedFailure(sys System, cfg Config, m []artifact, since time.Time) error {
	if err := verifyServerNotParked(sys, cfg, m, since); err != nil {
		return err
	}
	path := executor.CrashLoopPath(cfg.serverWorkDir())
	rec, ok := judgeableCrashRecord(sys, "server", path)
	if !ok {
		return nil
	}
	n := 0
	for _, c := range rec.Crashes {
		if !c.At.Before(since) {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	last, _ := rec.Last()
	return fmt.Errorf("the server recorded %d failures since this restart began (last: %s at %s); the reason is in the last lines of %s, and the record is %s",
		n, termsafe.Component(last.Component), last.At.Format(time.RFC3339), ServerLogPath(), path)
}
