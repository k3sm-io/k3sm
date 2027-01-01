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
// is the one that needs it; it says what went wrong before it waits
// (Config.Verdict). A daemon that is parked, or that launchd does not have
// loaded, leaves nothing to wait for.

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

// StayAwakeOptions is the part of Config that carries a command across its stop
// and start of the node daemon. It is embedded in Config, so its fields read as
// Config's own.
type StayAwakeOptions struct {
	// StayAwake holds this Mac awake while a command stops the node daemon and
	// starts it again (stayawake.go). Nil holds nothing.
	StayAwake StayAwake
	// APIServing makes one bounded attempt to ask this server's own API server
	// whether it is ready. Restart on a server makes one before the stop and
	// then retries it until it succeeds or APIServingBound runs out. An error
	// wrapping ErrNodeIdentity means this Mac holds nothing it can check the API
	// server with; Restart then warns and checks only the daemons. One that also
	// wraps ErrForeignCA counts only after the restart. Nil skips the check.
	APIServing func(ctx context.Context) error
	// Verdict is given the error a command is about to return, when it first waits
	// for the new daemon's own stay-awake hold, so its caller can show it at once.
	// The command may still succeed (a server that came up late). Nil shows
	// nothing beyond the log.
	Verdict func(err error)
	// clock is the time the waits in stayawake.go read and block on; a test
	// steps its own. withDefaults fills in the wall clock.
	clock agentJoinClock
	// verb is the lifecycle verb that is bringing the daemons up ("start" or
	// "restart"), so what it prints names it. Empty is an install.
	verb string
}

// orWall is c, or the wall clock when c is not set.
func (c agentJoinClock) orWall() agentJoinClock {
	if c.now == nil {
		return wallClock()
	}
	return c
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
	// handOverReadErrors is how many launchd reads in a row must fail before the
	// wait ends. launchd reports a label it does not have loaded as an error too,
	// so one error may be a brief failure and several mean there is no daemon.
	handOverReadErrors = 3
)

var (
	// ErrRestartUnverified is a Restart that did bring the daemons back up, and
	// then did not see the API server answer. A caller with evidence of its own
	// can go on to read it. A daemon that parked is ErrServerParked alone.
	ErrRestartUnverified = errors.New("the daemons were restarted, but the API server is not confirmed healthy")
	// ErrAPINotServing is a restarted server whose API server did not answer and
	// which has recorded a failure since the restart.
	ErrAPINotServing = errors.New("the API server did not come back")
	// ErrServerStillStarting is a restarted server whose API server did not
	// answer within APIServingBound, with no failure recorded: it needs time, not
	// another restart.
	ErrServerStillStarting = errors.New("the k3sm server is still starting")
	// ErrForeignCA goes with ErrNodeIdentity when Config.APIServing reached an API
	// server whose certificate this Mac's CA copy does not verify. Unlike a copy
	// that is missing or unusable, that says nothing certain before a restart: the
	// server issues its serving certificate again at every start.
	ErrForeignCA = errors.New("the API server's certificate does not chain to this Mac's copy of the cluster CA")
)

// StillStartingMarker is the fixed token `k3sm restart` writes to stderr, beside
// the human sentence, when it exits 1 on ErrServerStillStarting. It is printed
// before the hand-over wait already, and the server may still answer after that,
// so it counts only together with exit 1. A caller matches this token, never the
// sentence.
const StillStartingMarker = "k3sm: server is still starting"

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
// when one of labels is loaded; a first install holds nothing. The install takes
// it before the first thing that can stop a running daemon (the data-root
// migration, or the stop before the state tree is re-owned), so an upgrade keeps
// this Mac awake until the new daemon does.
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
// It reports whether the daemon did. A parked daemon ends the wait at once, and
// one that launchd does not have loaded after handOverReadErrors reads. Every
// other end is a warning, never a failure. It does nothing when there is no hold
// to hand over.
//
// verdict is the failure the command will return, or nil. It is logged and given
// to cfg.Verdict before the wait, not after it.
func (h *awakeHold) handOver(ctx context.Context, sys System, label string, bound time.Duration, verdict error) bool {
	if h.drop == nil {
		return false
	}
	clk := h.cfg.clock
	deadline := clk.now().Add(bound)
	readErrors := 0
	for waiting := false; ; waiting = true {
		if daemonParked(sys, h.cfg, label) {
			h.cfg.Logger.Info("not waiting for the node daemon to take its own stay-awake hold: it is parked", "label", label)
			return false
		}
		pid, err := sys.LaunchctlServicePID(label)
		if err != nil {
			readErrors++
		} else {
			readErrors = 0
		}
		if readErrors >= handOverReadErrors {
			h.cfg.Logger.Warn("stopped waiting for the node daemon to take its own stay-awake hold: launchd does not report it as loaded", "label", label, "reads", readErrors, "err", err)
			return false
		}
		if pid != 0 {
			var held bool
			if held, err = h.cfg.StayAwake.HoldsPreventSleep(pid); held {
				return true
			}
		}
		if !waiting {
			if verdict != nil {
				h.cfg.Logger.Warn("the daemons are not confirmed healthy; this command ends once the node daemon takes its own stay-awake hold, or the wait for that runs out", "err", verdict)
				if h.cfg.Verdict != nil {
					h.cfg.Verdict(verdict)
				}
			}
			h.cfg.Logger.Info("waiting for the node daemon to take its own stay-awake hold before this command lets go of its hold", "label", label, "bound", bound)
		}
		if !clk.now().Before(deadline) {
			h.cfg.Logger.Warn("the node daemon has not taken its own stay-awake hold yet; this Mac may sleep before the node is ready", "label", label, "waited", bound, "err", err)
			return false
		}
		if err := clk.tick(ctx, handOverPoll); err != nil {
			h.cfg.Logger.Warn("stopped waiting for the node daemon to take its own stay-awake hold", "label", label, "err", err)
			return false
		}
	}
}

// endInstall ends an install's hold, once; a second call does nothing. restarted
// says that the install, or its rollback, took over restarting the daemons: from
// then on a failed install too leaves one that may still be coming up, so the
// hold is handed over first, unless the node stays stopped. verdict is the
// install's failure, or nil.
func (h *awakeHold) endInstall(ctx context.Context, sys System, cfg Config, restarted bool, verdict error) {
	if restarted && !cfg.stayStopped {
		h.handOver(ctx, sys, daemonLabel(cfg.Role), handOverBound, verdict)
	}
	h.release()
}

// KeepAwakeAcross runs restart, which stops and starts the server daemon behind
// label and returns nil once its API server answers, under a stay-awake hold
// (cfg.StayAwake). It is for a restart this package does not sequence itself. A
// restart that fails hands the hold over too, unless the process is still the
// one from before it.
func KeepAwakeAcross(ctx context.Context, sys System, cfg Config, label string, restart func() error) error {
	cfg = cfg.withDefaults()
	hold := holdAwake(cfg)
	defer hold.release()
	prior, priorErr := sys.LaunchctlServicePID(label)
	if err := restart(); err != nil {
		if pid, perr := sys.LaunchctlServicePID(label); priorErr != nil || perr != nil || pid != prior {
			hold.handOver(ctx, sys, label, handOverBound, err)
		}
		return err
	}
	hold.handOver(ctx, sys, label, handOverAfterAPIBound, nil)
	return nil
}

// awaitAPIServing is the half of a server restart's verification a pid cannot
// answer: it asks cfg.APIServing until the API server answers, for at most
// APIServingBound. A parked daemon ends the wait at once, since it will not come
// up. An ErrNodeIdentity ends it too, but as a warning: it is about a local file
// the restart does not need, so the daemons' own verification stands. Every error
// but a parked server wraps ErrRestartUnverified. since is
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
		if daemonParked(sys, cfg, ServerLabel) || !clk.now().Before(deadline) {
			if recorded := recordedFailure(sys, cfg, m, since); recorded != nil {
				return false, recorded
			}
			return false, fmt.Errorf("%w: %w: its API server is not ready after %s (last answer: %w), and no failure has been recorded since the restart; do not restart it again, check `k3sm status` and the last lines of %s",
				ErrRestartUnverified, ErrServerStillStarting, APIServingBound, err, ServerLogPath())
		}
		if err := clk.tick(ctx, apiServingPoll); err != nil {
			return false, fmt.Errorf("%w: stopped waiting for the API server to answer: %w", ErrRestartUnverified, err)
		}
	}
}

// settleStillStarting settles an ErrServerStillStarting verdict once the
// hand-over wait, which can be as long again, is over. When the daemon took its
// own hold (handedOver) its node runs, so the API server is asked once more, and
// an answer makes the restart a success. A failure recorded meanwhile replaces
// the verdict, so nobody is told to wait for a server that failed.
func settleStillStarting(ctx context.Context, sys System, cfg Config, m []artifact, since time.Time, handedOver bool, verdict error) error {
	if handedOver {
		err := cfg.APIServing(ctx)
		if err == nil {
			cfg.Logger.Info("the server came up late: its API server answers now, and the restart succeeded")
			return nil
		}
		if errors.Is(err, ErrNodeIdentity) {
			warnAPINotAsked(cfg, err)
			verdict = nil
		}
	}
	if recorded := recordedFailure(sys, cfg, m, since); recorded != nil {
		return recorded
	}
	return verdict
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
// its restart, as the error the restart returns: ErrServerParked alone for a
// parked server; otherwise an ErrAPINotServing that wraps ErrRestartUnverified,
// for verifyServerNotParked's verdict or any other failure dated at or after
// since (a slow bring-up, a component that died), which that verdict leaves to
// launchd. Nil means nothing is recorded.
func recordedFailure(sys System, cfg Config, m []artifact, since time.Time) error {
	notServing := func(why error) error {
		return fmt.Errorf("%w: %w: %s is running, but its API server is not healthy; %w", ErrRestartUnverified, ErrAPINotServing, ServerLabel, why)
	}
	switch err := verifyServerNotParked(sys, cfg, m, since); {
	case errors.Is(err, ErrServerParked):
		return err
	case err != nil:
		return notServing(err)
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
	return notServing(fmt.Errorf("the server recorded %d failures since this restart began (last: %s at %s); the reason is in the last lines of %s, and the record is %s",
		n, termsafe.Component(last.Component), last.At.Format(time.RFC3339), ServerLogPath(), path))
}
