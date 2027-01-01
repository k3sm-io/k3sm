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

	"k3sm.io/k3sm/pkg/executor"
)

// Staying awake across a stop and start.
//
// The node daemon holds the Mac awake with a power assertion that ends with its
// process. A command that stops the daemon and starts it again therefore opens
// a gap, and a Mac with the lid closed sleeps in it at once: the new daemon then
// runs only in brief dark wakes, and the node stays down until the Mac wakes. So
// the command holds an assertion of its own from before the stop until the new
// daemon holds one, or until the command gives up.

// StayAwake is the power seam of a command that stops and starts the node
// daemon (provider.SleepBlocker in production).
type StayAwake interface {
	// PreventSleep takes a system-sleep assertion named name and returns the
	// function that releases it.
	PreventSleep(name string) (release func() error, err error)
	// HoldsPreventSleep reports whether process pid holds such an assertion.
	HoldsPreventSleep(pid int) (bool, error)
}

// stayAwakeName is the assertion's name, as `pmset -g assertions` lists it.
const stayAwakeName = "k3sm: the node daemon is being restarted on this Mac"

// The two waits that follow a restart. Each is as long as a certificate
// rotation waits for the same control plane to come back. They are vars only
// for the reason restartBudget's are.
var (
	// apiServingBudget bounds a restart's wait for the API server to answer.
	apiServingBudget = restartBudget{running: executor.DefaultRotateHealthTimeout, poll: executor.DefaultRotateHealthPoll}
	// handOverBudget bounds the wait for the new daemon's own assertion.
	handOverBudget = restartBudget{running: executor.DefaultRotateHealthTimeout, poll: time.Second}
)

// ErrAPINotServing is a restart whose daemons run but whose API server did not
// answer within apiServingBudget.
var ErrAPINotServing = errors.New("the API server did not come back")

// awakeHold is one command's stay-awake hold. drop is nil when nothing is held:
// no seam, a refused assertion, or already released.
type awakeHold struct {
	cfg  Config
	drop func() error
}

// holdAwake takes the hold. It is best effort: a Mac that refuses the assertion
// still gets its restart, with a warning.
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

// handOver waits until the daemon behind label holds this Mac awake itself, so
// the release that follows leaves no gap: the daemon takes its assertion only
// once its node runs, which is later than its API server answering. The daemon
// is already up, so running out of time is a warning, not a failure. It does
// nothing when there is no hold to hand over.
func (h *awakeHold) handOver(ctx context.Context, sys System, label string) {
	if h.drop == nil {
		return
	}
	clk := h.cfg.clock
	deadline := clk.now().Add(handOverBudget.running)
	for waiting := false; ; waiting = true {
		pid, err := sys.LaunchctlServicePID(label)
		if err == nil && pid != 0 {
			var held bool
			if held, err = h.cfg.StayAwake.HoldsPreventSleep(pid); held {
				return
			}
		}
		if !waiting {
			h.cfg.Logger.Info("keeping this Mac awake until the node daemon does so itself", "label", label)
		}
		if !clk.now().Before(deadline) {
			h.cfg.Logger.Warn("the node daemon is not holding this Mac awake yet; the Mac may sleep before the node is ready", "label", label, "waited", handOverBudget.running, "err", err)
			return
		}
		if err := clk.tick(ctx, handOverBudget.poll); err != nil {
			h.cfg.Logger.Warn("stopped waiting for the node daemon to hold this Mac awake", "label", label, "err", err)
			return
		}
	}
}

// KeepAwakeAcross runs restart, which stops and starts the daemon behind label
// and returns once it is healthy, under a stay-awake hold (cfg.StayAwake). It
// is for a restart this package does not sequence itself.
func KeepAwakeAcross(ctx context.Context, sys System, cfg Config, label string, restart func() error) error {
	cfg = cfg.withDefaults()
	hold := holdAwake(cfg)
	defer hold.release()
	if err := restart(); err != nil {
		return err
	}
	hold.handOver(ctx, sys, label)
	return nil
}

// awaitAPIServing is the half of a server restart's verification a pid cannot
// answer: it asks cfg.APIServing until the API server answers, for at most
// apiServingBudget. A parked daemon ends the wait at once, since it will not
// come up; so does ErrNodeIdentity, since asking again cannot fix a local file.
// since is the server's bootstrap fence (bringUpWindow).
func awaitAPIServing(ctx context.Context, sys System, cfg Config, m []artifact, since time.Time) error {
	if cfg.APIServing == nil {
		return nil
	}
	cfg.Logger.Info("waiting for the API server to answer", "bound", apiServingBudget.running)
	clk := cfg.clock
	deadline := clk.now().Add(apiServingBudget.running)
	for {
		err := cfg.APIServing(ctx)
		if err == nil {
			cfg.Logger.Info("the API server answers")
			return nil
		}
		if errors.Is(err, ErrNodeIdentity) {
			return fmt.Errorf("the daemons are running, but this command could not ask the API server whether it is healthy: %w", err)
		}
		bringUp := verifyServerNotParked(sys, cfg, m, since)
		if errors.Is(bringUp, ErrServerParked) {
			return bringUp
		}
		if !clk.now().Before(deadline) {
			err = fmt.Errorf("%w within %s: %s is running, but its API server is not healthy (last answer: %w); the reason is in the last lines of %s",
				ErrAPINotServing, apiServingBudget.running, ServerLabel, err, ServerLogPath())
			if bringUp != nil {
				err = fmt.Errorf("%w; %w", err, bringUp)
			}
			return err
		}
		if err := clk.tick(ctx, apiServingBudget.poll); err != nil {
			return fmt.Errorf("stopped waiting for the API server to answer: %w", err)
		}
	}
}
