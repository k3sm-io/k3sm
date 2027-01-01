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
	"slices"
	"strings"
	"testing"
	"time"

	"k3sm.io/k3sm/pkg/executor"
)

// fakeStayAwake is the StayAwake of these tests. It records the hold in the
// fake system's call log, so its order against the launchd calls is visible.
type fakeStayAwake struct {
	t *testing.T
	f *fakeSystem
	// refuse makes PreventSleep fail.
	refuse error
	// daemonAfter is how many HoldsPreventSleep answers are false before the
	// daemon holds the Mac awake itself; negative means it never does.
	daemonAfter int

	taken, released int
}

func (a *fakeStayAwake) PreventSleep(string) (func() error, error) {
	if a.refuse != nil {
		return nil, a.refuse
	}
	a.taken++
	a.f.calls = append(a.f.calls, "Hold")
	return func() error {
		a.released++
		a.f.calls = append(a.f.calls, "Release")
		return nil
	}, nil
}

func (a *fakeStayAwake) HoldsPreventSleep(pid int) (bool, error) {
	a.mustBeHeld("waiting for the daemon's own hold")
	if want := a.f.loaded[ServerLabel]; pid != want {
		a.t.Errorf("asked whether pid %d holds the Mac awake, want the new daemon's %d", pid, want)
	}
	if a.daemonAfter == 0 {
		return true, nil
	}
	a.daemonAfter--
	return false, nil
}

func (a *fakeStayAwake) mustBeHeld(when string) {
	a.t.Helper()
	if a.taken != 1 || a.released != 0 {
		a.t.Errorf("%s: holds taken %d, released %d; want the one hold still held", when, a.taken, a.released)
	}
}

// pollClock is a clock each tick moves by exactly the wait it was asked for, so a
// test can count the polls a budget allows.
func pollClock() agentJoinClock {
	at := time.Unix(1_700_000_000, 0)
	return agentJoinClock{
		now: func() time.Time { return at },
		tick: func(ctx context.Context, d time.Duration) error {
			at = at.Add(d)
			return ctx.Err()
		},
	}
}

// TestRestartHoldsTheMacAwakeAcrossTheGap is the gate for a restart on a Mac
// with its lid closed: the node daemon's own assertion ends with its process,
// so the restart holds one from before the first stop, through the start and
// the health wait, and releases it exactly once however it ends.
func TestRestartHoldsTheMacAwakeAcrossTheGap(t *testing.T) {
	errDown := errors.New("connection refused")
	trippedAt := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		name string
		// apiAfter is how many API checks fail before one succeeds; negative
		// means none ever does.
		apiAfter    int
		apiErr      error
		daemonAfter int
		seed        func(t *testing.T, f *fakeSystem, cfg Config)
		wantErr     error
		wantInErr   []string
		wantAsks    int
		// stopFails marks the case whose server is never started again.
		stopFails bool
	}{
		{name: "success", apiAfter: 2, apiErr: errDown, daemonAfter: 2, wantAsks: 3},
		{name: "the daemon never takes its own hold", daemonAfter: -1, wantAsks: 1},
		{
			name: "the API server never becomes healthy", apiAfter: -1, apiErr: errDown,
			wantErr:   ErrAPINotServing,
			wantInErr: []string{ServerLabel, errDown.Error(), apiServingBudget.running.String(), ServerLogPath()},
			wantAsks:  int(apiServingBudget.running/apiServingBudget.poll) + 1,
		},
		{
			name: "the API server cannot be asked", apiAfter: -1, apiErr: ErrNodeIdentity,
			wantErr: ErrNodeIdentity, wantInErr: []string{"the daemons are running"}, wantAsks: 1,
		},
		{
			name: "the server is parked",
			seed: func(t *testing.T, f *fakeSystem, cfg Config) {
				seedCrashRecord(t, f, cfg.withDefaults(), executor.CrashRecord{
					Crashes:   []executor.Crash{{At: trippedAt, Origin: executor.CrashOriginBringUp, Component: "kine"}},
					TrippedAt: &trippedAt,
				})
			},
			wantErr: ErrServerParked, wantInErr: []string{"Clear it and restart again"},
		},
		{
			name: "the stop fails",
			seed: func(_ *testing.T, f *fakeSystem, _ Config) {
				f.purge.bootoutErrs = map[string]error{ServerLabel: errDown}
			},
			wantErr: errDown, wantInErr: []string{"bootout", ServerLabel}, stopFails: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg, logs := stoppableNode(t)
			awake := &fakeStayAwake{t: t, f: f, daemonAfter: tc.daemonAfter}
			cfg.StayAwake = awake
			cfg.clock = pollClock()
			asks := 0
			cfg.APIServing = func(context.Context) error {
				awake.mustBeHeld("waiting for the API server")
				asks++
				if tc.apiAfter < 0 || asks <= tc.apiAfter {
					return tc.apiErr
				}
				return nil
			}
			if tc.seed != nil {
				tc.seed(t, f, cfg)
			}
			logs.Reset()

			err := Restart(context.Background(), f, cfg, ActorUser, "test")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Restart = %v, want %v", err, tc.wantErr)
			}
			for _, want := range tc.wantInErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
			if asks != tc.wantAsks {
				t.Errorf("asked the API server %d times, want %d", asks, tc.wantAsks)
			}

			if awake.taken != 1 || awake.released != 1 {
				t.Errorf("holds taken %d, released %d; want exactly one of each", awake.taken, awake.released)
			}
			firstStop := slices.IndexFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "Bootout:") })
			if hold := idx(f.calls, "Hold"); hold < 0 || hold > firstStop {
				t.Errorf("the hold was not taken before the first stop: %q", f.calls)
			}
			last := "Bootstrap:" + ServerLabel
			if tc.stopFails {
				last = "Bootout:" + ServerLabel
			}
			if at := lastCall(f, last); at < 0 || at > idx(f.calls, "Release") {
				t.Errorf("the hold was released before %s: %q", last, f.calls)
			}
			for _, text := range []string{logs.String(), errText(err)} {
				if strings.Contains(text, "install") {
					t.Errorf("a restart speaks of installing:\n%s", text)
				}
			}
		})
	}
}

// errText is err's text, or "" for nil.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestRestartFailsWhenTheAPIStaysDown pins that a live pid is not a restarted
// server: with both daemons running and the API server never healthy, the
// restart fails and says so, with no stay-awake seam involved.
func TestRestartFailsWhenTheAPIStaysDown(t *testing.T) {
	f, cfg, _ := stoppableNode(t)
	cfg.clock = pollClock()
	cfg.APIServing = func(context.Context) error { return errors.New("readyz: 500") }
	err := Restart(context.Background(), f, cfg, ActorUser, "test")
	if !errors.Is(err, ErrAPINotServing) {
		t.Fatalf("Restart = %v, want ErrAPINotServing", err)
	}
	if pid := f.loaded[ServerLabel]; pid == 0 {
		t.Error("the server has no pid, so this did not test a running daemon with a dead API")
	}
}

// TestRestartGoesOnWithoutAHold pins that the hold is best effort: a Mac that
// refuses the assertion still restarts, with a warning.
func TestRestartGoesOnWithoutAHold(t *testing.T) {
	f, cfg, logs := stoppableNode(t)
	cfg.clock = pollClock()
	awake := &fakeStayAwake{t: t, f: f, refuse: errors.New("IOReturn 0xe00002bc")}
	cfg.StayAwake = awake
	if err := Restart(context.Background(), f, cfg, ActorUser, "test"); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if awake.released != 0 {
		t.Errorf("released %d holds that were never taken", awake.released)
	}
	if !strings.Contains(logs.String(), "could not hold this Mac awake") {
		t.Errorf("no warning about the refused hold:\n%s", logs.String())
	}
}

// TestInstallHoldsTheMacAwakeOverARunningNode covers the upgrade, which stops
// the running daemons long before it starts the new ones. A first install stops
// nothing and holds nothing.
func TestInstallHoldsTheMacAwakeOverARunningNode(t *testing.T) {
	t.Run("an upgrade", func(t *testing.T) {
		f, cfg, _ := stoppableNode(t)
		awake := &fakeStayAwake{t: t, f: f, daemonAfter: 1}
		cfg.StayAwake = awake
		cfg.clock = pollClock()
		if err := Install(context.Background(), f, cfg); err != nil {
			t.Fatalf("Install: %v", err)
		}
		if awake.taken != 1 || awake.released != 1 {
			t.Errorf("holds taken %d, released %d; want exactly one of each", awake.taken, awake.released)
		}
		before(t, f.calls, "Hold", "Bootout:"+ServerLabel, "Bootstrap:"+ServerLabel, "Release")
	})
	t.Run("a first install", func(t *testing.T) {
		shrinkRestartBudgets(t)
		f := newFakeSystem(t)
		awake := &fakeStayAwake{t: t, f: f}
		cfg := installCfg(t)
		cfg.StayAwake = awake
		if err := Install(context.Background(), f, cfg); err != nil {
			t.Fatalf("Install: %v", err)
		}
		if awake.taken != 0 {
			t.Errorf("a first install took %d holds, want none", awake.taken)
		}
	})
}

// TestKeepAwakeAcross covers a restart sequenced outside this package: held
// while it runs, released once whether it succeeds or fails.
func TestKeepAwakeAcross(t *testing.T) {
	for _, want := range []error{nil, errors.New("not serving")} {
		t.Run("restart returns "+errText(want), func(t *testing.T) {
			f := reinstallFake(t)
			awake := &fakeStayAwake{t: t, f: f}
			err := KeepAwakeAcross(context.Background(), f, Config{StayAwake: awake, clock: pollClock()}, ServerLabel, func() error {
				awake.mustBeHeld("during the restart")
				return want
			})
			if !errors.Is(err, want) {
				t.Errorf("KeepAwakeAcross = %v, want %v", err, want)
			}
			if awake.taken != 1 || awake.released != 1 {
				t.Errorf("holds taken %d, released %d; want exactly one of each", awake.taken, awake.released)
			}
		})
	}
}
