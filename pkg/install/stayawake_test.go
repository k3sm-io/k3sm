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
	"strings"
	"testing"
	"time"

	"k3sm.io/k3sm/pkg/executor"
)

// fakeStayAwake is the StayAwake of these tests. It records the hold, and every
// answer about the daemon's own hold, in the fake system's call log, so their
// order against the launchd calls is visible.
type fakeStayAwake struct {
	t *testing.T
	f *fakeSystem
	// label is the node daemon the hand-over must ask about; empty means the
	// server.
	label string
	// refuse makes PreventSleep fail.
	refuse error
	// daemonAfter is how many HoldsPreventSleep answers are false before the
	// daemon holds the Mac awake itself; negative means it never does.
	daemonAfter int
	battery     bool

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
	label := a.label
	if label == "" {
		label = ServerLabel
	}
	if want := a.f.loaded[label]; pid != want {
		a.t.Errorf("asked whether pid %d holds the Mac awake, want the new daemon's %d", pid, want)
	}
	held := a.daemonAfter == 0
	if a.daemonAfter > 0 {
		a.daemonAfter--
	}
	a.f.calls = append(a.f.calls, fmt.Sprintf("DaemonHolds:%t", held))
	return held, nil
}

func (a *fakeStayAwake) OnBattery() bool { return a.battery }

func (a *fakeStayAwake) mustBeHeld(when string) {
	a.t.Helper()
	if a.taken != 1 || a.released != 0 {
		a.t.Errorf("%s: holds taken %d, released %d; want the one hold still held", when, a.taken, a.released)
	}
}

// handOver is how a command's hold must end.
type handOver struct {
	// no and yes are how often the daemon's own hold was polled and answered
	// false, and true. Both zero means the hold was released at once.
	no, yes int
}

// timedOut is the hand-over to a daemon that never takes its own hold.
func timedOut(bound time.Duration) handOver {
	return handOver{no: int(bound/handOverPoll) + 1}
}

// check fails unless the one hold was released exactly once, after every poll the
// hand-over owes.
func (a *fakeStayAwake) check(want handOver) {
	a.t.Helper()
	if a.taken != 1 || a.released != 1 {
		a.t.Fatalf("holds taken %d, released %d; want exactly one of each", a.taken, a.released)
	}
	got := handOver{no: countCalls(a.f, "DaemonHolds:false"), yes: countCalls(a.f, "DaemonHolds:true")}
	if got != want {
		a.t.Errorf("the daemon's own hold was polled %+v, want %+v", got, want)
	}
	release := idx(a.f.calls, "Release")
	for _, poll := range []string{"DaemonHolds:false", "DaemonHolds:true"} {
		if at := lastCall(a.f, poll); at > release {
			a.t.Errorf("released before the last %s: %q", poll, a.f.calls)
		}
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
// the health wait, until the new daemon reports its own or a bound runs out.
// Only a daemon that will not come up, or never stopped, ends it at once.
func TestRestartHoldsTheMacAwakeAcrossTheGap(t *testing.T) {
	errDown := errors.New("connection refused")
	pinned := time.Unix(1_700_000_000, 0) // stoppableNode's clock
	parked := executor.CrashRecord{
		Crashes:   []executor.Crash{{At: pinned, Origin: executor.CrashOriginBringUp, Component: "kine"}},
		TrippedAt: &pinned,
	}
	failing := executor.CrashRecord{Crashes: parked.Crashes}
	slow := executor.CrashRecord{Crashes: []executor.Crash{{At: pinned, Origin: executor.CrashOriginBringUpSlow, Component: "apiserver"}}}
	old := executor.CrashRecord{Crashes: []executor.Crash{{At: pinned.Add(-time.Hour), Origin: executor.CrashOriginBringUp, Component: "kine"}}}
	// Every API check of a wait that runs out, and the one before the stop.
	allAsks := 1 + int(APIServingBound/apiServingPoll) + 1
	for _, tc := range []struct {
		name string
		// api answers the ask-th API check, counted from 1; the first is before
		// the stop. Nil always succeeds.
		api         func(ask int) error
		daemonAfter int
		before      *executor.CrashRecord // the crash record there before the restart
		during      *executor.CrashRecord // the one that appears at the third API check
		stopErr     error
		wantErr     []error
		notErr      []error
		wantInErr   []string
		wantLog     string
		wantAsks    int
		want        handOver
	}{
		{
			name: "success", daemonAfter: 2, wantAsks: 4, want: handOver{no: 2, yes: 1},
			api: func(ask int) error {
				if ask <= 3 {
					return errDown
				}
				return nil
			},
		},
		{
			name: "the daemon never takes its own hold", daemonAfter: -1, wantAsks: 2,
			wantLog: "has not taken its own stay-awake hold yet", want: timedOut(handOverAfterAPIBound),
		},
		{
			name: "the API server is still starting", daemonAfter: 3, before: &old,
			api:       func(int) error { return errDown },
			wantErr:   []error{ErrServerStillStarting, ErrRestartUnverified},
			notErr:    []error{ErrAPINotServing},
			wantInErr: []string{"no failure has been recorded", "do not restart it again", "k3sm status", errDown.Error(), APIServingBound.String(), ServerLogPath()},
			wantAsks:  allAsks, want: handOver{no: 3, yes: 1},
		},
		{
			name: "still starting, and the daemon never takes its own hold", daemonAfter: -1,
			api:     func(int) error { return errDown },
			wantErr: []error{ErrServerStillStarting}, wantAsks: allAsks, want: timedOut(handOverBound),
		},
		{
			name: "a bring-up failure is recorded during the wait", during: &failing,
			api:       func(int) error { return errDown },
			wantErr:   []error{ErrAPINotServing, ErrServerNotComingUp, ErrRestartUnverified},
			notErr:    []error{ErrServerStillStarting},
			wantInErr: []string{"not healthy", "kine"},
			wantAsks:  allAsks, want: handOver{yes: 1},
		},
		{
			name: "a slow bring-up is recorded during the wait", during: &slow,
			api:       func(int) error { return errDown },
			wantErr:   []error{ErrAPINotServing, ErrRestartUnverified},
			notErr:    []error{ErrServerStillStarting},
			wantInErr: []string{"apiserver"},
			wantAsks:  allAsks, want: handOver{yes: 1},
		},
		{
			name: "the server parks during the wait", during: &parked,
			api:     func(int) error { return errDown },
			wantErr: []error{ErrServerParked, ErrRestartUnverified}, notErr: []error{ErrServerStillStarting},
			wantInErr: []string{"Clear it and restart again"}, wantAsks: 3,
		},
		{
			name: "the API server cannot be asked, known before the stop",
			api:  func(int) error { return ErrNodeIdentity }, wantAsks: 1,
			wantLog: "checks only the daemons", want: handOver{yes: 1},
		},
		{
			name: "the API server cannot be asked, known at its first answer",
			api: func(ask int) error {
				if ask == 1 {
					return errDown
				}
				return ErrNodeIdentity
			},
			wantAsks: 2, wantLog: "checks only the daemons", want: handOver{yes: 1},
		},
		{
			name: "the server is parked", before: &parked, wantAsks: 1,
			wantErr: []error{ErrServerParked}, notErr: []error{ErrRestartUnverified},
			wantInErr: []string{"Clear it and restart again"},
		},
		{
			name: "the stop fails", stopErr: errDown, wantAsks: 1,
			wantErr: []error{errDown}, notErr: []error{ErrRestartUnverified},
			wantInErr: []string{"bootout", ServerLabel},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg, logs := stoppableNode(t)
			awake := &fakeStayAwake{t: t, f: f, daemonAfter: tc.daemonAfter}
			cfg.StayAwake = awake
			cfg.clock = pollClock()
			if tc.before != nil {
				seedCrashRecord(t, f, cfg.withDefaults(), *tc.before)
			}
			if tc.stopErr != nil {
				f.purge.bootoutErrs = map[string]error{ServerLabel: tc.stopErr}
			}
			asks := 0
			cfg.APIServing = func(context.Context) error {
				awake.mustBeHeld("asking the API server")
				asks++
				if asks == 1 && idx(f.calls, "Bootout:"+ServerLabel) >= 0 {
					t.Error("the API server was first asked after the stop")
				}
				if asks == 3 && tc.during != nil {
					seedCrashRecord(t, f, cfg.withDefaults(), *tc.during)
				}
				if tc.api == nil {
					return nil
				}
				return tc.api(asks)
			}
			logs.Reset()

			err := Restart(context.Background(), f, cfg, ActorUser, "test")
			if len(tc.wantErr) == 0 && err != nil {
				t.Fatalf("Restart = %v, want success", err)
			}
			for _, want := range tc.wantErr {
				if !errors.Is(err, want) {
					t.Errorf("Restart = %v, want it to wrap %q", err, want)
				}
			}
			for _, not := range tc.notErr {
				if errors.Is(err, not) {
					t.Errorf("Restart = %v, which must not wrap %q", err, not)
				}
			}
			for _, want := range tc.wantInErr {
				if !strings.Contains(errText(err), want) {
					t.Errorf("error %q does not name %q", errText(err), want)
				}
			}
			if !strings.Contains(logs.String(), tc.wantLog) {
				t.Errorf("the log lacks %q:\n%s", tc.wantLog, logs)
			}
			if asks != tc.wantAsks {
				t.Errorf("asked the API server %d times, want %d", asks, tc.wantAsks)
			}

			awake.check(tc.want)
			firstStop := slices.IndexFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "Bootout:") })
			if hold := idx(f.calls, "Hold"); hold < 0 || hold > firstStop {
				t.Errorf("the hold was not taken before the first stop: %q", f.calls)
			}
			last := "Bootstrap:" + ServerLabel
			if tc.stopErr != nil {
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

// TestRestartWarnsOnBattery pins that a restart never claims a protection macOS
// does not give: on battery it says, once, that the Mac may still sleep.
func TestRestartWarnsOnBattery(t *testing.T) {
	for _, battery := range []bool{false, true} {
		t.Run(fmt.Sprintf("battery %t", battery), func(t *testing.T) {
			f, cfg, logs := stoppableNode(t)
			awake := &fakeStayAwake{t: t, f: f, battery: battery, daemonAfter: 1}
			cfg.StayAwake = awake
			cfg.clock = pollClock()
			logs.Reset()
			if err := Restart(context.Background(), f, cfg, ActorUser, "test"); err != nil {
				t.Fatalf("Restart: %v", err)
			}
			want := 0
			if battery {
				want = 1
			}
			if got := strings.Count(logs.String(), "on battery power"); got != want {
				t.Errorf("%d battery warnings, want %d:\n%s", got, want, logs)
			}
			if strings.Contains(logs.String(), "keeping this Mac awake") {
				t.Errorf("the log claims the Mac is kept awake:\n%s", logs)
			}
			awake.check(handOver{no: 1, yes: 1})
		})
	}
}

// TestRestartOnAWorker pins the worker half: the hand-over asks about the agent
// daemon, under the longer bound, and no API server is asked.
func TestRestartOnAWorker(t *testing.T) {
	for _, tc := range []struct {
		name        string
		daemonAfter int
		want        handOver
	}{
		{"the daemon takes its own hold", 2, handOver{no: 2, yes: 1}},
		{"the daemon never does", -1, timedOut(handOverBound)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shrinkRestartBudgets(t)
			f := newFakeSystem(t)
			seedJoinedAgent(t, f)
			cfg := agentCfg(t)
			if err := Install(context.Background(), f, cfg); err != nil {
				t.Fatalf("Install: %v", err)
			}
			f.calls = nil
			awake := &fakeStayAwake{t: t, f: f, label: AgentLabel, daemonAfter: tc.daemonAfter}
			cfg.StayAwake = awake
			cfg.clock = pollClock()
			cfg.APIServing = func(context.Context) error {
				t.Error("a worker's restart asked an API server")
				return nil
			}
			if err := Restart(context.Background(), f, cfg, ActorUser, "test"); err != nil {
				t.Fatalf("Restart: %v", err)
			}
			awake.check(tc.want)
			before(t, f.calls, "Hold", "Bootout:"+AgentLabel, "Bootstrap:"+AgentLabel, "Release")
		})
	}
}

// TestStartHoldsTheMacAwake covers `k3sm start`: held until the daemon takes its
// own hold, also when the start fails with the daemon up.
func TestStartHoldsTheMacAwake(t *testing.T) {
	for _, tc := range []struct {
		name    string
		role    Role
		markErr error
		bootErr error
		never   bool
		wantErr error
		want    handOver
	}{
		{name: "a server", role: RoleServer, want: handOver{yes: 1}},
		{name: "a server whose node never comes up", role: RoleServer, never: true, want: timedOut(handOverAfterAPIBound)},
		{name: "a worker whose node never comes up", role: RoleAgent, never: true, want: timedOut(handOverBound)},
		{
			name: "a server left cordoned", role: RoleServer, markErr: ErrNodeIdentity, never: true,
			wantErr: ErrNodeIdentity, want: timedOut(handOverBound),
		},
		{name: "a server launchd will not load", role: RoleServer, bootErr: errRefused, wantErr: errRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg, _ := stoppedNodeOfRole(t, tc.role)
			label := daemonLabel(tc.role)
			awake := &fakeStayAwake{t: t, f: f, label: label}
			if tc.never {
				awake.daemonAfter = -1
			}
			cfg.StayAwake = awake
			cfg.clock = pollClock()
			cfg.MarkNode = func(context.Context, bool, string, string) error { return tc.markErr }
			if tc.bootErr != nil {
				f.putBootstrapAlways(label, tc.bootErr)
			}
			if err := Start(context.Background(), f, cfg, ActorUser, "test"); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Start = %v, want %v", err, tc.wantErr)
			}
			awake.check(tc.want)
			before(t, f.calls, "Hold", "Bootstrap:"+label, "Release")
		})
	}
}

// errRefused is a launchd refusal that no retry clears.
var errRefused = errors.New("Bootstrap failed: 125: Domain does not support specified action")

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
	for _, tc := range []struct {
		name        string
		daemonAfter int
		want        handOver
	}{
		{"an upgrade", 1, handOver{no: 1, yes: 1}},
		{"an upgrade whose daemon never takes its own hold", -1, timedOut(handOverBound)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg, _ := stoppableNode(t)
			awake := &fakeStayAwake{t: t, f: f, daemonAfter: tc.daemonAfter}
			cfg.StayAwake = awake
			cfg.clock = pollClock()
			if err := Install(context.Background(), f, cfg); err != nil {
				t.Fatalf("Install: %v", err)
			}
			awake.check(tc.want)
			before(t, f.calls, "Hold", "Bootout:"+ServerLabel, "Bootstrap:"+ServerLabel, "Release")
		})
	}
	t.Run("a failed upgrade that rolls back", func(t *testing.T) {
		shrinkRestartBudgets(t)
		cfg := stageCfg(t)
		f := newFakeSystem(t)
		if err := Install(context.Background(), f, cfg); err != nil {
			t.Fatalf("first Install: %v", err)
		}
		f.calls = nil
		// One refusal: the new tree's netd does not load, the rollback's does.
		f.putBootstrapErrs(NetdLabel, errRefused)
		awake := &fakeStayAwake{t: t, f: f, daemonAfter: 2}
		cfg.StayAwake = awake
		cfg.clock = pollClock()
		err := Install(context.Background(), f, cfg)
		if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "restarted the daemons on it") {
			t.Fatalf("Install = %v, want the refusal and a completed rollback", err)
		}
		awake.check(handOver{no: 2, yes: 1})
		if at := lastCall(f, "Bootstrap:"+ServerLabel); at < 0 || at > idx(f.calls, "DaemonHolds:false") {
			t.Errorf("the hand-over did not follow the rollback's restart: %q", f.calls)
		}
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
// while it runs and until the new daemon takes its own hold, unless the restart
// failed without replacing the process.
func TestKeepAwakeAcross(t *testing.T) {
	errFailed := errors.New("not serving")
	for _, tc := range []struct {
		name        string
		err         error
		replaced    bool
		daemonAfter int
		want        handOver
	}{
		{"success", nil, true, 2, handOver{no: 2, yes: 1}},
		{"success, no hold of the daemon's own", nil, true, -1, timedOut(handOverAfterAPIBound)},
		{"a failure with the new daemon up", errFailed, true, -1, timedOut(handOverBound)},
		{"a failure that restarted nothing", errFailed, false, -1, handOver{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := reinstallFake(t)
			awake := &fakeStayAwake{t: t, f: f, daemonAfter: tc.daemonAfter}
			err := KeepAwakeAcross(context.Background(), f, Config{StayAwake: awake, clock: pollClock()}, ServerLabel, func() error {
				awake.mustBeHeld("during the restart")
				if tc.replaced {
					f.loaded[ServerLabel] += 1000
				}
				return tc.err
			})
			if !errors.Is(err, tc.err) {
				t.Errorf("KeepAwakeAcross = %v, want %v", err, tc.err)
			}
			awake.check(tc.want)
		})
	}
}

// TestStillStartingMarkerIsStable pins the stderr token callers match.
func TestStillStartingMarkerIsStable(t *testing.T) {
	if StillStartingMarker != "k3sm: server is still starting" {
		t.Errorf("StillStartingMarker = %q; callers match the exact token", StillStartingMarker)
	}
}
