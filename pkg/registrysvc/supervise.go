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

package registrysvc

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

// Keeping a child running.
//
// A child that exits while the server runs is started again, on the listener the
// server holds and with the serve config it already wrote. The credentials are
// not minted again: the push gates and the credential file's readers hold the
// ones of this start, and a new set would refuse every write they forward. While
// no child serves, Serving is false and the gates forward nothing.

const (
	// restartDelayMin and restartDelayMax bound the wait before a restart, which
	// doubles from one attempt to the next.
	restartDelayMin = time.Second
	restartDelayMax = 30 * time.Second
	// restartReset is how long a child must have served for the next wait to
	// start from restartDelayMin again.
	restartReset = time.Minute
)

// reasonRestarting is the state record's reason while a child is restarted.
const reasonRestarting = "restarting"

// childProcess is a started child.
type childProcess struct {
	pid int
	// exited closes when the child has exited and been reaped.
	exited <-chan struct{}
	// signal signals the child's process group.
	signal func(syscall.Signal)
}

// gone reports whether the child has exited.
func (c *childProcess) gone() bool {
	select {
	case <-c.exited:
		return true
	default:
		return false
	}
}

// launchChild is the production Service.launch: it starts cmd, and the single
// goroutine that reaps it, which ends exactly when the child does.
func launchChild(cmd *exec.Cmd) (*childProcess, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait() // how it ended is in its log
		close(exited)
	}()
	return &childProcess{pid: pid, exited: exited, signal: func(sig syscall.Signal) {
		_ = syscall.Kill(-pid, sig) // a group already gone is what the signal was for
	}}, nil
}

// Serving reports whether a child is up and has answered its readiness probe.
// The push gates ask it before they forward a request.
func (s *Service) Serving() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serving
}

func (s *Service) setServing(v bool) {
	s.mu.Lock()
	s.serving = v
	s.mu.Unlock()
}

// startSupervisor watches c, the child Start brought up, until Shutdown. It does
// not take Start's context: a server that is stopping still has its teardown to
// run against a registry that serves, and Shutdown ends the watch.
func (s *Service) startSupervisor(ctx context.Context, c *childProcess) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	s.mu.Lock()
	s.stopSupervisor, s.supervised = cancel, done
	s.mu.Unlock()
	go func() {
		defer close(done)
		s.supervise(ctx, c)
	}()
}

// supervise restarts the child each time it exits, until ctx ends or the binary
// it would run is not the one the server started from.
func (s *Service) supervise(ctx context.Context, c *childProcess) {
	delay := restartDelayMin
	for {
		began := time.Now()
		select {
		case <-ctx.Done():
			return
		case <-c.exited:
		}
		s.setServing(false)
		s.discard(c)
		if ctx.Err() != nil {
			return
		}
		served := time.Since(began)
		if served >= restartReset {
			delay = restartDelayMin
		}
		s.cfg.Logger.Warn("the ingest registry child exited; restarting it",
			"pid", c.pid, "served", served, "delay", delay, "log", s.logTail())
		s.recordTransition(StateDisabled, reasonRestarting)
		for c = nil; c == nil; {
			if !pause(ctx, delay) {
				return
			}
			delay = min(2*delay, restartDelayMax)
			next, err := s.bringUp(ctx)
			switch {
			case err == nil:
				c = next
			case ctx.Err() != nil:
				return
			case errors.Is(err, ErrExecutableMoved):
				s.cfg.Logger.Error("the ingest registry stays down until the server restarts", "err", err)
				s.recordTransition(StateDisabled, err.Error())
				return
			default:
				s.cfg.Logger.Warn("the ingest registry did not come back; retrying", "delay", delay, "err", err)
			}
		}
		s.setServing(true)
		s.recordTransition(StateServing, "")
		s.cfg.Logger.Info("the ingest registry serves again", "addr", s.Addr(), "pid", c.pid)
	}
}

// pause waits d and reports whether ctx still runs.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}
