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
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// childRig stands in for the port, the processes and the readiness probe of a
// Service, and records what the service did with them.
type childRig struct {
	mu sync.Mutex
	// events is every bind, reserve, launch, signal and close, in order.
	events   []string
	launches int
	// inherited is how many descriptors the last child was handed.
	inherited int
	exited    chan struct{} // the running child's; nil while none runs
	bindErr   error
	// reserveErr fails every IPv6 reservation, launchErr every launch.
	reserveErr, launchErr error
	// unready keeps a started child from answering its probe.
	unready bool
}

// install points s at the rig.
func (r *childRig) install(s *Service) {
	s.bind = func(addr string) (heldListener, error) {
		r.note("bind " + addr)
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.bindErr != nil {
			return nil, r.bindErr
		}
		return rigListener{r}, nil
	}
	s.reserve = func(port int) (io.Closer, error) {
		r.note("reserve " + netip.AddrPortFrom(netip.IPv6Loopback(), uint16(port)).String())
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.reserveErr != nil {
			return nil, r.reserveErr
		}
		return rigReservation{r}, nil
	}
	s.launch = r.launch
	s.ready = func(context.Context, string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.exited == nil || r.unready {
			return errors.New("nothing answers")
		}
		return nil
	}
}

func (r *childRig) note(e string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *childRig) launch(cmd *exec.Cmd) (*childProcess, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, "launch")
	if r.launchErr != nil {
		return nil, r.launchErr
	}
	r.launches++
	r.inherited = len(cmd.ExtraFiles)
	exited := make(chan struct{})
	r.exited = exited
	return &childProcess{pid: 40000 + r.launches, exited: exited, signal: func(sig syscall.Signal) {
		r.note("signal " + sig.String())
		r.exit()
	}}, nil
}

// exit ends the running child, if one runs.
func (r *childRig) exit() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.exited != nil {
		close(r.exited)
		r.exited = nil
	}
}

func (r *childRig) launched() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.launches
}

func (r *childRig) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

// count is how many events are e.
func (r *childRig) count(e string) int {
	n := 0
	for _, got := range r.seen() {
		if got == e {
			n++
		}
	}
	return n
}

type rigListener struct{ r *childRig }

func (l rigListener) File() (*os.File, error) { return os.Open(os.DevNull) }
func (l rigListener) Close() error            { l.r.note("close listener"); return nil }

type rigReservation struct{ r *childRig }

func (c rigReservation) Close() error { c.r.note("close reservation"); return nil }

// rigService is a service on port 6450 over a fresh rig.
func rigService(t *testing.T, work string) (*Service, *childRig) {
	t.Helper()
	s, err := New(Config{
		WorkDir: work, Port: 6450, Logger: quietLogger(),
		Executable: func() (string, error) { return "/Library/k3sm/k3sm", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	s.geteuid = func() int { return 501 } // never root, which Start refuses
	r := &childRig{}
	r.install(s)
	return s, r
}

// readFile is the content of path.
func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRegistryChildIsRestartedAndItsPortIsNotTrusted is the contract of a
// registry child that exits while the server runs. The server starts it again,
// after 1 second and then twice as long each time up to 30, with the credentials
// and the config of this start. It binds the port once and does not let it go.
// While no child serves, the push gate forwards nothing, and the state record
// says so without losing what the gate and the cluster-facing side wrote.
func TestRegistryChildIsRestartedAndItsPortIsNotTrusted(t *testing.T) {
	work := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		s, rig := rigService(t, work)
		if err := s.Start(t.Context()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = s.Shutdown(t.Context()) }()
		if want := []string{"bind 127.0.0.1:6450", "reserve [::1]:6450", "reserve [::1]:6451", "launch"}; !slices.Equal(rig.seen(), want) {
			t.Fatalf("Start did %q, want %q", rig.seen(), want)
		}
		if rig.inherited != 1 {
			t.Errorf("the child was handed %d descriptors, want the listener alone", rig.inherited)
		}
		notAfter := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := RecordGatePort(work, 6451); err != nil {
			t.Fatal(err)
		}
		if err := UpdateClusterFacing(work, ClusterFacing{Service: FlatAuthority(), CertNotAfter: notAfter}); err != nil {
			t.Fatal(err)
		}
		config, push, gateCredential := readFile(t, ServeConfigPath(work)), readFile(t, CredentialPath(work)), s.GateCredential()

		f := newGateFixture(t)
		f.gate.available = s.Serving
		write := func() int {
			req := httptest.NewRequest(http.MethodPost, "/v2/team/app/blobs/uploads/", nil)
			req.Header.Set("Authorization", basic(tokTeam))
			rec := httptest.NewRecorder()
			f.gate.ServeHTTP(rec, req)
			return rec.Code
		}
		check := func(up bool) {
			t.Helper()
			if s.Serving() != up {
				t.Errorf("Serving = %v, want %v", s.Serving(), up)
			}
			state, reason := StateServing, ""
			if !up {
				state, reason = StateDisabled, reasonRestarting
			}
			st := readStateFile(t, work)
			if st.State != state || st.Reason != reason {
				t.Errorf("record says %s (%q), want %s (%q)", st.State, st.Reason, state, reason)
			}
			if st.Port != 6450 || st.GatePort != 6451 || st.Service != FlatAuthority() || !st.TLS || st.CertNotAfter == nil || !st.CertNotAfter.Equal(notAfter) {
				t.Errorf("the record lost the gate's or the cluster's fields: %+v", st)
			}
			before := len(f.registry.requests())
			code, forwarded := write(), len(f.registry.requests())-before
			if up && (code != http.StatusAccepted || forwarded != 1) {
				t.Errorf("a write while serving: %d, %d forwarded; want 202 and 1", code, forwarded)
			}
			if !up && (code != http.StatusServiceUnavailable || forwarded != 0) {
				t.Errorf("a write while down: %d, %d forwarded; want 503 and none", code, forwarded)
			}
		}
		// restart ends the child and expects the next one after exactly delay.
		restart := func(delay time.Duration) {
			t.Helper()
			n := rig.launched()
			rig.exit()
			synctest.Wait()
			check(false)
			advance(t, delay-time.Millisecond)
			if got := rig.launched(); got != n {
				t.Fatalf("a child was started before %s", delay)
			}
			advance(t, time.Millisecond)
			if got := rig.launched(); got != n+1 {
				t.Fatalf("%d children started after %s, want 1", got-n, delay)
			}
			check(true)
		}

		check(true)
		for _, delay := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
			restart(delay * time.Second)
		}
		advance(t, restartReset)
		restart(time.Second)
		restart(2 * time.Second)

		if got := readFile(t, ServeConfigPath(work)); got != config {
			t.Error("a restart rewrote the serve config")
		}
		if got := readFile(t, CredentialPath(work)); got != push {
			t.Error("a restart rewrote the push credential")
		}
		if s.GateCredential() != gateCredential {
			t.Error("a restart replaced the gate's credential")
		}
		if n := rig.count("bind 127.0.0.1:6450"); n != 1 {
			t.Errorf("the port was bound %d times, want once", n)
		}
		if n := rig.count("close listener"); n != 0 {
			t.Error("the port was let go while the server runs")
		}
	})
}

// TestShutdownEndsTheRestarts: a Shutdown while a child is down or coming up
// starts nothing more, and lets the port go only after the last child is gone.
func TestShutdownEndsTheRestarts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unready bool
		// wait is how long after the exit Shutdown runs.
		wait     time.Duration
		launches int
	}{
		{name: "during the wait before a restart", wait: 500 * time.Millisecond, launches: 1},
		{name: "while the next child comes up", unready: true, wait: 3 * time.Second, launches: 2},
		{name: "while a child serves", wait: 5 * time.Second, launches: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				s, rig := rigService(t, work)
				if err := s.Start(t.Context()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				rig.mu.Lock()
				rig.unready = tc.unready
				rig.mu.Unlock()
				rig.exit()
				advance(t, tc.wait)
				if err := s.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}
				advance(t, 10*time.Minute)
				if got := rig.launched(); got != tc.launches {
					t.Errorf("%d children were started, want %d", got, tc.launches)
				}
				events := rig.seen()
				closed := slices.Index(events, "close listener")
				if closed < 0 {
					t.Fatalf("the port is still held: %q", events)
				}
				for _, e := range events[closed+1:] {
					if e != "close reservation" {
						t.Errorf("%q came after the port was let go", e)
					}
				}
				if n := rig.count("close reservation"); n != 2 {
					t.Errorf("%d reservations released, want 2", n)
				}
				if s.Serving() {
					t.Error("Serving after Shutdown")
				}
				if st := readStateFile(t, work); st.State != StateStopped {
					t.Errorf("record %+v, want stopped", st)
				}
			})
		})
	}
}

// TestRestartStopsForAMovedExecutable: a binary that is not the one the server
// started from is never run, so the registry stays down and says why.
func TestRestartStopsForAMovedExecutable(t *testing.T) {
	work := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		s, rig := rigService(t, work)
		if err := s.Start(t.Context()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		// The supervisor reads it only once it has seen the exit below.
		s.cfg.Executable = func() (string, error) { return "/tmp/elsewhere/k3sm", nil }
		rig.exit()
		advance(t, time.Hour)
		if got := rig.launched(); got != 1 {
			t.Errorf("%d children were started, want the first alone", got)
		}
		if s.Serving() {
			t.Error("Serving with no child")
		}
		if st := readStateFile(t, work); st.State != StateDisabled || !strings.Contains(st.Reason, ErrExecutableMoved.Error()) {
			t.Errorf("record %+v, want disabled for the moved binary", st)
		}
		if rig.count("close listener") != 0 {
			t.Error("the port was let go while the server runs")
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if rig.count("close listener") != 1 {
			t.Error("Shutdown kept the port")
		}
	})
}

// TestFailedStartKeepsThePort: a bring-up that fails after the bind holds the
// port until Shutdown, and binds it once over all its attempts.
func TestFailedStartKeepsThePort(t *testing.T) {
	work := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		s, rig := rigService(t, work)
		boom := errors.New("no child today")
		rig.launchErr = boom
		if err := s.Start(t.Context()); !errors.Is(err, boom) {
			t.Fatalf("Start = %v, want the launch error", err)
		}
		if n := rig.count("launch"); n != startAttempts {
			t.Errorf("%d launches, want %d", n, startAttempts)
		}
		if n := rig.count("bind 127.0.0.1:6450"); n != 1 || rig.count("close listener") != 0 {
			t.Errorf("events %q; want one bind and the port still held", rig.seen())
		}
		if s.Serving() {
			t.Error("Serving after a failed start")
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if rig.count("close listener") != 1 {
			t.Error("Shutdown kept the port")
		}
	})
}

// TestStartRefusesAHeldPort pins the fail-closed half of the bring-up: with the
// port held by another process, no credential is written and no child started. A
// taken IPv6 address is not such a refusal.
func TestStartRefusesAHeldPort(t *testing.T) {
	t.Run("the registry's address", func(t *testing.T) {
		work := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			s, rig := rigService(t, work)
			rig.bindErr = syscall.EADDRINUSE
			err := s.Start(t.Context())
			if !errors.Is(err, ErrPortHeld) || !strings.Contains(err.Error(), "6450") {
				t.Fatalf("Start = %v, want ErrPortHeld naming the port", err)
			}
			if rig.count("launch") != 0 {
				t.Error("a child was started without the port")
			}
			for _, path := range []string{CredentialPath(work), ServeConfigPath(work)} {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s was written without the port: %v", path, err)
				}
			}
		})
	})
	t.Run("the IPv6 loopback address", func(t *testing.T) {
		work := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			s, rig := rigService(t, work)
			rig.reserveErr = syscall.EADDRINUSE
			if err := s.Start(t.Context()); err != nil {
				t.Fatalf("Start = %v, want the registry up without the reservation", err)
			}
			if !s.Serving() {
				t.Error("the registry does not serve")
			}
			if err := s.Shutdown(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	})
}

// TestGateForwardsNothingWhileTheRegistryIsDown: with no registry serving, a
// read's connection is closed without an answer, a write is 503, and neither is
// forwarded. Both are served again as soon as the registry is.
func TestGateForwardsNothingWhileTheRegistryIsDown(t *testing.T) {
	f := newGateFixture(t)
	var up atomic.Bool
	f.gate.available = up.Load

	c, err := f.front.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "GET /v2/team/app/manifests/v1 HTTP/1.1\r\nHost: registry.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); err != nil || len(b) != 0 {
		t.Errorf("a read while down got %q, %v; want the connection closed", b, err)
	}
	const upload = "/v2/team/app/blobs/uploads/"
	if resp := f.do(t, http.MethodPost, upload, basic(tokTeam), "", nil); resp.status != http.StatusServiceUnavailable {
		t.Errorf("a write while down: %d, want 503", resp.status)
	}
	if seen := f.registry.requests(); len(seen) != 0 {
		t.Errorf("requests were forwarded while down: %+v", seen)
	}

	up.Store(true)
	if resp := f.do(t, http.MethodGet, "/v2/team/app/manifests/v1", "", "", nil); resp.status != http.StatusOK {
		t.Errorf("a read once up: %d, want 200", resp.status)
	}
	if resp := f.do(t, http.MethodPost, upload, basic(tokTeam), "", nil); resp.status != http.StatusAccepted {
		t.Errorf("a write once up: %d, want 202", resp.status)
	}
}

// TestBothGatesAskWhetherTheRegistryServes: Available reaches the gate of the
// cluster-facing relay and of the loopback gate.
func TestBothGatesAskWhetherTheRegistryServes(t *testing.T) {
	var up atomic.Bool
	relay, err := NewRelay(RelayConfig{Port: 6450, MeshIP: "100.64.0.1", Serving: testServing(t), Logger: quietLogger(), Available: up.Load})
	if err != nil {
		t.Fatal(err)
	}
	loopback, err := NewLoopbackGate(LoopbackGateConfig{RegistryPort: 6450, Port: 6451, Serving: testServing(t), Logger: quietLogger(), Available: up.Load})
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*Relay{"relay": relay, "loopback gate": loopback} {
		g, ok := r.limiter.next.(*gate)
		if !ok {
			t.Fatalf("%s: the limiter fronts a %T, want the gate", name, r.limiter.next)
		}
		for _, want := range []bool{false, true} {
			up.Store(want)
			if g.up() != want {
				t.Errorf("%s: up = %v, want %v", name, g.up(), want)
			}
		}
	}
}
