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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strconv"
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
	// events is every check, bind, launch, signal, dial and close, in order.
	events   []string
	launches int
	// inherited is how many descriptors the last child was handed.
	inherited int
	exited    chan struct{} // the running child's; nil while none runs
	// bindErr fails the bind of an address, checkErr the check before the
	// registry's, and launchErr every launch.
	bindErr   map[string]error
	checkErr  error
	launchErr error
	// bound is the listener each address was last bound to.
	bound map[string]rigListener
	// unready keeps a started child from answering its probe.
	unready bool
}

// install points s at the rig.
func (r *childRig) install(s *Service) {
	s.preflight = func(address string, port int) error {
		r.note("check " + net.JoinHostPort(address, strconv.Itoa(port)))
		return r.checkErr
	}
	s.bind = func(addr string) (heldListener, error) {
		r.note("bind " + addr)
		r.mu.Lock()
		defer r.mu.Unlock()
		if err := r.bindErr[addr]; err != nil {
			return nil, err
		}
		ln := rigListener{newMemListener(), r, addr}
		if r.bound == nil {
			r.bound = map[string]rigListener{}
		}
		r.bound[addr] = ln
		return ln, nil
	}
	s.share = func(*os.File) (net.Listener, error) { return newMemListener(), nil }
	s.dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		r.note("dial " + addr)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = io.Copy(server, server) // what the port serves is an echo
		}()
		return client, nil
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

// rigListener is a listener of a rig: in memory, with a file that is no socket.
type rigListener struct {
	*memListener
	r    *childRig
	addr string
}

func (l rigListener) File() (*os.File, error) { return os.Open(os.DevNull) }

func (l rigListener) Close() error {
	l.once.Do(func() {
		l.r.note("close " + l.addr)
		close(l.done)
	})
	return nil
}

// heldAddrs is every address a service on port 6450 holds.
var heldAddrs = []string{"127.0.0.1:6450", "127.0.0.1:6451", "[::1]:6450", "[::1]:6451"}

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
		if want := []string{"bind 127.0.0.1:6451", "bind [::1]:6451",
			"check 127.0.0.1:6450", "bind 127.0.0.1:6450", "bind [::1]:6450", "launch"}; !slices.Equal(rig.seen(), want) {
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
		for _, addr := range heldAddrs {
			if n := rig.count("bind " + addr); n != 1 {
				t.Errorf("%s was bound %d times, want once", addr, n)
			}
			if rig.count("close "+addr) != 0 {
				t.Errorf("%s was let go while the server runs", addr)
			}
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
				closed := slices.IndexFunc(events, func(e string) bool { return strings.HasPrefix(e, "close ") })
				if closed < 0 {
					t.Fatalf("the port is still held: %q", events)
				}
				for _, e := range events[closed+1:] {
					if !strings.HasPrefix(e, "close ") {
						t.Errorf("%q came after a port was let go", e)
					}
				}
				for _, addr := range heldAddrs {
					if n := rig.count("close " + addr); n != 1 {
						t.Errorf("%s was let go %d times, want once", addr, n)
					}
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
		if rig.count("close 127.0.0.1:6450") != 0 {
			t.Error("the port was let go while the server runs")
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if rig.count("close 127.0.0.1:6450") != 1 {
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
		if n := rig.count("bind 127.0.0.1:6450"); n != 1 || rig.count("close 127.0.0.1:6450") != 0 {
			t.Errorf("events %q; want one bind and the port still held", rig.seen())
		}
		if s.Serving() {
			t.Error("Serving after a failed start")
		}
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if rig.count("close 127.0.0.1:6450") != 1 {
			t.Error("Shutdown kept the port")
		}
	})
}

// TestStartRefusesAHeldPort pins the fail-closed half of the bring-up: with the
// port held by another process, no credential is written and no child started. The
// push gate's addresses are held all the same, until Shutdown.
func TestStartRefusesAHeldPort(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hold  func(*childRig)
		binds int // of the registry's address, over the attempts of one Start
	}{
		{"held before the start", func(r *childRig) {
			r.checkErr = fmt.Errorf("%w: 127.0.0.1:6450", ErrPortHeld)
		}, 0},
		{"taken between the check and the bind", func(r *childRig) {
			r.bindErr = map[string]error{"127.0.0.1:6450": syscall.EADDRINUSE}
		}, startAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				s, rig := rigService(t, work)
				tc.hold(rig)
				err := s.Start(t.Context())
				if !errors.Is(err, ErrPortHeld) || !strings.Contains(err.Error(), "6450") {
					t.Fatalf("Start = %v, want ErrPortHeld naming the port", err)
				}
				if got := rig.count("bind 127.0.0.1:6450"); got != tc.binds {
					t.Errorf("the registry's address was bound %d times, want %d", got, tc.binds)
				}
				if rig.count("launch") != 0 {
					t.Error("a child was started without the port")
				}
				for _, path := range []string{CredentialPath(work), ServeConfigPath(work)} {
					if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("%s was written without the port: %v", path, err)
					}
				}
				for _, addr := range []string{"127.0.0.1:6451", "[::1]:6451"} {
					if rig.count("bind "+addr) != 1 || rig.count("close "+addr) != 0 {
						t.Errorf("events %q; want %s bound once and held", rig.seen(), addr)
					}
				}
				if n := rig.count("bind [::1]:6450"); n != 0 {
					t.Error("the registry's port was taken on [::1] alone")
				}
				if err := s.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}
				for _, addr := range []string{"127.0.0.1:6451", "[::1]:6451"} {
					if rig.count("close "+addr) != 1 {
						t.Errorf("Shutdown kept %s", addr)
					}
				}
			})
		})
	}
}

// TestPortsBesideTheRegistryAreRetried: an address beside the registry's that
// another process has does not keep the registry down. The state record names it
// until the server, which goes on trying, has it.
func TestPortsBesideTheRegistryAreRetried(t *testing.T) {
	work := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		s, rig := rigService(t, work)
		rig.bindErr = map[string]error{"[::1]:6450": syscall.EADDRINUSE, "127.0.0.1:6451": syscall.EADDRINUSE}
		if err := s.Start(t.Context()); err != nil {
			t.Fatalf("Start = %v, want the registry up without them", err)
		}
		defer func() { _ = s.Shutdown(t.Context()) }()
		if !s.Serving() {
			t.Error("the registry does not serve")
		}
		if got, want := readStateFile(t, work).PortsNotHeld, "127.0.0.1:6451 (address already in use); [::1]:6450 (address already in use)"; got != want {
			t.Errorf("PortsNotHeld = %q, want %q", got, want)
		}
		// A gate asking for its port now waits for it.
		gate := make(chan error, 1)
		go func() {
			_, err := s.ListenGate(t.Context(), s.gateAddr())
			gate <- err
		}()
		// The gate's IPv6 twin sends nothing to a port that is another process's.
		c := rig.connect(t, "[::1]:6451")
		if b, err := io.ReadAll(c); err != nil || len(b) != 0 {
			t.Errorf("the gate's IPv6 address answered %q, %v; want the connection closed", b, err)
		}
		if n := rig.count("dial 127.0.0.1:6451"); n != 0 {
			t.Errorf("%d connections were carried to a port the server does not hold", n)
		}

		advance(t, 3*time.Second) // tries after 1 and 3 seconds
		if n := rig.count("bind [::1]:6450"); n != 3 {
			t.Errorf("the address was tried %d times in 3 seconds, want 3", n)
		}
		select {
		case err := <-gate:
			t.Errorf("ListenGate returned %v with the port another process's", err)
		default:
		}
		rig.mu.Lock()
		rig.bindErr = nil
		rig.mu.Unlock()
		advance(t, 4*time.Second)
		if got := readStateFile(t, work).PortsNotHeld; got != "" {
			t.Errorf("PortsNotHeld = %q with every port held", got)
		}
		select {
		case err := <-gate:
			if err != nil {
				t.Errorf("ListenGate = %v with the port held", err)
			}
		default:
			t.Error("the gate still waits for a port the server holds")
		}
	})
}

// connect opens a connection to the rig's listener on addr.
func (r *childRig) connect(t *testing.T, addr string) net.Conn {
	t.Helper()
	r.mu.Lock()
	ln, ok := r.bound[addr]
	r.mu.Unlock()
	if !ok {
		t.Fatalf("%s is not bound", addr)
	}
	c, err := ln.dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestIPv6LoopbackCarriesToItsTwin: a connection to either port on [::1] is
// carried to the same port on 127.0.0.1, its bytes unchanged, and ends with the
// service.
func TestIPv6LoopbackCarriesToItsTwin(t *testing.T) {
	for _, port := range []string{"6450", "6451"} {
		t.Run(port, func(t *testing.T) {
			work := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				s, rig := rigService(t, work)
				if err := s.Start(t.Context()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				c := rig.connect(t, "[::1]:"+port)
				const sent = "\x16\x03\x01 any bytes"
				if _, err := io.WriteString(c, sent); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(sent))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != sent {
					t.Errorf("read %q, %v; want the bytes back unchanged", got, err)
				}
				if n := rig.count("dial 127.0.0.1:" + port); n != 1 {
					t.Errorf("events %q; want one dial of 127.0.0.1:%s", rig.seen(), port)
				}
				if err := s.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Read(got); err == nil {
					t.Error("the connection outlived the service")
				}
			})
		})
	}
}

// TestListenGateLeavesThePortHeld: a gate that ends closes its own listener and
// not the server's, so the port stays held and the next gate can have it.
func TestListenGateLeavesThePortHeld(t *testing.T) {
	work := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		s, rig := rigService(t, work)
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.ListenGate(ended, s.gateAddr()); !errors.Is(err, context.Canceled) {
			t.Errorf("ListenGate before Start = %v, want its wait ended", err)
		}
		if err := s.Start(t.Context()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = s.Shutdown(t.Context()) }()
		if _, err := s.ListenGate(t.Context(), s.Addr()); err == nil {
			t.Error("ListenGate gave out an address that is not the gate's")
		}
		for range 2 {
			ln, err := s.ListenGate(t.Context(), s.gateAddr())
			if err != nil {
				t.Fatal(err)
			}
			if err := ln.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if rig.count("close 127.0.0.1:6451") != 0 {
			t.Error("the gate's port was let go with its listener")
		}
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
