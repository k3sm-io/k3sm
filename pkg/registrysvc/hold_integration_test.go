//go:build integration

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
	"net"
	"net/http"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// tryBind binds addr with the socket options opts set, and lets it go again.
func tryBind(t *testing.T, addr unix.Sockaddr, opts ...int) error {
	t.Helper()
	family := unix.AF_INET
	if _, ok := addr.(*unix.SockaddrInet6); ok {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, opt := range opts {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, 1); err != nil {
			t.Fatal(err)
		}
	}
	return unix.Bind(fd, addr)
}

// freePorts returns a port that is free, with the one after it, on both loopback
// addresses. It fails the test when it finds none: a run that cannot take the
// ports shows nothing, and must not pass.
func freePorts(t *testing.T) int {
	t.Helper()
	free := func(addr string) bool {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		_ = ln.Close()
		return true
	}
	for range 20 {
		port := freePort(t)
		if GatePort(port) <= 65535 && free(ipv6Loopback(port)) &&
			free(DialAuthority(GatePort(port))) && free(ipv6Loopback(GatePort(port))) {
			return port
		}
	}
	t.Fatal("found no two ports in a row that are free on 127.0.0.1 and on [::1]")
	return 0
}

// startRealService starts a service on port with real sockets and a real child,
// holding all four of its addresses.
func startRealService(t *testing.T, port int) *Service {
	t.Helper()
	work := t.TempDir()
	s, err := New(Config{WorkDir: work, Port: port, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	if err := s.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got := readStateFile(t, work).PortsNotHeld; got != "" {
		t.Fatalf("the service does not hold %s", got)
	}
	return s
}

func oneShotClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
}

// TestRegistryPortStaysHeldAcrossARestart kills a real child and checks the real
// port: nothing else can bind it on either loopback address, and a request sent
// while no child runs is answered by the next one. It binds real sockets and
// spawns real children, so it is integration-tagged.
func TestRegistryPortStaysHeldAcrossARestart(t *testing.T) {
	port := freePorts(t)
	s := startRealService(t, port)
	s.mu.Lock()
	first := s.child
	s.mu.Unlock()

	first.signal(syscall.SIGKILL)
	<-first.exited

	for _, tc := range []struct {
		name string
		opts []int
	}{
		{"no option", nil},
		{"SO_REUSEADDR", []int{unix.SO_REUSEADDR}},
		{"SO_REUSEPORT", []int{unix.SO_REUSEPORT}},
		{"both", []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT}},
	} {
		for _, p := range []int{port, GatePort(port)} {
			if err := tryBind(t, &unix.SockaddrInet4{Port: p, Addr: [4]byte{127, 0, 0, 1}}, tc.opts...); !errors.Is(err, unix.EADDRINUSE) {
				t.Errorf("%s: bind 127.0.0.1:%d = %v, want EADDRINUSE", tc.name, p, err)
			}
			if err := tryBind(t, &unix.SockaddrInet6{Port: p, Addr: [16]byte(net.IPv6loopback)}, tc.opts...); !errors.Is(err, unix.EADDRINUSE) {
				t.Errorf("%s: bind [::1]:%d = %v, want EADDRINUSE", tc.name, p, err)
			}
		}
	}

	if resp := do(t, oneShotClient(), http.MethodGet, "http://"+s.Addr()+"/v2/", "", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("a request sent while no child ran: %d, want 200 from the next child", resp.StatusCode)
	}
	s.mu.Lock()
	second := s.child
	s.mu.Unlock()
	if second == nil || second.pid == first.pid {
		t.Errorf("the answer came with child %+v running, want a new one", second)
	}
}

// wildcards listens on port and the one after it on both wildcard addresses, and
// returns the addresses that were handed a connection. A listen that is refused
// fails the test when must is set.
func wildcards(t *testing.T, port int, must bool) (taken func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	for _, p := range []int{port, GatePort(port)} {
		for _, w := range []struct{ network, host string }{{"tcp4", "0.0.0.0"}, {"tcp6", "::"}} {
			addr := net.JoinHostPort(w.host, strconv.Itoa(p))
			ln, err := net.Listen(w.network, addr)
			if err != nil {
				if must {
					t.Fatalf("listen on %s: %v", addr, err)
				}
				t.Logf("listen on %s: %v", addr, err) // refused is as good
				continue
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					mu.Lock()
					got = append(got, addr)
					mu.Unlock()
					_ = c.Close()
				}
			}()
			t.Cleanup(func() { _ = ln.Close(); <-done })
		}
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// TestHeldPortsAnswerBesideAWildcardListener: a process that listens on the
// wildcard address of either port, before the server starts or after, gets none of
// the connections made to a loopback address. The registry and the gate do.
func TestHeldPortsAnswerBesideAWildcardListener(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before bool
	}{{"opened before the start", true}, {"opened after the start", false}} {
		t.Run(tc.name, func(t *testing.T) {
			port := freePorts(t)
			var taken func() []string
			if tc.before {
				taken = wildcards(t, port, true)
			}
			s := startRealService(t, port)
			if !tc.before {
				taken = wildcards(t, port, false)
			}

			for _, addr := range []string{s.Addr(), ipv6Loopback(port)} {
				if resp := do(t, oneShotClient(), http.MethodGet, "http://"+addr+"/v2/", "", ""); resp.StatusCode != http.StatusOK {
					t.Errorf("%s answered %d, want the registry's 200", addr, resp.StatusCode)
				}
			}
			// The gate's listener is this process's own.
			gate, err := s.ListenGate(t.Context(), s.gateAddr())
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Close()
			accepted := make(chan net.Conn, 4)
			go func() {
				defer close(accepted)
				for {
					c, err := gate.Accept()
					if err != nil {
						return
					}
					accepted <- c
				}
			}()
			for _, addr := range []string{s.gateAddr(), ipv6Loopback(GatePort(port))} {
				c, err := net.DialTimeout("tcp", addr, 5*time.Second)
				if err != nil {
					t.Fatalf("dial %s: %v", addr, err)
				}
				if _, err := c.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				limit := time.NewTimer(10 * time.Second)
				select {
				case got := <-accepted:
					b := make([]byte, 1)
					_ = got.SetReadDeadline(time.Now().Add(5 * time.Second))
					if _, err := got.Read(b); err != nil || b[0] != 'x' {
						t.Errorf("the gate read %q, %v from a connection to %s", b, err, addr)
					}
					_ = got.Close()
				case <-limit.C:
					t.Errorf("a connection to %s did not reach the gate", addr)
				}
				limit.Stop()
				_ = c.Close()
			}
			if got := taken(); len(got) != 0 {
				t.Errorf("connections to a loopback address reached %q", got)
			}
			mapped := &unix.SockaddrInet6{Port: port, Addr: [16]byte(net.IPv4(127, 0, 0, 1).To16())}
			if err := tryBind(t, mapped, unix.SO_REUSEADDR); err == nil {
				t.Errorf("bound the IPv4-mapped form of %s", s.Addr())
			}
		})
	}
}

// TestGatePortWithoutAGateAnswersNothing: with no gate serving, a connection to
// its port is never answered, and the port is still not free.
func TestGatePortWithoutAGateAnswersNothing(t *testing.T) {
	port := freePorts(t)
	s := startRealService(t, port)
	for _, addr := range []string{s.gateAddr(), ipv6Loopback(GatePort(port))} {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		_, _ = c.Write([]byte("GET /v2/ HTTP/1.1\r\nHost: gate\r\n\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Errorf("%s answered with no gate serving", addr)
		}
		_ = c.Close()
		if ln, err := net.Listen("tcp", addr); err == nil {
			_ = ln.Close()
			t.Errorf("%s is free with no gate serving", addr)
		}
	}
}

// TestInheritedListenerMustListenOnTheConfiguredAddress covers the child's half
// on real sockets: a listening socket is told from one that only holds its
// address, and one on another address than the config's is refused.
func TestInheritedListenerMustListenOnTheConfiguredAddress(t *testing.T) {
	dup := func(t *testing.T) (fd int, addr string) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		f, err := ln.(*net.TCPListener).File()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if fd, err = unix.Dup(int(f.Fd())); err != nil {
			t.Fatal(err)
		}
		return fd, ln.Addr().String()
	}
	t.Run("a bound socket is not a listening one", func(t *testing.T) {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrInet6{Addr: [16]byte(net.IPv6loopback)}); err != nil {
			t.Fatal(err)
		}
		if isListeningSocket(fd) {
			t.Error("a socket that only holds its address counts as listening")
		}
	})
	t.Run("the configured address", func(t *testing.T) {
		fd, addr := dup(t)
		if !isListeningSocket(fd) {
			t.Error("a listening socket does not count as one")
		}
		listen, err := serveListen(ServeConfig{Listen: addr, ListenFD: inheritedListenFD},
			serveDeps{inherited: func() (net.Listener, error) { return adoptListener(fd) }})
		if err != nil {
			t.Fatal(err)
		}
		ln, err := listen(addr)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if ln.Addr().String() != addr {
			t.Errorf("serving on %s, want %s", ln.Addr(), addr)
		}
	})
	t.Run("another address", func(t *testing.T) {
		fd, _ := dup(t)
		unused, other := dup(t)
		defer unix.Close(unused)
		_, err := serveListen(ServeConfig{Listen: other, ListenFD: inheritedListenFD},
			serveDeps{inherited: func() (net.Listener, error) { return adoptListener(fd) }})
		if !errors.Is(err, errInheritedListener) {
			t.Errorf("serveListen = %v, want errInheritedListener", err)
		}
	})
}
