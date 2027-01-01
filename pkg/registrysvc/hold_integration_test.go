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

// TestRegistryPortStaysHeldAcrossARestart kills a real child and checks the real
// port: nothing else can bind it on either loopback address, and a request sent
// while no child runs is answered by the next one. It binds real sockets and
// spawns real children, so it is integration-tagged.
func TestRegistryPortStaysHeldAcrossARestart(t *testing.T) {
	port := freePort(t)
	s, err := New(Config{WorkDir: t.TempDir(), Port: port, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	s.mu.Lock()
	first, reserved := s.child, len(s.reserved)
	s.mu.Unlock()
	if reserved != 2 {
		t.Skipf("another process holds a port beside the test's on [::1] (%d of 2 reserved)", reserved)
	}

	first.signal(syscall.SIGKILL)
	<-first.exited

	v4 := &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
	v6 := &unix.SockaddrInet6{Port: port, Addr: [16]byte(net.IPv6loopback)}
	for _, tc := range []struct {
		name string
		opts []int
	}{
		{"no option", nil},
		{"SO_REUSEADDR", []int{unix.SO_REUSEADDR}},
		{"SO_REUSEPORT", []int{unix.SO_REUSEPORT}},
		{"both", []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT}},
	} {
		if err := tryBind(t, v4, tc.opts...); !errors.Is(err, unix.EADDRINUSE) {
			t.Errorf("%s: bind 127.0.0.1:%d = %v, want EADDRINUSE", tc.name, port, err)
		}
		if err := tryBind(t, v6, tc.opts...); !errors.Is(err, unix.EADDRINUSE) {
			t.Errorf("%s: bind [::1]:%d = %v, want EADDRINUSE", tc.name, port, err)
		}
	}

	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	if resp := do(t, c, http.MethodGet, "http://"+s.Addr()+"/v2/", "", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("a request sent while no child ran: %d, want 200 from the next child", resp.StatusCode)
	}
	s.mu.Lock()
	second := s.child
	s.mu.Unlock()
	if second == nil || second.pid == first.pid {
		t.Errorf("the answer came with child %+v running, want a new one", second)
	}
}

// TestReservedIPv6LoopbackRefusesAtOnce: a client that tries [::1] first, as
// "localhost" may have it do, must be refused there at once to go on to
// 127.0.0.1, not left waiting.
func TestReservedIPv6LoopbackRefusesAtOnce(t *testing.T) {
	port := freePort(t)
	c, err := reserveIPv6Loopback(port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := net.DialTCP("tcp6", nil, &net.TCPAddr{IP: net.IPv6loopback, Port: port})
	if err == nil {
		conn.Close()
		t.Fatal("something answered on the reserved address")
	}
	if !errors.Is(err, unix.ECONNREFUSED) {
		t.Errorf("dial the reserved address = %v, want ECONNREFUSED", err)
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
		c, err := reserveIPv6Loopback(freePort(t))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if isListeningSocket(int(c.(boundSocket))) {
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
