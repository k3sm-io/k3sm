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
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Holding the registry's port.
//
// The server binds the registry's loopback address once, before it writes a
// credential or starts a child, and keeps that listener until Shutdown. Each
// child inherits the same listening socket as its descriptor inheritedListenFD
// and accepts on it. So the port belongs to this server for its whole life: a
// child that exits leaves no free port behind, and a connection made while none
// runs waits in the socket's queue for the next child or for its own timeout.

// heldListener is the registry's listening socket as the server holds it. The
// server never accepts on it.
type heldListener interface {
	// File returns a duplicate of the socket, for a child to inherit.
	File() (*os.File, error)
	Close() error
}

// bindListener is the production Service.bind. Go's listener sets SO_REUSEADDR,
// which on Darwin does not let a second socket bind an address a socket holds;
// SO_REUSEPORT would, and is never set.
func bindListener(addr string) (heldListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	held, ok := ln.(heldListener)
	if !ok {
		_ = ln.Close() // it is of no use; the error below says why
		return nil, fmt.Errorf("the listener on %s is a %T, which a child cannot inherit", addr, ln)
	}
	return held, nil
}

// boundSocket is a socket that is bound and does not listen.
type boundSocket int

func (s boundSocket) Close() error { return unix.Close(int(s)) }

// reserveIPv6Loopback is the production Service.reserve: it binds [::1]:port
// without listening, so no other process can take it and nothing is served there.
func reserveIPv6Loopback(port int) (io.Closer, error) {
	// The fork lock keeps a child started meanwhile from inheriting the socket
	// before it is close-on-exec.
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("open a socket: %w", err)
	}
	if err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err == nil {
		err = unix.Bind(fd, &unix.SockaddrInet6{Port: port, Addr: [16]byte(net.IPv6loopback)})
	}
	if err != nil {
		_ = unix.Close(fd) // the bind already failed
		return nil, err
	}
	return boundSocket(fd), nil
}

// claimPort makes the registry port this service's: it reclaims a previous
// server's orphaned child, then binds the address and holds it. A port another
// process holds is ErrPortHeld, and nothing is started or written. A service
// that holds the port already keeps it.
//
// It then reserves the same port, and the push gate's, on the IPv6 loopback
// address. Nothing of k3sm's serves there, and "localhost" names it too. The
// reservation is an extra: an address that is taken is logged, and the registry
// starts without it.
func (s *Service) claimPort(ctx context.Context) error {
	s.mu.Lock()
	held := s.held != nil
	s.mu.Unlock()
	if held {
		return nil
	}
	if err := s.reclaimOrphans(ctx); err != nil {
		return err
	}
	ln, err := s.bind(s.Addr())
	if err != nil {
		return fmt.Errorf("%w: %s is already in use, so the registry would serve nothing while something else answered on its port (bind: %v)",
			ErrPortHeld, s.Addr(), err)
	}
	var reserved []io.Closer
	if s.cfg.BindAddress == LoopbackAddress {
		for _, port := range []int{s.cfg.Port, GatePort(s.cfg.Port)} {
			if port > 65535 {
				continue // the registry has the last port, so there is no gate
			}
			c, err := s.reserve(port)
			if err != nil {
				s.cfg.Logger.Warn("could not reserve a registry port on the IPv6 loopback address; another process may answer there for the name localhost",
					"addr", net.JoinHostPort(net.IPv6loopback.String(), strconv.Itoa(port)), "err", err)
				continue
			}
			reserved = append(reserved, c)
		}
	}
	s.mu.Lock()
	s.held, s.reserved = ln, reserved
	s.mu.Unlock()
	return nil
}

// listenerFile duplicates the held listener for a child to inherit. The caller
// closes it once the child has started.
func (s *Service) listenerFile() (*os.File, error) {
	s.mu.Lock()
	held := s.held
	s.mu.Unlock()
	if held == nil {
		return nil, errors.New("the registry port is not held, so a child has no listener to inherit")
	}
	f, err := held.File()
	if err != nil {
		return nil, fmt.Errorf("duplicate the registry listener: %w", err)
	}
	return f, nil
}

// releasePort closes the held listener and the reservations.
func (s *Service) releasePort() {
	s.mu.Lock()
	held, reserved := s.held, s.reserved
	s.held, s.reserved = nil, nil
	s.mu.Unlock()
	if held != nil {
		if err := held.Close(); err != nil {
			s.cfg.Logger.Warn("close the registry listener", "addr", s.Addr(), "err", err)
		}
	}
	for _, c := range reserved {
		if err := c.Close(); err != nil {
			s.cfg.Logger.Warn("release a reserved registry port", "err", err)
		}
	}
}

// inheritedListenFD is the descriptor the child finds the held listener at: the
// first after stdio, which is where exec.Cmd puts its first ExtraFiles entry.
const inheritedListenFD = 3

// errInheritedListener refuses a serve config and an inherited descriptor that
// do not match: the server never falls back to binding an address of its own.
var errInheritedListener = errors.New("the registry server did not inherit its listener")

// tcpStateListen is TCPS_LISTEN, the TCP state of a listening socket.
const tcpStateListen = 1

// isListeningSocket reports whether fd is a listening TCP socket. Darwin does not
// document SO_ACCEPTCONN, so the connection's own state is asked as well.
func isListeningSocket(fd int) bool {
	if v, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN); err == nil && v != 0 {
		return true
	}
	info, err := unix.GetsockoptTCPConnectionInfo(fd, unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	return err == nil && info.State == tcpStateListen
}

// adoptListener takes over the inherited listening socket fd. fd itself is
// closed: the listener is a close-on-exec duplicate.
func adoptListener(fd int) (net.Listener, error) {
	f := os.NewFile(uintptr(fd), "registry listener")
	if f == nil {
		return nil, fmt.Errorf("%w: descriptor %d is not valid", errInheritedListener, fd)
	}
	defer f.Close()
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("%w: descriptor %d: %w", errInheritedListener, fd, err)
	}
	return ln, nil
}

// serveListen is how the server gets its listener under cfg: by binding
// cfg.Listen, or from the descriptor cfg names, which must be a listening socket
// on exactly that address. An inherited listener cfg does not name is closed.
func serveListen(cfg ServeConfig, d serveDeps) (func(addr string) (net.Listener, error), error) {
	if d.inherited == nil {
		if cfg.ListenFD != 0 {
			return nil, fmt.Errorf("%w: descriptor %d is not a listening socket", errInheritedListener, cfg.ListenFD)
		}
		return d.listen, nil
	}
	ln, err := d.inherited()
	if err != nil {
		return nil, err
	}
	if cfg.ListenFD == 0 {
		_ = ln.Close() // nothing was ever accepted on it
		return d.listen, nil
	}
	if got := ln.Addr().String(); got != cfg.Listen {
		_ = ln.Close() // refused below
		return nil, fmt.Errorf("%w: descriptor %d listens on %s, the config names %s", errInheritedListener, cfg.ListenFD, got, cfg.Listen)
	}
	return func(string) (net.Listener, error) { return ln, nil }, nil
}
