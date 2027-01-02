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
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/darwin-net/pkg/tcpseg"
)

// Holding the registry's ports.
//
// The server binds the registry's loopback address once, before it writes a
// credential or starts a child, and keeps that listener until Shutdown. Each
// child inherits the same listening socket as its descriptor inheritedListenFD
// and accepts on it. So the port belongs to this server for its whole life: a
// child that exits leaves no free port behind, and a connection made while none
// runs waits in the socket's queue for the next child or for its own timeout.
//
// The push gate's port is held the same way, whether or not a gate serves. The
// gate accepts on a duplicate of the held socket (ListenGate), so a gate that
// ends closes the duplicate alone. While none serves nothing accepts: no byte a
// client sent is read, and no goroutine has to hand the port over when a gate
// starts.
//
// Both ports are held on the IPv6 loopback address too, which "localhost" also
// names. The server accepts there itself and passes the bytes to the same port
// on 127.0.0.1 (mirror), so a client gets the same registry and the same gate,
// its TLS included, whichever address it tried first.

// heldListener is a listening socket the server holds.
type heldListener interface {
	net.Listener
	// File returns a duplicate of the socket.
	File() (*os.File, error)
}

// clampedListener is a held listener on a real socket. What it accepts goes
// through the segment clamp; File duplicates the socket itself, which the clamp
// does not touch, for a child or the gate to accept on.
type clampedListener struct {
	*tcpseg.Listener
	socket *net.TCPListener
}

func (l clampedListener) File() (*os.File, error) { return l.socket.File() }

// tcpSocket is ln as the TCP socket it is. It closes a listener that is none.
func tcpSocket(ln net.Listener) (*net.TCPListener, error) {
	socket, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close() // it is of no use; the error below says why
		return nil, fmt.Errorf("the listener on %s is a %T, which has no socket to share", ln.Addr(), ln)
	}
	return socket, nil
}

// holdRegistryPort is the production Service.preflight. The listener that showed
// the port to be free is the one that is held, so the port is never let go
// between the two.
func holdRegistryPort(address string, port int) (heldListener, error) {
	ln, err := preflightPort(address, port)
	if err != nil {
		return nil, err
	}
	socket, err := tcpSocket(ln)
	if err != nil {
		return nil, err
	}
	return clampedListener{tcpseg.WrapListener(socket), socket}, nil
}

// bindListener is the production Service.bind. Go's listener sets SO_REUSEADDR,
// so a process that holds the port's wildcard address does not keep this exact
// one from being bound. It does not let a second socket bind an address a socket
// holds; SO_REUSEPORT would, and is never set.
func bindListener(addr string) (heldListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	socket, err := tcpSocket(ln)
	if err != nil {
		return nil, err
	}
	return clampedListener{tcpseg.WrapListener(socket), socket}, nil
}

// gateAddr is the address the push gate serves this Mac on, or "" when the
// registry has the last port and there is none for a gate.
func (s *Service) gateAddr() string { return DialAuthority(GatePort(s.cfg.Port)) }

// claimPort makes the registry port this service's: it reclaims a previous
// server's orphaned child, then binds the address and holds it. A port another
// process holds is ErrPortHeld, and nothing is started or written. A service
// that holds the port already keeps it.
//
// The push gate's addresses are taken first and held whatever becomes of the
// registry's, and the registry's port on the IPv6 loopback address after it. The
// registry starts without one of these that is taken, which is tried again until
// it is free and named in the state record until then.
func (s *Service) claimPort(ctx context.Context) error {
	s.mu.Lock()
	held, holding := s.held != nil, s.holdCtx
	s.mu.Unlock()
	if held {
		return nil
	}
	if holding == nil {
		holding = s.holdGate(ctx)
	}
	if err := s.reclaimOrphans(ctx); err != nil {
		return err
	}
	// After the reclaim, which may be what frees the port.
	ln, err := s.preflight(s.cfg.BindAddress, s.cfg.Port)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.held = ln
	s.mu.Unlock()
	// Not before the registry's own address: a connection accepted here with
	// nowhere to carry it would keep a client from whoever has that one.
	if s.cfg.BindAddress == LoopbackAddress {
		s.holdBeside(holding, ipv6Loopback(s.cfg.Port), func(ln heldListener) {
			s.holding.Go(func() { s.mirror(holding, ln, s.Addr(), func() bool { return true }) })
		})
	}
	return nil
}

// holdGate takes the push gate's port on both loopback addresses. It returns the
// context every held port lasts for, which Shutdown ends and ctx does not.
func (s *Service) holdGate(ctx context.Context) context.Context {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.mu.Lock()
	s.holdCtx, s.stopHolding = ctx, cancel
	s.mu.Unlock()
	addr := s.gateAddr()
	if addr == "" {
		return ctx
	}
	s.holdBeside(ctx, addr, func(ln heldListener) {
		s.mu.Lock()
		s.gate = ln
		close(s.gateHeld)
		s.mu.Unlock()
	})
	// The gate's port on 127.0.0.1 may be another process's, which is sent
	// nothing.
	s.holdBeside(ctx, ipv6Loopback(GatePort(s.cfg.Port)), func(ln heldListener) {
		s.holding.Go(func() { s.mirror(ctx, ln, addr, s.holdsGate) })
	})
	return ctx
}

// ipv6Loopback is port on the IPv6 loopback address.
func ipv6Loopback(port int) string {
	return net.JoinHostPort(net.IPv6loopback.String(), strconv.Itoa(port))
}

// holdBeside binds addr and hands the listener to use, which does not block. An
// address that is taken is tried again, after restartDelayMin and then twice as
// long each time up to restartDelayMax, until ctx ends.
func (s *Service) holdBeside(ctx context.Context, addr string, use func(heldListener)) {
	take := func() bool {
		ln, err := s.bind(addr)
		s.noteHeld(addr, err)
		if err != nil {
			return false
		}
		use(ln)
		return true
	}
	if take() {
		return
	}
	s.holding.Go(func() {
		for delay := restartDelayMin; pause(ctx, delay); delay = min(2*delay, restartDelayMax) {
			if take() {
				return
			}
		}
	})
}

// noteHeld keeps the outcome of binding addr for the state record: err, or nil
// once the address is held.
func (s *Service) noteHeld(addr string, err error) {
	s.recording.Lock()
	defer s.recording.Unlock()
	was, noted := s.notHeld[addr]
	if err == nil {
		if !noted {
			return
		}
		delete(s.notHeld, addr)
		s.cfg.Logger.Info("took a registry port that was in use", "addr", addr)
	} else {
		reason := err.Error()
		if op := (*net.OpError)(nil); errors.As(err, &op) && op.Err != nil {
			reason = op.Err.Error() // without the address, which the record gives
		}
		if noted && was == reason {
			return
		}
		if s.notHeld == nil {
			s.notHeld = map[string]string{}
		}
		s.notHeld[addr] = reason
		s.cfg.Logger.Warn("could not take a port beside the registry's, so another process may answer there; retrying",
			"addr", addr, "err", err)
	}
	if !s.recorded {
		return // the record this start writes carries it
	}
	text := s.portsNotHeld()
	if err := updateState(s.cfg.WorkDir, func(st *State) bool { st.PortsNotHeld = text; return true }); err != nil {
		s.cfg.Logger.Warn("could not record which registry ports are held", "path", StatePath(s.cfg.WorkDir), "err", err)
	}
}

// portsNotHeld renders notHeld for the state record. The caller holds recording.
func (s *Service) portsNotHeld() string {
	var out []string
	for addr, reason := range s.notHeld {
		out = append(out, addr+" ("+reason+")")
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

func (s *Service) holdsGate() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gate != nil
}

// ListenGate returns a listener on the push gate's held port, addr. While another
// process has the port it waits for the server to get it, or for ctx to end.
// Closing the listener leaves the port held.
func (s *Service) ListenGate(ctx context.Context, addr string) (net.Listener, error) {
	if addr != s.gateAddr() {
		return nil, fmt.Errorf("%s is not the push gate's address", addr)
	}
	s.mu.Lock()
	held := s.gateHeld
	s.mu.Unlock()
	select {
	case <-held:
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for the push gate's port %s: %w", addr, ctx.Err())
	}
	s.mu.Lock()
	gate := s.gate
	s.mu.Unlock()
	if gate == nil {
		return nil, fmt.Errorf("the push gate's port %s was let go: the registry has shut down", addr)
	}
	f, err := gate.File()
	if err != nil {
		return nil, fmt.Errorf("duplicate the push gate's listener: %w", err)
	}
	defer f.Close() // share took its own duplicate
	ln, err := s.share(f)
	if err != nil {
		return nil, fmt.Errorf("listen on the push gate's held port: %w", err)
	}
	return tcpseg.WrapListener(ln), nil
}

const (
	// mirrorMaxConns bounds the connections one mirror carries at a time; more
	// wait in the socket's queue. A mirror has no idle timeout of its own: a slot is
	// freed when the client leaves, or when a timeout of the registry or the gate
	// ends its connection.
	mirrorMaxConns = 128
	// mirrorDialTimeout bounds the connect to 127.0.0.1, which completes at once
	// unless that socket's queue is full.
	mirrorDialTimeout = 10 * time.Second
	// mirrorLinger is how long a client may still send after its answer ended.
	mirrorLinger = time.Second
)

// mirror accepts on ln and carries each connection to target, until ctx ends. A
// connection made while up is false is closed.
func (s *Service) mirror(ctx context.Context, ln net.Listener, target string, up func() bool) {
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	slots := make(chan struct{}, mirrorMaxConns)
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		c, err := ln.Accept()
		if err != nil {
			<-slots
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.cfg.Logger.Warn("accept on the IPv6 loopback address", "addr", ln.Addr().String(), "err", err)
			if !pause(ctx, restartDelayMin) {
				return
			}
			continue
		}
		s.holding.Go(func() {
			defer func() { <-slots }()
			defer c.Close()
			if up() {
				s.carry(ctx, c, target)
			}
		})
	}
}

// carry copies bytes between c and target, unread and unchanged, until either
// side ends or ctx does.
func (s *Service) carry(ctx context.Context, c net.Conn, target string) {
	dialCtx, cancel := context.WithTimeout(ctx, mirrorDialTimeout)
	t, err := s.dial(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		s.cfg.Logger.Debug("carry a connection from the IPv6 loopback address", "target", target, "err", err)
		return
	}
	closeBoth := func() { _ = c.Close(); _ = t.Close() }
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = io.Copy(t, c) // either end may go away at any time
		_ = t.Close()        // the client is gone, so its answer has no reader
	}()
	_, _ = io.Copy(c, t)
	// The answer is complete. A client still sending gets to read it: closing
	// with its bytes unread would reset the connection under the answer.
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(mirrorLinger))
	<-sent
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

// releasePorts lets every held port go.
func (s *Service) releasePorts() {
	s.mu.Lock()
	stop := s.stopHolding
	s.stopHolding, s.holdCtx = nil, nil
	s.mu.Unlock()
	if stop == nil {
		return
	}
	stop()
	s.holding.Wait() // the mirrors close their own listeners
	s.mu.Lock()
	held := []heldListener{s.held, s.gate}
	if s.gate != nil {
		s.gateHeld = make(chan struct{}) // for a later Start
	}
	s.held, s.gate = nil, nil
	s.mu.Unlock()
	for _, ln := range held {
		if ln == nil {
			continue
		}
		if err := ln.Close(); err != nil {
			s.cfg.Logger.Warn("close a registry listener", "addr", ln.Addr().String(), "err", err)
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
