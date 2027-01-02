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

package main

import (
	"errors"
	"net"
	"sync"
	"syscall"
)

// limitedListener holds at most a fixed number of connections at a time. Further ones
// wait to be accepted.
type limitedListener struct {
	net.Listener
	slots chan struct{} // one for each connection that is held
	done  chan struct{} // closed by Close
	once  sync.Once
}

// limitConns returns ln with a limit of most connections.
func limitConns(ln net.Listener, most int) *limitedListener {
	return &limitedListener{Listener: ln, slots: make(chan struct{}, most), done: make(chan struct{})}
}

// Accept waits for a free slot and then for a connection, which has the slot until it
// is closed.
func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitedConn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
}

// Close closes the listener and ends an Accept that waits for a slot.
func (l *limitedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// limitedConn is a connection that has a slot.
type limitedConn struct {
	net.Conn
	release func()
}

// Close closes the connection and gives its slot back.
func (c *limitedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

// SyscallConn gives access to the socket. The segment clamp leaves a TCP connection that
// does not offer it unclamped, without a word.
func (c *limitedConn) SyscallConn() (syscall.RawConn, error) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	return sc.SyscallConn()
}
