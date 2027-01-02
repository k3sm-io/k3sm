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
	"syscall"
	"testing"

	"google.golang.org/grpc/test/bufconn"
)

// TestLimitConns holds that a connection over the limit waits until one is closed, that
// closing one twice makes room once, and that Close ends the wait.
func TestLimitConns(t *testing.T) {
	inner := bufconn.Listen(1024)
	l := limitConns(inner, 2)
	type result struct {
		conn net.Conn
		err  error
	}
	accept := func() <-chan result {
		got := make(chan result, 1)
		go func() {
			c, err := l.Accept()
			got <- result{c, err}
		}()
		return got
	}
	dial := func() {
		t.Helper()
		c, err := inner.DialContext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	var held []net.Conn
	for range 2 {
		got := accept()
		dial()
		r := <-got
		if r.err != nil {
			t.Fatal(r.err)
		}
		held = append(held, r.conn)
	}
	if len(l.slots) != 2 {
		t.Fatalf("%d slots are taken, want both", len(l.slots))
	}
	waiting := accept()
	_ = held[0].Close()
	_ = held[0].Close()
	dial()
	if r := <-waiting; r.err != nil {
		t.Fatalf("no room after a connection was closed: %v", r.err)
	}
	if len(l.slots) != 2 {
		t.Errorf("%d slots are taken, want both again", len(l.slots))
	}
	waiting = accept()
	_ = l.Close()
	if r := <-waiting; !errors.Is(r.err, net.ErrClosed) {
		t.Errorf("a waiting Accept ended with %v, want net.ErrClosed", r.err)
	}
}

// socketConn is a connection that offers a socket.
type socketConn struct {
	net.Conn
	asked bool
}

func (c *socketConn) SyscallConn() (syscall.RawConn, error) {
	c.asked = true
	return nil, nil
}

// TestLimitedConnKeepsTheSocket holds that the segment clamp still reaches the socket of
// a connection that counts against the limit, and is told when there is none.
func TestLimitedConnKeepsTheSocket(t *testing.T) {
	inner := &socketConn{}
	var c net.Conn = &limitedConn{Conn: inner, release: func() {}}
	sc, ok := c.(syscall.Conn)
	if !ok {
		t.Fatal("a limited connection offers no socket, so the clamp passes it over")
	}
	if _, err := sc.SyscallConn(); err != nil || !inner.asked {
		t.Errorf("SyscallConn = %v, asked %v, want the connection's own", err, inner.asked)
	}
	none := &limitedConn{Conn: struct{ net.Conn }{}, release: func() {}}
	if _, err := none.SyscallConn(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("SyscallConn without a socket = %v, want ErrUnsupported", err)
	}
}
