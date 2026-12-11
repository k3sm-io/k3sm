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
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/keystore/socket"
	"k3sm.io/runtimed/pkg/keystorepaths"
)

// TestRunServerDoesNotServeKeystoreSocket pins that this release does not
// serve the keystore's user socket: nothing in server.go calls
// startKeystoreSocket, and runServer defers no keystore-socket step, while
// keystore delivery still starts.
func TestRunServerDoesNotServeKeystoreSocket(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "server.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var run *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "runServer" {
			run = fd
		}
	}
	if run == nil {
		t.Fatal("no runServer in server.go")
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "startKeystoreSocket" {
				t.Errorf("server.go calls startKeystoreSocket at %s", fset.Position(c.Pos()))
			}
		}
		return true
	})
	var steps []string
	ast.Inspect(run.Body, func(n ast.Node) bool {
		ds, ok := n.(*ast.DeferStmt)
		if !ok {
			return true
		}
		if id, ok := ds.Call.Fun.(*ast.Ident); !ok || id.Name != "timedTeardownStep" || len(ds.Call.Args) != 3 {
			return true
		}
		if lit, ok := ds.Call.Args[1].(*ast.BasicLit); ok {
			name, _ := strconv.Unquote(lit.Value)
			steps = append(steps, name)
		}
		return true
	})
	var delivery bool
	for _, s := range steps {
		switch s {
		case "keystore-socket":
			t.Errorf("runServer defers a keystore-socket step; steps %q", steps)
		case "keystore-delivery":
			delivery = true
		}
	}
	if !delivery {
		t.Errorf("runServer defers no keystore-delivery step; steps %q", steps)
	}
}

// A process launchd did not start as the server's job (this test) gets no
// activated socket: the production source refuses with ErrNotActivated and
// binds nothing, which keeps the user scope off as the listening socket
// being unavailable.
func TestKeystoreSocketListenerOffOutsideLaunchd(t *testing.T) {
	ln, err := keystoreSocketListener("/var/lib/k3sm/server")(context.Background())
	if ln != nil {
		_ = ln.Close()
		t.Fatal("a listener outside the launchd job")
	}
	if !errors.Is(err, socket.ErrNotActivated) {
		t.Fatalf("got %v, want ErrNotActivated", err)
	}
}

// The path the server requires of launchd's descriptor is the one the
// dormant Sockets entry names (install's keystoreSocketsEntry, from
// keystorepaths.SocketPath of the data root); the server plist of this
// release names no socket at all.
func TestKeystoreSocketPathIsTheEntrys(t *testing.T) {
	want := keystoreSocketPath("/var/lib/k3sm/server")
	if want != "/var/lib/k3sm/keystore-sock/keys.sock" || want != keystorepaths.SocketPath(install.DefaultDataRoot) {
		t.Fatalf("the server requires %s, want the entry's %s", want, keystorepaths.SocketPath(install.DefaultDataRoot))
	}
	if plist := string(install.ServerPlist(install.Config{})); strings.Contains(plist, want) {
		t.Fatalf("the server plist names %s; this release serves no keystore socket", want)
	}
}

// The holder records the first work dir; a source asked for another one
// refuses, terminally, without asking launchd, and never hands out the
// first one's listener.
func TestKeystoreActivationHolderRefusesAnotherWorkDir(t *testing.T) {
	var h keystoreActivationHolder
	first := &countingActivator{}
	if h.source("/var/lib/k3sm/server", first) == nil {
		t.Fatal("the first work dir's source")
	}
	other := &countingActivator{}
	ln, err := h.source("/Volumes/other/server", other)(context.Background())
	var ae *socket.ActivationError
	if ln != nil || !errors.Is(err, errActivationWorkDir) || !errors.As(err, &ae) || ae.Reason != socket.OffActivatedWrong {
		t.Fatalf("another work dir: %v, %v; want errActivationWorkDir as OffActivatedWrong", ln, err)
	}
	if first.calls != 0 || other.calls != 0 {
		t.Fatalf("launchd asked %d and %d times; a refused work dir asks it nothing", first.calls, other.calls)
	}
	if _, err := h.source("/var/lib/k3sm/server/", nil)(context.Background()); errors.Is(err, errActivationWorkDir) {
		t.Fatalf("the first work dir, spelled with a trailing slash: %v", err)
	}
	if first.calls != 1 {
		t.Fatalf("the first work dir's source asked launchd %d times, want 1 (its own activator)", first.calls)
	}
}

// countingActivator counts its calls and answers ESRCH, as launchd does a
// process that is not the job.
type countingActivator struct{ calls int }

func (a *countingActivator) Activate(string) ([]int, error) {
	a.calls++
	return nil, unix.ESRCH
}
