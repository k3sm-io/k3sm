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

package aggregated

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// TestEndpointCheck holds which endpoints a Service can point at.
func TestEndpointCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Endpoint)
		ok   bool
		addr bool // the refusal is ErrNoEndpoint
	}{
		{"a mesh address", func(*Endpoint) {}, true, false},
		{"an IPv6 address", func(e *Endpoint) { e.Address = netip.MustParseAddr("fd00::1") }, true, false},
		{"no address", func(e *Endpoint) { e.Address = netip.Addr{} }, false, true},
		{"loopback", func(e *Endpoint) { e.Address = netip.MustParseAddr("127.0.0.1") }, false, true},
		{"unspecified", func(e *Endpoint) { e.Address = netip.IPv4Unspecified() }, false, true},
		{"link local", func(e *Endpoint) { e.Address = netip.MustParseAddr("169.254.0.1") }, false, true},
		{"no node", func(e *Endpoint) { e.Node = "" }, false, false},
		{"port zero", func(e *Endpoint) { e.Port = 0 }, false, false},
		{"port too large", func(e *Endpoint) { e.Port = 65536 }, false, false},
		{"no CA", func(e *Endpoint) { e.CABundle = nil }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := Endpoint{Node: "mac-1", Address: netip.MustParseAddr("100.64.0.1"), Port: 6460, CABundle: []byte("pem")}
			tc.edit(&e)
			err := e.Check()
			if (err == nil) != tc.ok || errors.Is(err, ErrNoEndpoint) != tc.addr {
				t.Fatalf("Check = %v, want ok %v, ErrNoEndpoint %v", err, tc.ok, tc.addr)
			}
		})
	}
}

// TestAPIsKeepsOrderAndIsACopy holds that a caller cannot change the list. It puts
// back what the build registered.
func TestAPIsKeepsOrderAndIsACopy(t *testing.T) {
	built := APIs()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		apis = built
	})
	Register(API{Name: "one"})
	Register(API{Name: "two"})
	APIs()[len(built)].Name = "changed"
	got := APIs()[len(built):]
	if len(got) != 2 || got[0].Name != "one" || got[1].Name != "two" {
		t.Fatalf("APIs = %+v, want one and two", got)
	}
}

// TestDeclare holds that a group counts as declared once Declare has returned it, and
// not by being on the list.
func TestDeclare(t *testing.T) {
	built := APIs()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		apis = built
		delete(declared, "one.test")
	})
	Register(API{Name: "one", Group: "one.test"})
	if Declared("one.test") {
		t.Error("a registered group is declared before Declare")
	}
	if got := Declare(); !slices.Contains(got, "one.test") || len(got) != len(built)+1 {
		t.Errorf("Declare = %q, want the group of every API", got)
	}
	if !Declared("one.test") || Declared("two.test") {
		t.Error("want one.test declared and two.test not")
	}
}
