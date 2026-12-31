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

package provider

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// fakeProbeNames is the resolver the cases below share.
var fakeProbeNames = map[string][]string{
	"local.example":    {"127.0.0.1"},
	"local6.example":   {"::1"},
	"mapped.example":   {"::ffff:127.0.0.1"},
	"mixed.example":    {"192.0.2.7", "127.0.0.1"},
	"remote.example":   {"192.0.2.7"},
	"twohomed.example": {"192.0.2.7", "192.0.2.8"},
	"empty.example":    {},
}

// nodeLANAddr is the address the fake node's interface holds.
const nodeLANAddr = "192.168.1.10"

// useFakeProbeNet replaces r's resolver and interface list, and returns the
// names looked up.
func useFakeProbeNet(r *runtimedRuntime) *[]string {
	var lookups []string
	r.probeTargets.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		lookups = append(lookups, host)
		names, ok := fakeProbeNames[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, a := range names {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	r.probeTargets.hostAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr(nodeLANAddr)}, nil
	}
	return &lookups
}

// TestProbeHostTargets drives every handler that takes a host over one table: what
// is refused, what is dialed, and that a name is looked up once and dialed by
// address.
func TestProbeHostTargets(t *testing.T) {
	const podIP = "10.0.0.5"
	for _, tc := range []struct {
		name        string
		host        string
		port        int32
		wantDials   []string // nil: nothing is dialed
		wantRefused bool
		wantLookups int
	}{
		{name: "IPv4 loopback", host: "127.0.0.1", port: 8080, wantRefused: true},
		{name: "IPv4 loopback outside .1", host: "127.1.2.3", port: 8080, wantRefused: true},
		{name: "IPv6 loopback", host: "::1", port: 8080, wantRefused: true},
		{name: "IPv4-mapped IPv6 loopback", host: "::ffff:127.0.0.1", port: 8080, wantRefused: true},
		{name: "IPv4 unspecified", host: "0.0.0.0", port: 8080, wantRefused: true},
		{name: "IPv6 unspecified", host: "::", port: 8080, wantRefused: true},
		{name: "IPv4 link-local", host: "169.254.1.1", port: 8080, wantRefused: true},
		{name: "IPv6 link-local", host: "fe80::1", port: 8080, wantRefused: true},
		{name: "IPv6 link-local with a zone", host: "fe80::1%en0", port: 8080, wantRefused: true},
		{name: "name resolving to loopback", host: "local.example", port: 8080, wantRefused: true, wantLookups: 1},
		{name: "name resolving to IPv6 loopback", host: "local6.example", port: 8080, wantRefused: true, wantLookups: 1},
		{name: "name resolving to mapped loopback", host: "mapped.example", port: 8080, wantRefused: true, wantLookups: 1},
		{name: "name with one loopback address", host: "mixed.example", port: 8080, wantRefused: true, wantLookups: 1},
		{name: "denied port on the node's own address", host: nodeLANAddr, port: deniedProbePort, wantRefused: true},
		{name: "other port on the node's own address", host: nodeLANAddr, port: 8080, wantDials: []string{nodeLANAddr + ":8080"}},
		{name: "denied port number on another host", host: "192.0.2.7", port: deniedProbePort, wantDials: []string{"192.0.2.7:12379"}},
		{name: "remote name is dialed by address", host: "remote.example", port: 8080, wantDials: []string{"192.0.2.7:8080"}, wantLookups: 1},
		{name: "remote name with two addresses", host: "twohomed.example", port: 8080, wantDials: []string{"192.0.2.7:8080", "192.0.2.8:8080"}, wantLookups: 1},
		{name: "unknown name", host: "missing.example", port: 8080, wantLookups: 1},
		{name: "name with no address", host: "empty.example", port: 8080, wantLookups: 1},
		{name: "port that would wrap onto the denied one", host: "192.0.2.7", port: 65536 + deniedProbePort},
		{name: "no host dials the pod", host: "", port: 8080, wantDials: []string{podIP + ":8080"}},
	} {
		httpGet := &corev1.HTTPGetAction{Host: tc.host, Port: intstr.FromInt32(tc.port)}
		tcpSocket := &corev1.TCPSocketAction{Host: tc.host, Port: intstr.FromInt32(tc.port)}
		for _, h := range []struct {
			name string
			run  func(*runtimedRuntime) error
		}{
			{"tcpSocket probe", func(r *runtimedRuntime) error {
				return r.buildCheck("uid", podIP, r.probeSeamsFor("uid", false), &corev1.Container{Name: "c0"},
					&corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: tcpSocket}})(context.Background(), 5*time.Second)
			}},
			{"httpGet probe", func(r *runtimedRuntime) error {
				return r.buildCheck("uid", podIP, r.probeSeamsFor("uid", false), &corev1.Container{Name: "c0"},
					&corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: httpGet}})(context.Background(), 5*time.Second)
			}},
			{"httpGet hook", func(r *runtimedRuntime) error {
				return r.runHook(context.Background(), "uid", podIP, "c0", nil,
					&corev1.LifecycleHandler{HTTPGet: httpGet}, 5*time.Second)
			}},
		} {
			t.Run(tc.name+"/"+h.name, func(t *testing.T) {
				r, rec := newDeniedPortRuntime(t)
				r.probeTransport = newProbeTransportOver(rec.dial)
				lookups := useFakeProbeNet(r)

				err := h.run(r)
				if err == nil {
					t.Fatal("err = nil; the recording dial never connects, so every case must fail")
				}
				if got := errors.Is(err, errProbeTargetRefused); got != tc.wantRefused {
					t.Errorf("refused = %v (err %v), want %v", got, err, tc.wantRefused)
				}
				if got := rec.dialed(); !slices.Equal(got, tc.wantDials) {
					t.Errorf("dialed %v, want %v", got, tc.wantDials)
				}
				if got := len(*lookups); got != tc.wantLookups {
					t.Errorf("looked up %v, want %d lookups", *lookups, tc.wantLookups)
				}
			})
		}
	}
}

// TestProbeHostDeniedPortFailsClosed pins that a denied port is refused when the
// node cannot list its own addresses.
func TestProbeHostDeniedPortFailsClosed(t *testing.T) {
	g := probeTargetGuard{
		hostAddrs:   func() ([]netip.Addr, error) { return nil, errors.New("no interface list") },
		deniedPorts: []uint32{deniedProbePort},
	}
	if _, err := g.resolve(context.Background(), "192.0.2.7", deniedProbePort); !errors.Is(err, errProbeTargetRefused) {
		t.Errorf("denied port: err = %v, want the refusal", err)
	}
	if _, err := g.resolve(context.Background(), "192.0.2.7", 8080); err != nil {
		t.Errorf("other port: err = %v, want nil", err)
	}
}

// TestProbeRedirectToLoopbackIsNotFollowed pins that an allowed host cannot send
// the node on to a loopback address: the 3xx is the result, and only the first
// request is made.
func TestProbeRedirectToLoopbackIsNotFollowed(t *testing.T) {
	r, _ := newDeniedPortRuntime(t)
	useFakeProbeNet(r)
	var requested []string
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requested = append(requested, req.URL.Host)
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"http://127.0.0.1:12379/metrics"}},
			Body:       http.NoBody,
		}, nil
	})
	r.probeTransport = rt
	httpGet := &corev1.HTTPGetAction{Host: "remote.example", Port: intstr.FromInt32(8080)}
	want := []string{"remote.example:8080"}

	check := r.buildCheck("uid", "10.0.0.5", probeSeams{dial: r.dial, transport: rt}, &corev1.Container{Name: "c0"},
		&corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: httpGet}})
	if err := check(context.Background(), 5*time.Second); err != nil {
		t.Errorf("probe: a 3xx answer is a success, got %v", err)
	}
	if !slices.Equal(requested, want) {
		t.Errorf("probe requested %v, want %v", requested, want)
	}

	requested = nil
	if err := r.runHook(context.Background(), "uid", "10.0.0.5", "c0", nil,
		&corev1.LifecycleHandler{HTTPGet: httpGet}, 5*time.Second); err != nil {
		t.Errorf("hook: a 3xx answer is a success, got %v", err)
	}
	if !slices.Equal(requested, want) {
		t.Errorf("hook requested %v, want %v", requested, want)
	}
}

// TestLifecycleTCPSocketHookIsNotDialed pins that a tcpSocket hook, which upstream
// does not run either, reaches no dial at all.
func TestLifecycleTCPSocketHookIsNotDialed(t *testing.T) {
	r, rec := newDeniedPortRuntime(t)
	err := r.runHook(context.Background(), "uid", "10.0.0.5", "c0", nil, &corev1.LifecycleHandler{
		TCPSocket: &corev1.TCPSocketAction{Host: "127.0.0.1", Port: intstr.FromInt32(deniedProbePort)},
	}, 5*time.Second)
	if err != nil {
		t.Errorf("err = %v, want nil", err)
	}
	if got := rec.dialed(); len(got) != 0 {
		t.Errorf("dialed %v, want no dial", got)
	}
}
