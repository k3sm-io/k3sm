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
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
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

// The addresses the fake node's interfaces hold besides 127.0.0.1.
const (
	nodeLANAddr    = "192.168.1.10" // the node IP newDeniedPortRuntime configures
	nodeSecondAddr = "192.168.1.11" // another address of the node, not its node IP
	podAliasAddr   = "10.0.0.5"     // a pod's own address, aliased on lo0
)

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
	r.probeTargets.hostAddrs = func() ([]hostAddr, error) {
		return []hostAddr{
			{addr: netip.MustParseAddr("127.0.0.1")},
			{addr: netip.MustParseAddr(podAliasAddr), alias: true},
			{addr: netip.MustParseAddr(nodeLANAddr)},
			{addr: netip.MustParseAddr(nodeSecondAddr)},
		}, nil
	}
	return &lookups
}

// TestProbeHostTargets drives every handler that takes a host over one table: what
// is refused, what is dialed, and that a name is looked up once and dialed by
// address.
func TestProbeHostTargets(t *testing.T) {
	const podIP = podAliasAddr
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
		{name: "zoned IPv6 link-local, denied port", host: "fe80::1%en0", port: deniedProbePort, wantRefused: true},
		{name: "zoned IPv6 unspecified on lo0", host: "::%lo0", port: 8080, wantRefused: true},
		{name: "zoned IPv6 unspecified on lo0, denied port", host: "::%lo0", port: deniedProbePort, wantRefused: true},
		{name: "zoned IPv6 unspecified on en0", host: "::%en0", port: 8080, wantRefused: true},
		{name: "zoned IPv6 unspecified on en0, denied port", host: "::%en0", port: deniedProbePort, wantRefused: true},
		{name: "zoned IPv6 loopback", host: "::1%lo0", port: 8080, wantRefused: true},
		{name: "zoned IPv6 loopback, denied port", host: "::1%lo0", port: deniedProbePort, wantRefused: true},
		{name: "zoned global address is dialed without its zone", host: "2001:db8::7%en0", port: 8080, wantDials: []string{"[2001:db8::7]:8080"}},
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
				return r.runHook(context.Background(), "uid", podIP, "c0", nil, nil,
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
		hostAddrs:   func() ([]hostAddr, error) { return nil, errors.New("no interface list") },
		deniedPorts: []uint32{deniedProbePort},
	}
	if _, err := g.resolve(context.Background(), "192.0.2.7", deniedProbePort); !errors.Is(err, errProbeTargetRefused) {
		t.Errorf("denied port: err = %v, want the refusal", err)
	}
	if _, err := g.resolve(context.Background(), "192.0.2.7", 8080); err != nil {
		t.Errorf("other port: err = %v, want nil", err)
	}
	if !g.deniedOnPodAddr(podAliasAddr, deniedProbePort) {
		t.Error("no host, denied port: allowed, want it refused")
	}
	if g.deniedOnPodAddr(podAliasAddr, 8080) {
		t.Error("no host, other port: refused, want it allowed")
	}
}

// TestProbePodAddressTargets covers a probe or hook that names no host: a denied
// port is refused where the pod shares its address with the node, and nothing else
// changes, loopback included.
func TestProbePodAddressTargets(t *testing.T) {
	const denied = "12379"
	for _, tc := range []struct {
		name     string
		podIP    string
		port     int32
		wantDial string // empty: refused, nothing is dialed
	}{
		{name: "loopback pod address, denied port", podIP: "127.0.0.1", port: deniedProbePort},
		{name: "node IP as pod address, denied port", podIP: nodeLANAddr, port: deniedProbePort},
		{name: "another node address as pod address, denied port", podIP: nodeSecondAddr, port: deniedProbePort},
		{name: "loopback pod address, other port", podIP: "127.0.0.1", port: 8080, wantDial: "127.0.0.1:8080"},
		{name: "node IP as pod address, other port", podIP: nodeLANAddr, port: 8080, wantDial: nodeLANAddr + ":8080"},
		{name: "own pod address aliased on lo0, denied port", podIP: podAliasAddr, port: deniedProbePort, wantDial: podAliasAddr + ":" + denied},
		{name: "own pod address on no interface, denied port", podIP: "10.0.0.6", port: deniedProbePort, wantDial: "10.0.0.6:" + denied},
	} {
		httpGet := &corev1.HTTPGetAction{Port: intstr.FromInt32(tc.port)}
		probe := func(h corev1.ProbeHandler) func(*runtimedRuntime) error {
			return func(r *runtimedRuntime) error {
				return r.buildCheck("uid", tc.podIP, r.probeSeamsFor("uid", false), &corev1.Container{Name: "c0"},
					&corev1.Probe{ProbeHandler: h})(context.Background(), 5*time.Second)
			}
		}
		for _, h := range []struct {
			name string
			run  func(*runtimedRuntime) error
		}{
			{"tcpSocket probe", probe(corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(tc.port)}})},
			{"httpGet probe", probe(corev1.ProbeHandler{HTTPGet: httpGet})},
			{"grpc probe", probe(corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Port: tc.port}})},
			{"httpGet hook", func(r *runtimedRuntime) error {
				return r.runHook(context.Background(), "uid", tc.podIP, "c0", nil, nil,
					&corev1.LifecycleHandler{HTTPGet: httpGet}, 5*time.Second)
			}},
		} {
			t.Run(tc.name+"/"+h.name, func(t *testing.T) {
				r, rec := newDeniedPortRuntime(t)
				r.probeTransport = newProbeTransportOver(rec.dial)
				useFakeProbeNet(r)

				err := h.run(r)
				if err == nil {
					t.Fatal("err = nil; the recording dial never connects, so every case must fail")
				}
				if got, want := errors.Is(err, errProbeTargetRefused), tc.wantDial == ""; got != want {
					t.Errorf("refused = %v (err %v), want %v", got, err, want)
				}
				got := rec.dialed()
				if tc.wantDial == "" {
					if len(got) != 0 {
						t.Errorf("dialed %v, want no dial", got)
					}
					return
				}
				// gRPC may retry a failed connect within the attempt, so the count is
				// not fixed; every dial must still go to the pod.
				if len(got) == 0 || slices.ContainsFunc(got, func(a string) bool { return a != tc.wantDial }) {
					t.Errorf("dialed %v, want only %s", got, tc.wantDial)
				}
			})
		}
	}
}

// TestProbeSplitsItsTimeoutAcrossAddresses pins that a name whose first address
// never answers still reaches the second one, and that the whole attempt ends at
// the probe's timeout. The bubble's clock is virtual, so the times are exact.
func TestProbeSplitsItsTimeoutAcrossAddresses(t *testing.T) {
	const (
		first   = "192.0.2.7:8080"
		second  = "192.0.2.8:8080"
		timeout = 2 * time.Second
	)
	for _, tc := range []struct {
		name         string
		secondHangs  bool
		wantDuration time.Duration
	}{
		{name: "second address refuses", wantDuration: timeout / 2},
		{name: "neither address answers", secondHangs: true, wantDuration: timeout},
	} {
		for _, handler := range []string{"tcpSocket", "httpGet"} {
			t.Run(tc.name+"/"+handler, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					start := time.Now()
					var mu sync.Mutex
					dials := map[string]time.Duration{}
					dial := func(ctx context.Context, _, address string) (net.Conn, error) {
						mu.Lock()
						dials[address] = time.Since(start)
						mu.Unlock()
						if address == second && !tc.secondHangs {
							return nil, errRecordedDial
						}
						<-ctx.Done()
						return nil, ctx.Err()
					}
					g := probeTargetGuard{lookup: func(context.Context, string) ([]netip.Addr, error) {
						return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")}, nil
					}}
					check := tcpProbe(pinnedDial(dial), "twohomed.example", 8080)
					if handler == "httpGet" {
						check = httpProbe(newProbeTransportOver(dial), "HTTP", "twohomed.example", 8080, "/", nil)
					}

					err := g.guard("twohomed.example", 8080, check)(context.Background(), timeout)
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("err = %v, want the timeout of the first address", err)
					}
					if got := time.Since(start); got != tc.wantDuration {
						t.Errorf("the attempt took %v, want %v", got, tc.wantDuration)
					}
					synctest.Wait()
					mu.Lock()
					defer mu.Unlock()
					want := map[string]time.Duration{first: 0, second: timeout / 2}
					if !maps.Equal(dials, want) {
						t.Errorf("dials by start time = %v, want %v", dials, want)
					}
				})
			})
		}
	}
}

// TestProbeConnectsToTheSecondAddress pins that a connection to a later address
// is a success once an earlier one used up its share of the timeout.
func TestProbeConnectsToTheSecondAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = server.Close() }()
		dial := func(ctx context.Context, _, address string) (net.Conn, error) {
			if address == "192.0.2.8:8080" {
				return client, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		g := probeTargetGuard{lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")}, nil
		}}
		err := g.guard("twohomed.example", 8080, tcpProbe(pinnedDial(dial), "twohomed.example", 8080))(context.Background(), 2*time.Second)
		if err != nil {
			t.Errorf("err = %v, want nil: the second address answers", err)
		}
	})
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
	if err := r.runHook(context.Background(), "uid", "10.0.0.5", "c0", nil, nil,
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
	err := r.runHook(context.Background(), "uid", "10.0.0.5", "c0", nil, nil, &corev1.LifecycleHandler{
		TCPSocket: &corev1.TCPSocketAction{Host: "127.0.0.1", Port: intstr.FromInt32(deniedProbePort)},
	}, 5*time.Second)
	if err != nil {
		t.Errorf("err = %v, want nil", err)
	}
	if got := rec.dialed(); len(got) != 0 {
		t.Errorf("dialed %v, want no dial", got)
	}
}

// TestProbeTargetRefusedEvent pins what the pod's owner sees of a refusal: one
// Warning Event per container, with the fixed message, however often its probe is
// retried, and none for a probe that failed for another reason.
func TestProbeTargetRefusedEvent(t *testing.T) {
	const want = "Warning ProbeTargetRefused probe target is not allowed: the host is a node-local address"
	port := intstr.FromInt32(deniedProbePort)
	refusedHook := &corev1.LifecycleHandler{HTTPGet: &corev1.HTTPGetAction{Host: "127.0.0.1", Port: port}}
	pod := probePod("refused",
		corev1.Container{
			Name:    "c0",
			Command: []string{"/web"},
			ReadinessProbe: &corev1.Probe{
				ProbeHandler:        corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Host: "127.0.0.1", Port: port}},
				InitialDelaySeconds: 3600, // the clock is never stepped: the loop itself never probes
			},
		},
		corev1.Container{Name: "c1", Command: []string{"/web"}},
		corev1.Container{Name: "c2", Command: []string{"/web"}},
	)
	r, _, _, _, rec := newCrashFake(t, pod)
	t.Cleanup(func() { _ = r.DeletePod(context.Background(), pod) })
	id := string(pod.UID)
	refusals := func() []string { return drainEventsWithReason(rec.Events, reasonProbeTargetRefused) }

	r.mu.Lock()
	pr := r.probers[id]
	r.mu.Unlock()
	if pr == nil {
		t.Fatal("no prober was started for the pod")
	}
	check := pr.monitors["c0"].readiness.check
	for range 3 {
		if err := check(context.Background(), time.Second); !errors.Is(err, errProbeTargetRefused) {
			t.Fatalf("check: err = %v, want the refusal", err)
		}
	}
	if got := refusals(); !slices.Equal(got, []string{want}) {
		t.Errorf("after three refused probes: events = %q, want one %q", got, want)
	}

	for range 2 {
		if err := r.runHook(context.Background(), id, podAliasAddr, "c1", nil, nil, refusedHook, time.Second); !errors.Is(err, errProbeTargetRefused) {
			t.Fatalf("hook: err = %v, want the refusal", err)
		}
	}
	if got := refusals(); !slices.Equal(got, []string{want}) {
		t.Errorf("after a second container's hook was refused twice: events = %q, want one %q", got, want)
	}

	r.recordTargetRefused(id, "c2", errRecordedDial)
	r.recordTargetRefused("no-such-pod", "c0", errProbeTargetRefused)
	if got := refusals(); len(got) != 0 {
		t.Errorf("an ordinary failure or an unknown pod recorded %q, want none", got)
	}
}
