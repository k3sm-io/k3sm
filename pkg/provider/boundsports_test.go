//go:build k3sm_flag_namespace_bounds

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
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/record"
	testclock "k8s.io/utils/clock/testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/k3sm/pkg/provider/vkadapter"
	"k3sm.io/runtimed/pkg/sandbox"
)

func init() { wantBoundsStampHooks = true }

// boundsStampedPod is a pod whose bounds stamp has the value stamp points to. A nil stamp
// leaves the pod without the annotation.
func boundsStampedPod(stamp *string) *corev1.Pod {
	pod := runtimedPod("default", "web")
	if stamp != nil {
		pod.Annotations = map[string]string{"k3sm.io/pod-bounds": *stamp}
	}
	return pod
}

// boundedPortsRuntime is a runtime over root that denies every pod port 2379 and a stamped
// pod four ports more, given out of order and with one repeated.
func boundedPortsRuntime(t *testing.T, root string) (*runtimedRuntime, *fakeRuntimeServer) {
	t.Helper()
	f := newFakeRuntimeServer()
	return newRuntimedWith(f, RuntimedConfig{
		NodeName: "n", NodeIP: "192.168.1.10",
		Root: root, PodLogsDir: t.TempDir(),
		DeniedLocalPorts:  []int{2379},
		BoundedLocalPorts: []int{10259, 10250, 9345, 10257, 10250},
	}, nil, nil), f
}

// TestBoundedPodDeniedControlPlanePorts pins that a pod with the bounds stamp, and no
// other, is denied the node's control-plane ports: in its box, and in the sandbox profile
// the runtime's generator renders from that box. A stamp the node does not know stops the
// pod.
func TestBoundedPodDeniedControlPlanePorts(t *testing.T) {
	const unknownValue = "annotation k3sm.io/pod-bounds has an unknown value"
	nodeWide := []uint32{2379}
	bounded := []uint32{2379, 9345, 10250, 10257, 10259}

	for _, tc := range []struct {
		name    string
		stamp   *string
		want    []uint32
		wantErr string
	}{
		{"stamped", ptr("v1"), bounded, ""},
		{"no stamp", nil, nodeWide, ""},
		{"empty value", ptr(""), nil, unknownValue},
		{"unknown value", ptr("v2"), nil, unknownValue},
		{"value in another case", ptr("V1"), nil, unknownValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The generator takes no root that does not hold the pod's data volume, so
			// both are given the same one. Nothing is written there.
			const root = "/opt/k3sm-lab/data"
			r, _ := boundedPortsRuntime(t, root)
			box, err := r.buildBox(context.Background(), boundsStampedPod(tc.stamp), "192.168.1.10")
			if errText(err) != tc.wantErr {
				t.Fatalf("buildBox error = %q, want %q", errText(err), tc.wantErr)
			}
			if tc.wantErr != "" {
				return
			}
			sp := box.GetSandboxProfile()
			if got := sp.GetDeniedLocalPorts(); !slices.Equal(got, tc.want) {
				t.Errorf("DeniedLocalPorts = %v, want %v", got, tc.want)
			}
			again, err := r.buildBox(context.Background(), boundsStampedPod(tc.stamp), "192.168.1.10")
			if err != nil {
				t.Fatalf("second buildBox: %v", err)
			}
			if !proto.Equal(sp, again.GetSandboxProfile()) {
				t.Errorf("two builds of one pod differ: %v, %v", sp, again.GetSandboxProfile())
			}

			profile, err := sandbox.Generate(sp, sandbox.GenerateOptions{
				Posture: sandbox.Posture{WorkDir: root},
				PodIP:   "192.168.1.10",
			})
			if err != nil {
				t.Fatalf("sandbox.Generate: %v", err)
			}
			if err := sandbox.ValidateNetworkScope(sp, profile); err != nil {
				t.Errorf("ValidateNetworkScope: %v", err)
			}
			assertPortDenies(t, profile, tc.want)
		})
	}

	t.Run("ports already on the profile stay", func(t *testing.T) {
		r := &runtimedRuntime{boundedLocalPorts: []uint32{10250}}
		sp := &runtimev1.SandboxProfile{DeniedLocalPorts: []uint32{9999, 10250}}
		if err := r.stampBoundedPortDenies(boundsStampedPod(ptr("v1")), sp); err != nil {
			t.Fatalf("stampBoundedPortDenies: %v", err)
		}
		if got, want := sp.GetDeniedLocalPorts(), []uint32{9999, 10250}; !slices.Equal(got, want) {
			t.Errorf("DeniedLocalPorts = %v, want %v", got, want)
		}
	})

	t.Run("nil profile", func(t *testing.T) {
		r := &runtimedRuntime{boundedLocalPorts: []uint32{10250}}
		if err := r.stampBoundedPortDenies(boundsStampedPod(ptr("v1")), nil); err != nil {
			t.Errorf("stampBoundedPortDenies on a nil profile = %v, want nil", err)
		}
	})

	// The refusal reaches the pod's owner as it is worded, and the runtime gets no pod.
	t.Run("create", func(t *testing.T) {
		r, f := boundedPortsRuntime(t, t.TempDir())
		err := r.CreatePod(context.Background(), boundsStampedPod(ptr("v2")))
		if want := "translate pod default/web: " + unknownValue; errText(err) != want {
			t.Errorf("CreatePod error = %q, want %q", errText(err), want)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if n := len(f.created); n != 0 {
			t.Errorf("the runtime was sent %d pods, want none", n)
		}
	})
}

// TestNoBoundsStampWithoutHooks pins that a node without the hooks ignores the bounds
// stamp, even with bounded ports configured: the pod is translated as one without it, the
// node dials for it as for any other, and no label is advertised.
func TestNoBoundsStampWithoutHooks(t *testing.T) {
	clearStampHooks(t)
	r := newRuntimedWith(newFakeRuntimeServer(), RuntimedConfig{
		NodeName: "n", NodeIP: "192.168.1.10",
		Root: t.TempDir(), PodLogsDir: t.TempDir(),
		DeniedLocalPorts:  []int{2379},
		BoundedLocalPorts: []int{10250},
	}, nil, nil)
	build := func(annotations map[string]string) *runtimev1.PodBox {
		t.Helper()
		pod := runtimedPod("default", "web")
		pod.Annotations = annotations
		box, err := r.buildBox(context.Background(), pod, "192.168.1.10")
		if err != nil {
			t.Fatalf("buildBox with annotations %v: %v", annotations, err)
		}
		return box
	}

	plain := build(nil)
	for _, value := range []string{"v1", "", "other"} {
		stamped := build(map[string]string{boundsStampAnnotation: value})
		// The box carries every annotation of its pod; nothing else may differ.
		delete(stamped.Annotations, boundsStampAnnotation)
		if !proto.Equal(stamped, plain) {
			t.Errorf("box of a pod stamped %q = %v, want the unstamped pod's %v", value, stamped, plain)
		}
	}
	if got := addedNodeLabels(t, NewVKProvider(r, "mac-0")); len(got) != 0 {
		t.Errorf("the provider added the node labels %v, want none", got)
	}
	stamped := runtimedPod("default", "web")
	stamped.Annotations = map[string]string{boundsStampAnnotation: "v1"}
	if got := r.boundedPortsOf(stamped); len(got) != 0 {
		t.Errorf("boundedPortsOf a stamped pod = %v, want none", got)
	}
}

// TestNoBoundedPortsRefusesBoundedPod pins that a node given no bounded port refuses a
// stamped pod, rather than run it without the denies, and still runs any other pod.
func TestNoBoundedPortsRefusesBoundedPod(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stamp *string
		want  string
	}{
		{"stamped", ptr("v1"), "translate pod default/web: this node cannot run a pod of a namespace with pod bounds"},
		{"no stamp", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, f := newRuntimedFake(t)
			err := r.CreatePod(context.Background(), boundsStampedPod(tc.stamp))
			if errText(err) != tc.want {
				t.Errorf("CreatePod error = %q, want %q", errText(err), tc.want)
			}
			wantSent := 0
			if tc.want == "" {
				wantSent = 1
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if n := len(f.created); n != wantSent {
				t.Errorf("the runtime was sent %d pods, want %d", n, wantSent)
			}
		})
	}
}

// TestBoundedPodProbeTargets pins that a probe or httpGet hook of a pod with the bounds
// stamp is not dialed at a bounded port on any address of the node, the pod's own
// included, and that the pod's stamp changes nothing else. Each handler is reached from
// the pod, the way the node reaches it. A stamp the node does not know counts as one.
func TestBoundedPodProbeTargets(t *testing.T) {
	const boundedPort = 10250
	for _, tc := range []struct {
		name     string
		stamp    *string
		host     string
		port     int32
		wantDial string // empty: refused, nothing is dialed
	}{
		{"stamped, node address, bounded port", ptr("v1"), nodeLANAddr, boundedPort, ""},
		{"stamped, second node address, bounded port", ptr("v1"), nodeSecondAddr, boundedPort, ""},
		{"stamped, no host, bounded port", ptr("v1"), "", boundedPort, ""},
		{"stamped, node address, node-wide port", ptr("v1"), nodeLANAddr, deniedProbePort, ""},
		{"stamped, node address, other port", ptr("v1"), nodeLANAddr, 8080, nodeLANAddr + ":8080"},
		{"stamped, no host, other port", ptr("v1"), "", 8080, podAliasAddr + ":8080"},
		{"stamped, another host, bounded port", ptr("v1"), "192.0.2.7", boundedPort, "192.0.2.7:10250"},
		{"unknown stamp, node address, bounded port", ptr("v2"), nodeLANAddr, boundedPort, ""},
		{"unknown stamp, no host, bounded port", ptr("v2"), "", boundedPort, ""},
		{"no stamp, node address, bounded port", nil, nodeLANAddr, boundedPort, nodeLANAddr + ":10250"},
		{"no stamp, no host, bounded port", nil, "", boundedPort, podAliasAddr + ":10250"},
		{"no stamp, node address, node-wide port", nil, nodeLANAddr, deniedProbePort, ""},
	} {
		port := intstr.FromInt32(tc.port)
		httpGet := &corev1.HTTPGetAction{Host: tc.host, Port: port}
		// probe runs the readiness check the pod's prober would run.
		probe := func(h corev1.ProbeHandler) func(*testing.T, *runtimedRuntime, *corev1.Pod) {
			return func(t *testing.T, r *runtimedRuntime, pod *corev1.Pod) {
				// The clock is never stepped, so the prober itself never probes.
				r.clk = testclock.NewFakeClock(time.Unix(10000, 0))
				pod.Spec.Containers[0].ReadinessProbe = &corev1.Probe{ProbeHandler: h, InitialDelaySeconds: 3600}
				r.startProber(pod, podAliasAddr)
				r.mu.Lock()
				pr := r.probers[string(pod.UID)]
				r.mu.Unlock()
				if pr == nil {
					t.Fatal("no prober was started for the pod")
				}
				defer pr.stop()
				if err := pr.monitors["c0"].readiness.check(context.Background(), 5*time.Second); err == nil {
					t.Error("check: err = nil; the recording dial never connects, so every case must fail")
				}
			}
		}
		type handler struct {
			name string
			run  func(*testing.T, *runtimedRuntime, *corev1.Pod)
		}
		handlers := []handler{
			{"tcpSocket probe", probe(corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Host: tc.host, Port: port}})},
			{"httpGet probe", probe(corev1.ProbeHandler{HTTPGet: httpGet})},
			{"preStop hook", func(_ *testing.T, r *runtimedRuntime, pod *corev1.Pod) {
				pod.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{HTTPGet: httpGet}}
				r.runPreStop(context.Background(), pod)
			}},
			{"postStart hook", func(t *testing.T, r *runtimedRuntime, pod *corev1.Pod) {
				pod.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{HTTPGet: httpGet}}
				// The hook runs in its own goroutine; the bubble ends when it has.
				synctest.Test(t, func(*testing.T) {
					r.runPostStart(&podTrack{pod: pod}, pod, podAliasAddr)
					synctest.Wait()
				})
			}},
		}
		if tc.host == "" {
			handlers = append(handlers, handler{"grpc probe", probe(corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Port: tc.port}})})
		}
		for _, h := range handlers {
			t.Run(tc.name+"/"+h.name, func(t *testing.T) {
				r := newRuntimedWith(newFakeRuntimeServer(), RuntimedConfig{
					NodeName: "n", NodeIP: nodeLANAddr,
					Root: t.TempDir(), PodLogsDir: t.TempDir(),
					DeniedLocalPorts:  []int{deniedProbePort},
					BoundedLocalPorts: []int{boundedPort},
				}, nil, nil)
				rec := &dialRecorder{}
				r.dial = rec.dial
				// The hooks' transport has its own dialer; route it to the recorder.
				r.probeTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					_, err := pinnedDial(rec.dial)(req.Context(), "tcp", req.URL.Host)
					return nil, err
				})
				useFakeProbeNet(r)
				pod := boundsStampedPod(tc.stamp)
				pod.Status.PodIP = podAliasAddr

				h.run(t, r, pod)

				var want []string
				if tc.wantDial != "" {
					want = []string{tc.wantDial}
				}
				// gRPC may retry a failed connect within the attempt.
				if got := slices.Compact(rec.dialed()); !slices.Equal(got, want) {
					t.Errorf("dialed %v, want %v", got, want)
				}
			})
		}
	}
}

// portForwardRuntime counts the port-forwards that reach the runtime.
type portForwardRuntime struct {
	*fakeRuntimeServer
	forwards int
}

func (f *portForwardRuntime) PortForward(runtimev1.Runtime_PortForwardServer) error {
	f.forwards++
	return nil
}

// TestBoundedPodPortForward pins that a port-forward to a bounded port of a stamped pod is
// refused before the runtime, which would dial it outside the pod's sandbox. A stamp the
// node does not know counts as one.
func TestBoundedPodPortForward(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stamp   *string
		port    int32
		refused bool
	}{
		{"stamped, bounded port", ptr("v1"), 10250, true},
		{"stamped, other port", ptr("v1"), 8080, false},
		{"unknown stamp, bounded port", ptr("v2"), 10250, true},
		{"no stamp, bounded port", nil, 10250, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f := &portForwardRuntime{fakeRuntimeServer: newFakeRuntimeServer()}
			r := newRuntimedWith(f, RuntimedConfig{
				NodeName: "n", NodeIP: "192.168.1.10",
				Root: t.TempDir(), PodLogsDir: t.TempDir(),
				BoundedLocalPorts: []int{10250},
			}, nil, nil)
			pod := boundsStampedPod(nil)
			if err := r.CreatePod(ctx, pod); err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			t.Cleanup(func() { _ = r.DeletePod(ctx, pod) })
			// The create refuses an unknown stamp, so the tracked pod gets its stamp after it.
			r.mu.Lock()
			r.track[string(pod.UID)].pod = boundsStampedPod(tc.stamp)
			r.mu.Unlock()
			stream, client := net.Pipe()
			_ = client.Close() // the client sends nothing
			defer func() { _ = stream.Close() }()

			err := r.PortForward(ctx, pod.Namespace, pod.Name, tc.port, stream)

			wantErr, wantForwards := "", 1
			if tc.refused {
				wantErr, wantForwards = "port-forward refused: this port is not available through this pod", 0
			}
			if errText(err) != wantErr {
				t.Errorf("PortForward error = %q, want %q", errText(err), wantErr)
			}
			if f.forwards != wantForwards {
				t.Errorf("the runtime was asked for %d forwards, want %d", f.forwards, wantForwards)
			}
		})
	}
}

// assertPortDenies fails t unless profile denies outbound connects to exactly the ports in
// want, one line each, after every network allow: the last rule that matches decides, so a
// deny above an allow does nothing.
func assertPortDenies(t *testing.T, profile string, want []uint32) {
	t.Helper()
	lastAllow := -1
	denies := map[string]int{} // line -> times seen
	first := -1
	for i, raw := range strings.Split(profile, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "(allow network"):
			lastAllow = i
		case strings.HasPrefix(line, "(deny network-outbound (remote ip "):
			denies[line]++
			if first < 0 {
				first = i
			}
		}
	}
	wantDenies := map[string]int{}
	for _, port := range want {
		wantDenies[fmt.Sprintf(`(deny network-outbound (remote ip "localhost:%d"))`, port)] = 1
	}
	if !maps.Equal(denies, wantDenies) {
		t.Errorf("port denies = %v, want %v", denies, wantDenies)
	}
	if lastAllow < 0 {
		t.Errorf("the profile has no network allow:\n%s", profile)
	}
	if first < lastAllow {
		t.Errorf("a port deny at line %d precedes the network allow at line %d", first, lastAllow)
	}
	// The cluster API and registry, by Service and by listener, and cluster DNS.
	for _, port := range []int{443, 53, 6444, 6450} {
		if strings.Contains(profile, fmt.Sprintf(`:%d"`, port)) {
			t.Errorf("the profile names port %d, which a stamped pod must still reach", port)
		}
	}
}

// TestBoundsStampNodeLabels pins that a node which enforces the bounds stamp says so
// beside the signature stamp's label, that one with no bounded port to enforce it with does
// not, and that one with the hostprocess runtime, which applies no sandbox, says neither.
func TestBoundsStampNodeLabels(t *testing.T) {
	r, _ := boundedPortsRuntime(t, t.TempDir())
	unconfigured, _ := newRuntimedFake(t)
	for _, tc := range []struct {
		name     string
		provider vkadapter.Provider
		want     map[string]string
	}{
		{"runtimed", NewVKProvider(r, "mac-0"), map[string]string{
			"k3sm.io/pod-bounds-capable":       "shares",
			"k3sm.io/signature-policy-capable": "true",
		}},
		{"runtimed with no bounded port", NewVKProvider(unconfigured, "mac-0"), map[string]string{
			"k3sm.io/signature-policy-capable": "true",
		}},
		{"hostprocess", NewHostProcess("mac-0", t.TempDir(), "127.0.0.1", record.NewFakeRecorder(1)), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := addedNodeLabels(t, tc.provider); !maps.Equal(got, tc.want) {
				t.Errorf("the provider added the node labels %v, want %v", got, tc.want)
			}
		})
	}
}

// TestHostProcessRefusesBoundedPod pins that the hostprocess runtime, which applies no
// sandbox, refuses a pod with the bounds stamp before it creates or starts anything.
func TestHostProcessRefusesBoundedPod(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stamp   *string
		refused bool
	}{
		{"no stamp runs", nil, false},
		{"v1 is refused", ptr("v1"), true},
		{"empty value is refused", ptr(""), true},
		{"unknown value is refused", ptr("other"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			podRoot := t.TempDir()
			p := NewHostProcess("test-node", podRoot, "127.0.0.1", record.NewFakeRecorder(32))
			pod := newPod("default", "bounded", "/usr/bin/true")
			if tc.stamp != nil {
				pod.Annotations = map[string]string{"k3sm.io/pod-bounds": *tc.stamp}
			}
			t.Cleanup(func() { _ = p.DeletePod(ctx, pod) })

			err := p.CreatePod(ctx, pod)

			if !tc.refused {
				if err != nil {
					t.Fatalf("CreatePod: %v", err)
				}
				if n := trackedPods(t, p); n != 1 {
					t.Errorf("GetPods returned %d pods, want 1", n)
				}
				return
			}
			const want = "create pod default/bounded: the hostprocess runtime applies no sandbox and cannot run a pod of a namespace with pod bounds"
			if errText(err) != want {
				t.Errorf("CreatePod error = %q, want %q", errText(err), want)
			}
			if n := trackedPods(t, p); n != 0 {
				t.Errorf("GetPods returned %d pods, want none", n)
			}
			if _, err := os.Stat(filepath.Join(podRoot, string(pod.UID))); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the refused pod has a directory (stat error %v)", err)
			}
		})
	}
}
