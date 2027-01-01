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
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// deniedProbePort is the port the fake node denies its pods, the way a server
// denies the datastore's loopback port.
const deniedProbePort = 12379

// dialRecorder is a dial that connects nowhere and keeps what it was asked for.
type dialRecorder struct {
	mu    sync.Mutex
	addrs []string
}

var errRecordedDial = errors.New("recorded, not connected")

func (d *dialRecorder) dial(_ context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addrs = append(d.addrs, address)
	return nil, errRecordedDial
}

func (d *dialRecorder) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.addrs)
}

// newDeniedPortRuntime is a runtime whose pods are denied deniedProbePort and
// whose probe dials land on the returned recorder.
func newDeniedPortRuntime(t *testing.T) (*runtimedRuntime, *dialRecorder) {
	t.Helper()
	r := newRuntimedWith(newFakeRuntimeServer(), RuntimedConfig{
		NodeName: "n", NodeIP: "192.168.1.10",
		Root: t.TempDir(), PodLogsDir: t.TempDir(),
		DeniedLocalPorts: []int{deniedProbePort},
	}, nil, nil)
	rec := &dialRecorder{}
	r.dial = rec.dial
	return r, rec
}

// TestProbeHostRefusesDeniedLoopbackPort pins that a pod cannot use the host
// field of a probe or an httpGet hook to make the node daemon dial a loopback
// port the pod's own sandbox denies. The refusal must come before any dial, and
// its text must not say what is on the port.
//
// It uses the real check builders over a recording dial, so without the check
// each case fails on the recorded dial to 127.0.0.1.
func TestProbeHostRefusesDeniedLoopbackPort(t *testing.T) {
	const wantMsg = "probe target is not allowed: the host is a node-local address"
	port := intstr.FromInt32(deniedProbePort)
	httpGet := &corev1.HTTPGetAction{Host: "127.0.0.1", Port: port, Path: "/metrics"}

	probe := func(h corev1.ProbeHandler) func(*runtimedRuntime) error {
		return func(r *runtimedRuntime) error {
			return r.buildCheck("uid", "10.0.0.5", r.probeSeamsFor("uid", false),
				&corev1.Container{Name: "c0"}, &corev1.Probe{ProbeHandler: h})(context.Background(), 5*time.Second)
		}
	}
	for _, tc := range []struct {
		name string
		run  func(*runtimedRuntime) error
	}{
		{"tcpSocket probe", probe(corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Host: "127.0.0.1", Port: port}})},
		{"httpGet probe", probe(corev1.ProbeHandler{HTTPGet: httpGet})},
		{"httpGet lifecycle hook", func(r *runtimedRuntime) error {
			return r.runHook(context.Background(), "uid", "10.0.0.5", "c0", nil, nil,
				&corev1.LifecycleHandler{HTTPGet: httpGet}, 5*time.Second)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rec := newDeniedPortRuntime(t)
			// The hook's shared transport has its own dialer; route it to the recorder.
			r.probeTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				_, err := rec.dial(req.Context(), "tcp", req.URL.Host)
				return nil, err
			})
			err := tc.run(r)
			if got := rec.dialed(); len(got) != 0 {
				t.Errorf("the node dialed %v for a pod-supplied loopback host, want no dial", got)
			}
			if err == nil || err.Error() != wantMsg {
				t.Errorf("err = %v, want %q", err, wantMsg)
			}
		})
	}
}
