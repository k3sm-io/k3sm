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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"google.golang.org/grpc/test/bufconn"

	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/registrysvc"
)

// TestBuildBaseFromThePushGate pins how a build reads a base its FROM names at
// this Mac's push gate, by any loopback spelling: at the literal address, over
// HTTPS checked against the cluster CA. A token this account holds for the gate,
// in the docker config or the environment, is sent nowhere.
func TestBuildBaseFromThePushGate(t *testing.T) {
	const gate = "127.0.0.1:16451" // gateRegistryPort
	spellings := []string{gate, "localhost:16451", "[::1]:16451"}

	// stage serves the gate, signs this account in to it under every spelling,
	// and returns the work dir and a recorder of what any other transport sent.
	stage := func(t *testing.T, g gateRegistry) (string, *dialRecorder) {
		t.Helper()
		asRole(t, install.RoleServer)
		t.Setenv(registryTokenEnv, "env-token")
		dir := t.TempDir()
		t.Setenv("DOCKER_CONFIG", dir)
		for _, host := range spellings {
			if err := writeDockerConfigEntry(filepath.Join(dir, "config.json"), host, builderTokenUser, "docker-token"); err != nil {
				t.Fatal(err)
			}
		}
		clusterAPIFor(t, g)
		rec := &dialRecorder{}
		prev := defaultRegistryTransport
		defaultRegistryTransport = rec
		t.Cleanup(func() { defaultRegistryTransport = prev })
		return asServer(t, gateRegistryPort), rec
	}
	sentElsewhere := func(t *testing.T, rec *dialRecorder) {
		t.Helper()
		if got := rec.requests(); len(got) != 0 {
			t.Errorf("requests left on another transport than the gate's: %+v", got)
		}
	}

	t.Run("over HTTPS checked against the cluster CA", func(t *testing.T) {
		g := startGateRegistry(t)
		workDir, rec := stage(t, g)
		img, err := random.Image(64, 1)
		if err != nil {
			t.Fatal(err)
		}
		want, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		ref, err := name.NewTag(gate + "/team/app:v1")
		if err != nil {
			t.Fatal(err)
		}
		opts, err := gateEndpoint{authority: gate, caPEM: g.caPEM}.options(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, img, opts...); err != nil {
			t.Fatal(err)
		}
		for _, host := range spellings {
			for _, from := range []string{host + "/team/app:v1", host + "/team/app@" + want.String()} {
				// The gate's dialer refuses every address but the literal one.
				base, err := remoteBase(t.Context(), workDir)(from)
				if err != nil {
					t.Errorf("FROM %s: %v", from, err)
					continue
				}
				if got, err := base.Digest(); err != nil || got != want {
					t.Errorf("FROM %s = %s, %v; want %s", from, got, err, want)
				}
			}
		}
		for _, h := range g.probe.headers() {
			if h != "" {
				t.Errorf("a read carried the credential %q, and the gate asks for none", h)
			}
		}
		sentElsewhere(t, rec)
	})

	t.Run("not from a server the cluster CA did not sign", func(t *testing.T) {
		g := startGateRegistry(t)
		workDir, rec := stage(t, gateRegistry{caPEM: testClusterCAPEM(t)})
		// The client refuses the certificate while the server still writes its
		// handshake. A socket buffers both; on the gate's unbuffered pipe each
		// would wait for the other, so this case connects over a buffered one.
		buffered := bufconn.Listen(1 << 16)
		t.Cleanup(func() { _ = buffered.Close() })
		go func() {
			for {
				c, err := buffered.Accept()
				if err != nil {
					return
				}
				select {
				case g.ln.conns <- c:
				case <-g.ln.closed:
					_ = c.Close()
					return
				}
			}
		}()
		var dials atomic.Int32
		prev := gateDial
		gateDial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != gate {
				return nil, errors.New("connection refused")
			}
			c, err := buffered.DialContext(ctx)
			if err == nil {
				dials.Add(1)
			}
			return c, err
		}
		t.Cleanup(func() { gateDial = prev })
		for _, host := range spellings {
			before := dials.Load()
			_, err := remoteBase(t.Context(), workDir)(host + "/team/app:v1")
			var cert *tls.CertificateVerificationError
			if !errors.As(err, &cert) {
				t.Errorf("FROM %s = %v, want the server's certificate refused", host, err)
			}
			if dials.Load() == before {
				t.Errorf("FROM %s connected to no server, so the case shows nothing", host)
			}
		}
		if got := g.probe.headers(); len(got) != 0 {
			t.Errorf("the unknown server got %d requests, want none", len(got))
		}
		sentElsewhere(t, rec)
	})

	t.Run("never over plain HTTP", func(t *testing.T) {
		workDir, rec := stage(t, gateRegistry{caPEM: testClusterCAPEM(t)})
		// The listener answers the first bytes of a connection in plain HTTP.
		var mu sync.Mutex
		var first [][]byte
		prev := gateDial
		gateDial = func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr != gate {
				t.Errorf("dialed %q, want only %s", addr, gate)
			}
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				buf := make([]byte, 64<<10)
				n, _ := server.Read(buf)
				mu.Lock()
				first = append(first, buf[:n])
				mu.Unlock()
				_, _ = io.WriteString(server, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			}()
			return client, nil
		}
		t.Cleanup(func() { gateDial = prev })
		for _, host := range spellings {
			if _, err := remoteBase(t.Context(), workDir)(host + "/team/app:v1"); !errors.Is(err, errGatePlainHTTP) {
				t.Errorf("FROM %s = %v, want the plain HTTP attempt refused", host, err)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if len(first) == 0 {
			t.Error("nothing was dialed, so the case shows nothing")
		}
		for _, b := range first {
			if len(b) > 0 && b[0] != tlsHandshakeRecord {
				t.Errorf("the listener was sent %q, want nothing but a TLS handshake", b)
			}
		}
		sentElsewhere(t, rec)
	})

	t.Run("no other path is given a credential for it", func(t *testing.T) {
		workDir, _ := stage(t, gateRegistry{caPEM: testClusterCAPEM(t)})
		for _, host := range spellings {
			ref, err := name.ParseReference(host + "/team/app:v1")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := registryAuth(ref, workDir); !errors.Is(err, errGateCredential) {
				t.Errorf("registryAuth(%s) = %v, want errGateCredential", host, err)
			}
			if !isClusterRegistryHost(host, workDir) {
				t.Errorf("%s is not taken for the cluster registry", host)
			}
		}
	})
}

// TestClusterAddressOfThePushGate: the server's cluster address, which `k3sm
// registry login` stores a token under where no loopback gate is recorded, is held
// to the same rule as the loopback spellings.
func TestClusterAddressOfThePushGate(t *testing.T) {
	const (
		served  = "127.0.0.1:16451" // where the in-process gate answers
		mesh    = "100.64.0.1"
		gateway = "192.168.64.1"
	)
	stage := func(t *testing.T) (string, *dialRecorder) {
		t.Helper()
		asRole(t, install.RoleServer)
		t.Setenv(registryTokenEnv, "env-token")
		t.Setenv("DOCKER_CONFIG", t.TempDir())
		rec := &dialRecorder{}
		prev := defaultRegistryTransport
		defaultRegistryTransport = rec
		t.Cleanup(func() { defaultRegistryTransport = prev })
		return asServer(t, 0), rec
	}
	login := func(t *testing.T, host string) {
		t.Helper()
		if err := writeDockerConfigEntry(dockerConfigPath(os.Getenv("DOCKER_CONFIG"), ""), host, builderTokenUser, "docker-token"); err != nil {
			t.Fatal(err)
		}
	}

	for _, host := range []string{mesh, gateway} {
		t.Run("a base and a push at "+host, func(t *testing.T) {
			g := startGateRegistry(t)
			workDir, rec := stage(t)
			clusterAPIFor(t, g, flatSlice(host, gateRegistryPort))
			reg, err := loginAuthority(t.Context(), workDir, mustClusterAPI(t).slices)
			if err != nil {
				t.Fatal(err)
			}
			login(t, reg)
			prev := gateDial
			gateDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != reg {
					t.Errorf("dialed %q, want only %s", addr, reg)
				}
				return g.dial(ctx, network, served)
			}
			t.Cleanup(func() { gateDial = prev })

			ref, err := name.NewTag(reg + "/team/app:v1")
			if err != nil {
				t.Fatal(err)
			}
			target, _, dest, err := imagePushTarget(t.Context(), ref, workDir)
			if err != nil {
				t.Fatal(err)
			}
			if dest.cluster == nil {
				t.Fatal("a push there is not sent through the push gate")
			}
			opts, err := dest.options(t.Context(), target)
			if err != nil {
				t.Fatal(err)
			}
			img, err := random.Image(64, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := remote.Write(target, img, opts...); err != nil {
				t.Fatalf("push: %v", err)
			}
			if _, err := remoteBase(t.Context(), workDir)(ref.String()); err != nil {
				t.Errorf("FROM %s: %v", ref, err)
			}
			for _, h := range g.probe.headers() {
				if user, pass, ok := (&http.Request{Header: http.Header{"Authorization": {h}}}).BasicAuth(); h != "" && (!ok || user != builderTokenUser || pass != fakeBuilderTokenToken) {
					t.Errorf("the gate was sent %q, want the minted token or none", h)
				}
			}
			if got := rec.requests(); len(got) != 0 {
				t.Errorf("requests left on another transport than the gate's: %+v", got)
			}
			if _, err := registryAuth(ref, workDir); !errors.Is(err, errGateCredential) {
				t.Errorf("registryAuth = %v, want errGateCredential", err)
			}
		})
	}

	t.Run("what is recognised", func(t *testing.T) {
		workDir, _ := stage(t)
		clusterAPIFor(t, gateRegistry{caPEM: testClusterCAPEM(t)}, flatSlice(mesh, 7450))
		login(t, mesh+":8450")
		check := func(reg string, want bool) {
			t.Helper()
			if got := namesPushGate(reg, workDir); got != want {
				t.Errorf("namesPushGate(%s) = %v, want %v", reg, got, want)
			}
		}
		check(mesh+":7450", true)  // the endpoint the cluster publishes
		check(mesh+":5000", false) // another registry there
		check("100.64.3.9:5000", false)
		check("192.168.1.5:6450", false) // not an address a server publishes
		check("registry.test:6450", false)

		prev := clusterRegistryClient
		clusterRegistryClient = func() (clusterRegistryAPI, error) {
			return clusterRegistryAPI{}, errors.New("the cluster does not answer")
		}
		t.Cleanup(func() { clusterRegistryClient = prev })
		check(mesh+":6450", true) // the cluster registry's port
		check(gateway+":6450", true)
		check(mesh+":8450", true) // a stored builder login
		check(mesh+":5000", false)
	})
}

func mustClusterAPI(t *testing.T) clusterRegistryAPI {
	t.Helper()
	api, err := clusterRegistryClient()
	if err != nil {
		t.Fatal(err)
	}
	return api
}

// TestGateServesWhenItsPortComesFree: a gate whose port another process has waits
// for it, however long, and is recorded once it serves and not before.
func TestGateServesWhenItsPortComesFree(t *testing.T) {
	asRole(t, install.RoleServer)
	workDir := asServer(t, 0)
	synctest.Test(t, func(t *testing.T) {
		ca, err := certs.NewCA("k3sm-cluster-ca")
		if err != nil {
			t.Fatal(err)
		}
		free := make(chan struct{})
		svc := &fakeRegistry{addr: "127.0.0.1:6450", gate: func(ctx context.Context, _ string) (net.Listener, error) {
			select {
			case <-free:
				return memAt("127.0.0.1:6451"), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}}
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		defer wg.Wait()
		defer cancel()
		gatedRegistry(ca, svc, workDir).loopbackGate(ctx, &wg)
		<-time.NewTimer(time.Hour).C
		synctest.Wait()
		if got := localGatePort(workDir); got != 0 {
			t.Errorf("the record names gate port %d before the gate serves", got)
		}
		close(free)
		synctest.Wait()
		if got := localGatePort(workDir); got != 6451 {
			t.Errorf("the record names gate port %d once the port is free, want 6451", got)
		}
	})
}

// TestGatePortsAreKnownWhileNoGateServes: a reference to the gate's port is still
// the gate's when the record says the registry is down or names no gate.
func TestGatePortsAreKnownWhileNoGateServes(t *testing.T) {
	asRole(t, install.RoleServer)
	for _, tc := range []struct {
		name string
		st   registrysvc.State
		yes  []string
		no   []string
	}{
		{"restarting", registrysvc.State{State: registrysvc.StateDisabled, Port: 7450, GatePort: 7451},
			[]string{"127.0.0.1:7451"}, []string{"127.0.0.1:7450", "127.0.0.1:6451"}},
		{"no gate recorded", registrysvc.State{State: registrysvc.StateServing, Port: 7450},
			[]string{"127.0.0.1:7451", "localhost:6451"}, []string{"127.0.0.1:7450", "registry.test:7451"}},
		{"the registry on the gate's default port", registrysvc.State{State: registrysvc.StateServing, Port: 6451},
			[]string{"127.0.0.1:6452"}, []string{"127.0.0.1:6451"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := registrysvc.WriteState(dir, tc.st); err != nil {
				t.Fatal(err)
			}
			for _, reg := range tc.yes {
				if !namesPushGate(reg, dir) {
					t.Errorf("%s is not taken for the gate", reg)
				}
			}
			for _, reg := range tc.no {
				if namesPushGate(reg, dir) {
					t.Errorf("%s is taken for the gate", reg)
				}
			}
		})
	}
}

// gatedRegistry is an ingestRegistry on port 6450 that serves TLS under ca.
func gatedRegistry(ca *certs.CA, svc *fakeRegistry, workDir string) ingestRegistry {
	return ingestRegistry{
		svc: svc, port: 6450, nodeName: "mac-a", meshIP: "100.64.0.1", workDir: workDir, clusterDomain: "cluster.local",
		mintServing: func(dnsNames []string, ips []net.IP) (tls.Certificate, error) {
			return ca.IssueRegistryServing(registrysvc.FlatServiceName, dnsNames, ips, time.Hour)
		},
		logger: slog.New(slog.DiscardHandler),
	}
}

// memAt is an in-memory listener that says it is on addr.
func memAt(addr string) *memListener {
	return &memListener{ap: netip.MustParseAddrPort(addr), conns: make(chan net.Conn), closed: make(chan struct{})}
}

// TestBothPushGatesAskTheServiceWhetherItServes pins the server's wiring of both
// gates to Service.Serving. A gate that is not given it takes the registry to be
// always up, so each must ask, and answer nothing while the service is down.
func TestBothPushGatesAskTheServiceWhetherItServes(t *testing.T) {
	ca, err := certs.NewCA("k3sm-cluster-ca")
	if err != nil {
		t.Fatal(err)
	}
	relayLn, gateLn := memAt("100.64.0.1:6450"), memAt("127.0.0.1:6451")
	svc := &fakeRegistry{addr: "127.0.0.1:6450", down: true, gate: func(_ context.Context, addr string) (net.Listener, error) {
		if addr != gateLn.ap.String() {
			t.Errorf("the gate asked for %s, want %s", addr, gateLn.ap)
		}
		return gateLn, nil
	}}
	r := gatedRegistry(ca, svc, "")
	r.relayListen = func(string) (net.Listener, error) { return relayLn, nil }
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	r.relay(ctx, &wg, r.servingIdentity(&servingSANs{}, ""))
	r.loopbackGate(ctx, &wg)

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	for _, tc := range []struct {
		name string
		ln   *memListener
		// verify is every name the front's certificate must carry.
		verify []string
	}{
		{"the cluster's relay", relayLn, []string{registrysvc.FlatServiceName}},
		{"the loopback gate", gateLn, []string{registrysvc.FlatServiceName, "localhost", "127.0.0.1", "::1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := svc.servingCalls.Load()
			conn := tls.Client(tc.ln.connect(t), &tls.Config{RootCAs: pool, ServerName: registrysvc.FlatServiceName, MinVersion: tls.VersionTLS12})
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if err := conn.Handshake(); err != nil {
				t.Fatal(err)
			}
			for _, host := range tc.verify {
				if err := conn.ConnectionState().PeerCertificates[0].VerifyHostname(host); err != nil {
					t.Errorf("the certificate is not good for %s: %v", host, err)
				}
			}
			if _, err := io.WriteString(conn, "GET /v2/app/manifests/v1 HTTP/1.1\r\nHost: registry-k3sm:6450\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			if b, _ := io.ReadAll(conn); len(b) != 0 {
				t.Errorf("a read while the service is down was answered %q", b)
			}
			if svc.servingCalls.Load() == before {
				t.Error("the request did not ask the service whether it serves")
			}
		})
	}
}

// breakingListener is a memListener whose end is a failure, not a close.
type breakingListener struct{ *memListener }

func (l breakingListener) Accept() (net.Conn, error) {
	c, err := l.memListener.Accept()
	if err != nil {
		return nil, errors.New("the listener broke")
	}
	return c, nil
}

// TestRecordedGatePortGoesWithTheGate: the state record names the gate's port
// while the gate serves and no longer, so no login or push is sent to a port
// nothing answers on.
func TestRecordedGatePortGoesWithTheGate(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(cancel context.CancelFunc, ln *memListener)
	}{
		{"it gives up after its attempts", func(_ context.CancelFunc, ln *memListener) { _ = ln.Close() }},
		{"the server stops it", func(cancel context.CancelFunc, _ *memListener) { cancel() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asRole(t, install.RoleServer)
			workDir := asServer(t, 0)
			synctest.Test(t, func(t *testing.T) {
				ca, err := certs.NewCA("k3sm-cluster-ca")
				if err != nil {
					t.Fatal(err)
				}
				ln := memAt("127.0.0.1:6451")
				handed := false
				svc := &fakeRegistry{addr: "127.0.0.1:6450", gate: func(context.Context, string) (net.Listener, error) {
					if handed {
						return nil, errors.New("no second listener")
					}
					handed = true
					return breakingListener{ln}, nil
				}}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var wg sync.WaitGroup
				gatedRegistry(ca, svc, workDir).loopbackGate(ctx, &wg)
				synctest.Wait()
				if got := localGatePort(workDir); got != 6451 {
					t.Errorf("the record names gate port %d while it serves, want 6451", got)
				}
				tc.end(cancel, ln)
				wg.Wait() // the attempts' waits pass on the bubble's clock
				if got := localGatePort(workDir); got != 0 {
					t.Errorf("the record still names gate port %d", got)
				}
				if _, ok := localRegistryState(workDir); !ok {
					t.Error("the rest of the record went with the port")
				}
			})
		})
	}
}
