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
	"flag"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/runtimed/pkg/image"

	"k3sm.io/k3sm/pkg/executor"
	"k3sm.io/k3sm/pkg/registrysvc"
)

// TestRegistryPortFlagDefaultsOn pins the shipped default: the server's
// registry is the cluster's one image store, so it runs unless the operator
// opts out with 0, and the help says how.
func TestRegistryPortFlagDefaultsOn(t *testing.T) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	var opts serverOptions
	_ = registerServerFlags(fs, &opts)

	f := fs.Lookup("registry-port")
	if f == nil {
		t.Fatal("--registry-port is not registered")
	}
	if f.DefValue != strconv.Itoa(executor.DefaultRegistryPort) {
		t.Errorf("--registry-port default = %q, want %d", f.DefValue, executor.DefaultRegistryPort)
	}
	if !strings.Contains(f.Usage, "0 disables") {
		t.Errorf("--registry-port usage %q does not say that 0 disables it", f.Usage)
	}
	if !strings.Contains(f.Usage, registrysvc.FlatAuthority()) {
		t.Errorf("--registry-port usage %q does not name the cluster address %s", f.Usage, registrysvc.FlatAuthority())
	}
}

// TestRegistryPortFlagParses pins that an operator-supplied port actually reaches
// the option — the defect class where a flag is registered, parsed, and then
// silently replaced by a default on the way to the thing that binds.
func TestRegistryPortFlagParses(t *testing.T) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	var opts serverOptions
	_ = registerServerFlags(fs, &opts)
	if err := fs.Parse([]string{"--registry-port", "14507"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if opts.registryPort != 14507 {
		t.Fatalf("registryPort = %d, want 14507", opts.registryPort)
	}
}

// TestRegistryQuotaFlagReachesConfig pins that each --registry-quota reaches
// the registry's config.
func TestRegistryQuotaFlagReachesConfig(t *testing.T) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	var opts serverOptions
	_ = registerServerFlags(fs, &opts)
	model := "application/vnd.cncf.model.manifest.v1+json"
	if err := fs.Parse([]string{"--registry-quota", model + "=1000", "--registry-quota", "application/wasm=10"}); err != nil {
		t.Fatalf("parse: %v", err)
	}
	cfg := registryConfig(opts, "", slog.Default())
	if len(cfg.Quota) != 2 || cfg.Quota[model] != 1000 || cfg.Quota["application/wasm"] != 10 {
		t.Fatalf("Quota = %v, want both quotas", cfg.Quota)
	}
}

// TestRegistryConfig pins the flag-to-config mapping, including the data volume
// the child must find the store on.
func TestRegistryConfig(t *testing.T) {
	opts := serverOptions{workDir: "/var/lib/k3sm/server", registryPort: 6450}
	cfg := registryConfig(opts, "/var/lib/k3sm", slog.Default())
	if cfg.WorkDir != opts.workDir {
		t.Errorf("WorkDir = %q, want %q", cfg.WorkDir, opts.workDir)
	}
	if cfg.Port != opts.registryPort {
		t.Errorf("Port = %d, want %d", cfg.Port, opts.registryPort)
	}
	if cfg.DataVolume != "/var/lib/k3sm" {
		t.Errorf("DataVolume = %q, want the data volume", cfg.DataVolume)
	}
	if cfg.BindAddress != "" {
		t.Errorf("BindAddress = %q, want empty so registrysvc's loopback default applies", cfg.BindAddress)
	}
	if cfg.Logger == nil {
		t.Error("Logger is nil")
	}
}

// TestStartIngestRegistry drives the wiring this file owns: start, publish, tear
// down — and, most importantly, the never-fatal contract on the failure path.
func TestStartIngestRegistry(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(discard{}, nil))

	t.Run("a healthy registry is published and torn down", func(t *testing.T) {
		svc := &fakeRegistry{addr: "127.0.0.1:6450"}
		cs := fake.NewSimpleClientset()
		stop, _ := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a",
			hostingCMs: cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:  cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			logger:     logger,
		})
		if stop == nil {
			t.Fatal("startIngestRegistry returned a nil teardown; the caller defers it unconditionally")
		}
		if svc.starts != 1 {
			t.Fatalf("starts = %d, want 1", svc.starts)
		}
		cm, err := cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace).
			Get(context.Background(), registrysvc.HostingConfigMapName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("the discovery ConfigMap was not published: %v", err)
		}
		if !strings.Contains(cm.Data[registrysvc.HostingDataKey], "localhost:6450") {
			t.Errorf("published document %q does not name the port", cm.Data[registrysvc.HostingDataKey])
		}
		stop()
		if svc.shutdowns != 1 {
			t.Errorf("shutdowns = %d after the teardown closure ran, want 1", svc.shutdowns)
		}
		if svc.shutdownAfterCancel {
			t.Error("Shutdown received an already-cancelled context; the child would be SIGKILLed mid-write instead of drained")
		}
	})

	t.Run("a registry that cannot start is not fatal and publishes nothing", func(t *testing.T) {
		svc := &fakeRegistry{startErr: errors.New("port held")}
		cs := fake.NewSimpleClientset()
		stop, _ := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a", meshIP: "100.64.1.1",
			hostingCMs: cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:  cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			logger:     logger,
		})
		if stop == nil {
			t.Fatal("startIngestRegistry returned a nil teardown on the failure path")
		}
		if _, err := cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace).
			Get(context.Background(), registrysvc.HostingConfigMapName, metav1.GetOptions{}); err == nil {
			t.Error("a registry that never started still published a discovery ConfigMap naming its port")
		}
		// Nor an advertisement: a peer that found one would wait out a dial to a
		// port nothing is listening on, on every pull that missed locally.
		if _, err := cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace).
			Get(context.Background(), registrysvc.AdvertisementName("mac-a"), metav1.GetOptions{}); err == nil {
			t.Error("a registry that never started still advertised itself to peers")
		}
		if svc.shutdowns != 0 {
			t.Error("the service was shut down with the server still running; it may hold the registry's ports")
		}
		stop()
		if svc.shutdowns != 1 {
			t.Errorf("shutdowns = %d after the teardown, want 1: a failed start may have left ports held", svc.shutdowns)
		}
	})

	t.Run("a mesh node advertises itself and retracts on teardown", func(t *testing.T) {
		svc := &fakeRegistry{addr: "127.0.0.1:6450"}
		cs := fake.NewSimpleClientset()
		stop, _ := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a", meshIP: "100.64.1.1",
			hostingCMs: cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:  cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			logger:     logger,
		})
		cm, err := cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace).
			Get(context.Background(), registrysvc.AdvertisementName("mac-a"), metav1.GetOptions{})
		if err != nil {
			t.Fatalf("this node published no advertisement, so no peer can pull from it: %v", err)
		}
		if got := cm.Data[registrysvc.AdvertisementMeshHostKey]; got != "100.64.1.1:6450" {
			t.Errorf("advertised %q, want the node's own mesh address and the registry port", got)
		}
		stop()
		// Retracted: a peer must stop being told to dial a registry that is going
		// away. Best effort, but the clean-shutdown path is the one that can.
		if _, err := cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace).
			Get(context.Background(), registrysvc.AdvertisementName("mac-a"), metav1.GetOptions{}); err == nil {
			t.Error("the advertisement survived a clean shutdown")
		}
	})

	t.Run("a single node advertises nothing", func(t *testing.T) {
		// No mesh address: there is no address a peer could dial, and an
		// advertisement naming one would be a lie a peer then dials.
		svc := &fakeRegistry{addr: "127.0.0.1:6450"}
		cs := fake.NewSimpleClientset()
		stop, _ := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a",
			hostingCMs: cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:  cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			logger:     logger,
		})
		defer stop()
		list, err := cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace).
			List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		for _, cm := range list.Items {
			if strings.HasPrefix(cm.Name, registrysvc.AdvertisementPrefix) {
				t.Errorf("a node with no mesh address published %s", cm.Name)
			}
		}
	})

	t.Run("the discovery document and the advertisement land in different namespaces", func(t *testing.T) {
		// The separation is what earns the node identity's read grant its scope:
		// an informer needs list and watch, RBAC's resourceNames constrains
		// neither, so the namespace holding the advertisements IS the scope of
		// what a node may read (pkg/rbac). Publishing both into kube-public
		// would make that grant read everything parked there.
		if registrysvc.AdvertisementNamespace == registrysvc.HostingNamespace {
			t.Fatalf("the advertisements share %q with the KEP-1755 document; the node read grant is no longer scoped to advertisements",
				registrysvc.HostingNamespace)
		}
		svc := &fakeRegistry{addr: "127.0.0.1:6450"}
		cs := fake.NewSimpleClientset()
		stop, _ := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a", meshIP: "100.64.1.1",
			hostingCMs: cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:  cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			logger:     logger,
		})
		defer stop()

		// The KEP-1755 document stays in kube-public, which the KEP mandates.
		if _, err := cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace).
			Get(context.Background(), registrysvc.HostingConfigMapName, metav1.GetOptions{}); err != nil {
			t.Errorf("the KEP-1755 document is not in %s: %v", registrysvc.HostingNamespace, err)
		}
		// …and no advertisement follows it there.
		hosting, err := cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace).
			List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list %s: %v", registrysvc.HostingNamespace, err)
		}
		for _, cm := range hosting.Items {
			if strings.HasPrefix(cm.Name, registrysvc.AdvertisementPrefix) {
				t.Errorf("advertisement %s was published into %s, outside the scoped namespace", cm.Name, registrysvc.HostingNamespace)
			}
		}
		if _, err := cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace).
			Get(context.Background(), registrysvc.AdvertisementName("mac-a"), metav1.GetOptions{}); err != nil {
			t.Errorf("the advertisement is not in %s: %v", registrysvc.AdvertisementNamespace, err)
		}
	})

	t.Run("a server with a relay address publishes the flat Service", func(t *testing.T) {
		// The ONE cluster name a native Pod and a vm guest reach the registry
		// at. The endpoint is the relay's own address: EndpointSlice validation
		// refuses a loopback one.
		svc := &fakeRegistry{addr: "127.0.0.1:6450"}
		cs := fake.NewSimpleClientset()
		stop, puller := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a", meshIP: "100.64.1.1",
			hostingCMs:    cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:     cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			clusterSvcs:   cs.CoreV1().Services(registrysvc.FlatServiceNamespace),
			clusterSlices: cs.DiscoveryV1().EndpointSlices(registrysvc.FlatServiceNamespace),
			clusterDomain: "cluster.local",
			logger:        logger,
		})
		// The runtime is handed only the loopback spelling: the relay serves
		// HTTPS, which a plain-HTTP cluster spelling could not reach.
		if len(puller.ClusterRegistries) != 0 {
			t.Errorf("cluster-local authorities = %v, want none", puller.ClusterRegistries)
		}
		if puller.LocalHost != registrysvc.LoopbackAuthority(6450) {
			t.Errorf("LocalHost = %q, want %q", puller.LocalHost, registrysvc.LoopbackAuthority(6450))
		}
		if want := serverFlatRegistry(6450); puller.Flat.Addr != want.Addr || puller.Flat.TLS || puller.Flat.aliasPort != 6450 {
			t.Errorf("Flat = %+v, want the loopback endpoint %+v", puller.Flat, want)
		}
		published, err := cs.CoreV1().Services(registrysvc.FlatServiceNamespace).
			Get(context.Background(), registrysvc.FlatServiceName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("no flat Service was published: %v", err)
		}
		if published.Spec.Selector != nil {
			t.Errorf("the Service carries a selector %v; nothing schedules the registry", published.Spec.Selector)
		}
		es, err := cs.DiscoveryV1().EndpointSlices(registrysvc.FlatServiceNamespace).
			Get(context.Background(), registrysvc.FlatServiceName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("no EndpointSlice was published, so the Service has a VIP and no backend: %v", err)
		}
		if len(es.Endpoints) != 1 || len(es.Endpoints[0].Addresses) != 1 || es.Endpoints[0].Addresses[0] != "100.64.1.1" {
			t.Errorf("endpoints = %+v, want the server's relay address", es.Endpoints)
		}
		// No per-node Service any more.
		if _, err := cs.CoreV1().Services(registrysvc.FlatServiceNamespace).
			Get(context.Background(), registrysvc.ClusterServiceName("mac-a"), metav1.GetOptions{}); err == nil {
			t.Error("a retired per-node registry Service was published")
		}
		stop()
		// A stop retracts the endpoints and keeps the Service, so its ClusterIP
		// survives a restart.
		if _, err := cs.DiscoveryV1().EndpointSlices(registrysvc.FlatServiceNamespace).
			Get(context.Background(), registrysvc.FlatServiceName, metav1.GetOptions{}); err == nil {
			t.Error("the EndpointSlice survived a clean shutdown")
		}
		if _, err := cs.CoreV1().Services(registrysvc.FlatServiceNamespace).
			Get(context.Background(), registrysvc.FlatServiceName, metav1.GetOptions{}); err != nil {
			t.Errorf("the flat Service was deleted at shutdown; its ClusterIP would change on every restart: %v", err)
		}
	})

	t.Run("a stale per-node Service is removed and a joined server publishes nothing", func(t *testing.T) {
		stale := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: registrysvc.ClusterServiceName("mac-b"), Namespace: registrysvc.FlatServiceNamespace}}
		cs := fake.NewSimpleClientset(stale)
		stop, _ := startIngestRegistry(t.Context(), ingestRegistry{
			svc: &fakeRegistry{addr: "127.0.0.1:6450"}, port: 6450, nodeName: "mac-b", meshIP: "100.64.2.1", joined: true,
			hostingCMs:    cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:     cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			clusterSvcs:   cs.CoreV1().Services(registrysvc.FlatServiceNamespace),
			clusterSlices: cs.DiscoveryV1().EndpointSlices(registrysvc.FlatServiceNamespace),
			logger:        logger,
		})
		defer stop()
		if _, err := cs.CoreV1().Services(registrysvc.FlatServiceNamespace).
			Get(context.Background(), stale.Name, metav1.GetOptions{}); err == nil {
			t.Error("the retired per-node Service survived the start")
		}
		if _, err := cs.CoreV1().Services(registrysvc.FlatServiceNamespace).
			Get(context.Background(), registrysvc.FlatServiceName, metav1.GetOptions{}); err == nil {
			t.Error("a joined server published the flat Service; the bootstrap server owns it")
		}
		if _, err := cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace).
			Get(context.Background(), registrysvc.HostingConfigMapName, metav1.GetOptions{}); err == nil {
			t.Error("a joined server published local-registry-hosting; the bootstrap server owns it")
		}
	})

	t.Run("a server with no relay address publishes no Service and claims none", func(t *testing.T) {
		// No mesh address and no vm network: nothing off loopback answers, so a
		// hostFromClusterNetwork would name an address no caller could reach.
		svc := &fakeRegistry{addr: "127.0.0.1:6450"}
		cs := fake.NewSimpleClientset()
		stop, puller := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a",
			hostingCMs:    cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace),
			advertCMs:     cs.CoreV1().ConfigMaps(registrysvc.AdvertisementNamespace),
			clusterSvcs:   cs.CoreV1().Services(registrysvc.FlatServiceNamespace),
			clusterSlices: cs.DiscoveryV1().EndpointSlices(registrysvc.FlatServiceNamespace),
			logger:        logger,
		})
		defer stop()
		if len(puller.ClusterRegistries) != 0 {
			t.Errorf("cluster-local authorities = %v on a node with no Service; runtimed would admit a spelling nothing answers", puller.ClusterRegistries)
		}
		// The loopback spelling is still wired: the registry serves on it whether
		// or not anything off-host can reach it.
		if puller.LocalHost != registrysvc.LoopbackAuthority(6450) {
			t.Errorf("LocalHost = %q, want %q", puller.LocalHost, registrysvc.LoopbackAuthority(6450))
		}
		if _, err := cs.CoreV1().Services(registrysvc.FlatServiceNamespace).
			Get(context.Background(), registrysvc.FlatServiceName, metav1.GetOptions{}); err == nil {
			t.Error("a server with no relay address published a Service nothing would answer")
		}
		cm, err := cs.CoreV1().ConfigMaps(registrysvc.HostingNamespace).
			Get(context.Background(), registrysvc.HostingConfigMapName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("the discovery ConfigMap was not published: %v", err)
		}
		if strings.Contains(cm.Data[registrysvc.HostingDataKey], "hostFromClusterNetwork:") {
			t.Errorf("the discovery document %q claims a cluster address on a node with no relay",
				cm.Data[registrysvc.HostingDataKey])
		}
	})

	t.Run("a failed publish leaves the registry serving", func(t *testing.T) {
		svc := &fakeRegistry{addr: "127.0.0.1:6450"}
		stop, _ := startIngestRegistry(t.Context(), ingestRegistry{
			svc: svc, port: 6450, nodeName: "mac-a", meshIP: "100.64.1.1",
			hostingCMs: failingConfigMaps{}, advertCMs: failingConfigMaps{}, logger: logger,
		})
		if svc.starts != 1 {
			t.Fatalf("starts = %d, want 1", svc.starts)
		}
		stop()
		if svc.shutdowns != 1 {
			t.Errorf("shutdowns = %d, want 1 — a publish failure must not orphan the child", svc.shutdowns)
		}
	})
}

// fakeRegistry is the six-method registryService seam, counted rather than run.
type fakeRegistry struct {
	addr                string
	startErr            error
	starts, shutdowns   int
	shutdownAfterCancel bool
	// down makes Serving report a registry that is not serving, and servingCalls
	// counts who asked.
	down         bool
	servingCalls atomic.Int32
	// gate answers ListenGate; nil waits, as for a port another process has.
	gate func(ctx context.Context, addr string) (net.Listener, error)
}

func (f *fakeRegistry) Start(context.Context) error {
	if f.startErr != nil {
		return f.startErr
	}
	f.starts++
	return nil
}

func (f *fakeRegistry) Addr() string { return f.addr }

func (f *fakeRegistry) GateCredential() registrysvc.Credential { return registrysvc.Credential{} }

func (f *fakeRegistry) Serving() bool {
	f.servingCalls.Add(1)
	return !f.down && f.starts > f.shutdowns
}

func (f *fakeRegistry) ListenGate(ctx context.Context, addr string) (net.Listener, error) {
	if f.gate == nil {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.gate(ctx, addr)
}

func (f *fakeRegistry) Shutdown(ctx context.Context) error {
	// The teardown runs from a defer during shutdown, so it must NOT inherit the
	// cancelled bring-up context — a child killed instead of drained leaves its
	// blob store mid-write.
	f.shutdownAfterCancel = ctx.Err() != nil
	f.shutdowns++
	return nil
}

// failingConfigMaps refuses every read, standing in for an apiserver that has
// started draining while the registry is still coming up.
type failingConfigMaps struct{}

func (failingConfigMaps) Get(context.Context, string, metav1.GetOptions) (*corev1.ConfigMap, error) {
	return nil, errors.New("apiserver unavailable")
}

func (failingConfigMaps) Create(context.Context, *corev1.ConfigMap, metav1.CreateOptions) (*corev1.ConfigMap, error) {
	return nil, errors.New("apiserver unavailable")
}

func (failingConfigMaps) Update(context.Context, *corev1.ConfigMap, metav1.UpdateOptions) (*corev1.ConfigMap, error) {
	return nil, errors.New("apiserver unavailable")
}

func (failingConfigMaps) Delete(context.Context, string, metav1.DeleteOptions) error {
	return errors.New("apiserver unavailable")
}

// discard is an io.Writer that drops the test logger's output.
type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// TestRegistryPullerWiringIsAccepted proves the exact combination this file hands
// runtimed is one runtimed accepts.
//
// It matters because the two fields constrain each other: image.NewPuller REFUSES
// a local-registry host that is neither a loopback spelling nor one of the
// admitted cluster authorities, and that refusal fails runtime.New — so a bad
// combination here is not a degraded pull path, it is a node that does not start.
// The refusal is asserted too, so this test fails if the constraint is ever
// dropped and stops proving anything.
func TestRegistryPullerWiringIsAccepted(t *testing.T) {
	cache, err := image.NewCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	newPuller := func(w registryPullerWiring) error {
		opts := []image.PullerOption{}
		if len(w.ClusterRegistries) > 0 {
			opts = append(opts, image.WithClusterRegistries(w.ClusterRegistries, image.RemoteInsecureFetch))
		}
		if w.LocalHost != "" {
			opts = append(opts, image.WithLocalRegistry(w.LocalHost))
		}
		opts = append(opts, image.WithFlatRegistry(w.Flat.mapping()))
		_, perr := image.NewPuller(cache, image.RemoteFetch, image.NoLocalIndex{}, opts...)
		return perr
	}

	t.Run("a node with cluster spellings of its registry", func(t *testing.T) {
		var cluster []string
		for _, name := range registrysvc.FlatServiceDNSNames("cluster.local") {
			cluster = append(cluster, net.JoinHostPort(name, strconv.Itoa(registrysvc.FlatServicePort)))
		}
		w := registryPullerWiring{LocalHost: registrysvc.LoopbackAuthority(6450), ClusterRegistries: cluster, Flat: serverFlatRegistry(6450)}
		if err := newPuller(w); err != nil {
			t.Fatalf("runtimed refuses the wiring this node publishes (%+v): %v", w, err)
		}
	})

	t.Run("a node with no registry Service", func(t *testing.T) {
		// Loopback alone is cluster-local unconditionally, so the single-Mac
		// wiring must be accepted with no authority set at all.
		w := registryPullerWiring{LocalHost: registrysvc.LoopbackAuthority(6450), Flat: serverFlatRegistry(6450)}
		if err := newPuller(w); err != nil {
			t.Fatalf("runtimed refuses the single-node wiring (%+v): %v", w, err)
		}
	})

	t.Run("a node with no registry at all", func(t *testing.T) {
		if err := newPuller(registryPullerWiring{}); err != nil {
			t.Fatalf("runtimed refuses the zero wiring: %v", err)
		}
	})

	t.Run("the constraint this wiring satisfies is real", func(t *testing.T) {
		w := registryPullerWiring{LocalHost: "registry.example.com:6450"}
		if err := newPuller(w); err == nil {
			t.Fatal("runtimed accepted a local registry host that is neither loopback nor admitted; the wiring above no longer proves anything")
		}
	})
}
