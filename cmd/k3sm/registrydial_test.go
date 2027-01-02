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
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"k3sm.io/k3sm/pkg/install"
	"k3sm.io/k3sm/pkg/registrysvc"
)

// dialRecorder is a registry transport that connects nowhere. It records the
// host of every request and the credential it carried, asks for a Basic login
// until one is presented, and then holds nothing.
type dialRecorder struct {
	mu   sync.Mutex
	seen []dialedRequest
}

type dialedRequest struct{ host, auth string }

func (d *dialRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	auth := req.Header.Get("Authorization")
	d.mu.Lock()
	d.seen = append(d.seen, dialedRequest{host: req.URL.Host, auth: auth})
	d.mu.Unlock()
	resp := &http.Response{
		StatusCode: http.StatusNotFound, Status: "404 Not Found",
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{}, Body: http.NoBody, Request: req,
	}
	if auth == "" {
		resp.StatusCode, resp.Status = http.StatusUnauthorized, "401 Unauthorized"
		resp.Header.Set("WWW-Authenticate", `Basic realm="k3sm-test"`)
	}
	return resp, nil
}

// requests returns what was recorded since the last call.
func (d *dialRecorder) requests() []dialedRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := d.seen
	d.seen = nil
	return out
}

// TestNodeRegistryAuthorityIsTheLiteralLoopbackAddress pins where a request to
// this node's own registry goes: the literal 127.0.0.1:<port> the registry
// binds, never a name a resolver answers for. Every path that attaches the push
// credential runs against a transport that records the host, and the anonymous
// read against a dialer that does.
func TestNodeRegistryAuthorityIsTheLiteralLoopbackAddress(t *testing.T) {
	const port = 16470
	literal := "127.0.0.1:" + strconv.Itoa(port)
	byName := "localhost:" + strconv.Itoa(port)

	t.Run("with the push credential", func(t *testing.T) {
		asRole(t, install.RoleServer)
		t.Setenv(registryTokenEnv, "")
		workDir, cred := stageLocalCredential(t, literal)
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(cred.Username+":"+cred.Password))
		rec := &dialRecorder{}
		prev := defaultRegistryTransport
		defaultRegistryTransport = rec
		t.Cleanup(func() { defaultRegistryTransport = prev })

		if got, err := nodeRegistryAuthority(workDir); err != nil || got != literal {
			t.Errorf("nodeRegistryAuthority = %q, %v; want %s", got, err, literal)
		}

		head := func(t *testing.T, authority string, opts []remote.Option) {
			t.Helper()
			if authority != literal {
				t.Errorf("authority = %q, want %s", authority, literal)
			}
			ref, err := name.NewTag(authority + "/app:v1")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := remote.Head(ref, opts...); err == nil {
				t.Error("the recorder holds nothing, yet a HEAD succeeded")
			}
		}
		access := func(get func(context.Context, string) (registryAccess, error)) func(*testing.T) {
			return func(t *testing.T) {
				acc, err := get(t.Context(), workDir)
				if err != nil {
					t.Fatal(err)
				}
				head(t, acc.authority, acc.opts)
			}
		}
		base := func(from string) func(*testing.T) {
			return func(t *testing.T) {
				if _, err := remoteBase(t.Context(), workDir)(from); err == nil {
					t.Error("the recorder holds nothing, yet the base resolved")
				}
			}
		}
		for _, tc := range []struct {
			name string
			run  func(*testing.T)
		}{
			{"a read", access(registryReadAccess)},
			{"a write", access(registryWriteAccess)},
			{"a delete", access(registryDeleteAccess)},
			{"the guest publish", func(t *testing.T) {
				authority, opts, err := guestPublishAccess(workDir)(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				head(t, authority, opts)
			}},
			{"the server's migration", func(t *testing.T) {
				w, err := serverMigrationRoute(workDir)(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				ref, err := name.NewTag(w.authority + "/app:v1")
				if err != nil {
					t.Fatal(err)
				}
				opts, err := w.dest.options(t.Context(), ref)
				if err != nil {
					t.Fatal(err)
				}
				head(t, w.authority, opts)
			}},
			{"a build base by name", base(byName + "/app:v1")},
			{"a build base by address", base(literal + "/app:v1")},
			{"a build base by the IPv6 spelling", base("[::1]:" + strconv.Itoa(port) + "/app:v1")},
			{"a build base by digest", base(byName + "/team/app@sha256:" + strings.Repeat("a", 64))},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec.requests()
				tc.run(t)
				attached := 0
				for _, r := range rec.requests() {
					if r.host != literal {
						t.Errorf("a request went to %q, want only %s", r.host, literal)
					}
					if r.auth == want {
						attached++
					}
				}
				if attached == 0 {
					t.Error("no request carried the push credential, so the case shows nothing")
				}
			})
		}
	})

	t.Run("a reference by name is given no credential", func(t *testing.T) {
		asRole(t, install.RoleServer)
		workDir, _ := stageLocalCredential(t, literal)
		ref, err := name.NewTag(byName + "/app:v1")
		if err != nil {
			t.Fatal(err)
		}
		if localRegistryAuth(ref, workDir) != nil {
			t.Errorf("the push credential was offered to %s", byName)
		}
	})

	// image ls finds its address apart from the verbs above (registryBases), from
	// the host the kubeconfig names and the port the cluster publishes.
	for _, apiHost := range []string{"127.0.0.1", "localhost", "::1"} {
		t.Run("image ls with the apiserver at "+apiHost, func(t *testing.T) {
			env := newImageFixture(t, true).env
			var mu sync.Mutex
			paths := map[string]bool{}
			base := env.transport
			env.apiHost = apiHost
			env.transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				mu.Lock()
				defer mu.Unlock()
				if req.URL.Host != "127.0.0.1:6450" {
					t.Errorf("%s went to %q, want only 127.0.0.1:6450", req.URL.Path, req.URL.Host)
				}
				paths[req.URL.Path] = true
				return base.RoundTrip(req)
			})
			listing, err := listRegistry(t.Context(), env)
			if err != nil {
				t.Fatal(err)
			}
			if len(listing.images) == 0 {
				t.Error("the listing is empty, so the case shows nothing")
			}
			for _, want := range []string{"/v2/_catalog", "/v2/app/tags/list"} {
				if !paths[want] {
					t.Errorf("the listing did not read %s", want)
				}
			}
		})
	}

	t.Run("an anonymous read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("pins the ordinary account, which reads no push credential")
		}
		workDir := asCredentiallessServer(t, port, port+1)
		var mu sync.Mutex
		var dialed []string
		prev := gateDial
		gateDial = func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dialed = append(dialed, addr)
			return nil, errors.New("the test dials nothing")
		}
		t.Cleanup(func() { gateDial = prev })
		acc, err := registryReadAccess(t.Context(), workDir)
		if err != nil {
			t.Fatal(err)
		}
		if acc.authority != literal || acc.authority != registrysvc.DialAuthority(port) {
			t.Errorf("registryReadAccess authority = %q, want %s", acc.authority, literal)
		}
		ref, err := name.NewTag(acc.authority + "/app:v1")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := remote.Head(ref, acc.opts...); err == nil {
			t.Error("a HEAD succeeded with nothing to dial")
		}
		mu.Lock()
		defer mu.Unlock()
		if len(dialed) == 0 {
			t.Error("the read dialed nothing")
		}
		for _, addr := range dialed {
			if addr != literal {
				t.Errorf("dialed %q, want only %s", addr, literal)
			}
		}
	})
}

// tlsHandshakeRecord is the first byte of a TLS handshake record.
const tlsHandshakeRecord = 0x16

// TestPushGateIsReachedOverHTTPSOnly pins the push gate's client: it dials the
// literal loopback address, and a listener there that does not speak TLS, which
// the registry library would otherwise retry over plain HTTP, is sent no request
// and no token.
func TestPushGateIsReachedOverHTTPSOnly(t *testing.T) {
	const literal = "127.0.0.1:16451"
	g := startGateRegistry(t)
	gate := gateEndpoint{authority: literal, caPEM: g.caPEM, token: builderToken{value: "the-token"}}
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.NewTag(literal + "/team/app:v1")
	if err != nil {
		t.Fatal(err)
	}

	// record wraps the current gateDial and returns what was dialed.
	record := func(t *testing.T, next func(context.Context, string, string) (net.Conn, error)) func() []string {
		t.Helper()
		var mu sync.Mutex
		var dialed []string
		prev := gateDial
		gateDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			mu.Unlock()
			return next(ctx, network, addr)
		}
		t.Cleanup(func() { gateDial = prev })
		return func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), dialed...)
		}
	}

	t.Run("a push reaches the gate over TLS", func(t *testing.T) {
		dialed := record(t, g.dial)
		opts, err := gate.options(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, img, opts...); err != nil {
			t.Fatalf("push: %v", err)
		}
		if len(dialed()) == 0 {
			t.Error("the push dialed nothing")
		}
		for _, addr := range dialed() {
			if addr != literal {
				t.Errorf("dialed %q, want only %s", addr, literal)
			}
		}
	})

	t.Run("a listener without TLS gets no request", func(t *testing.T) {
		// The listener records the first bytes of each connection and answers
		// them in plain HTTP, as a server without TLS answers a handshake.
		var mu sync.Mutex
		var first [][]byte
		dialed := record(t, func(context.Context, string, string) (net.Conn, error) {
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
		})
		opts, err := gate.options(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, img, opts...); !errors.Is(err, errGatePlainHTTP) {
			t.Errorf("push = %v, want the plain HTTP attempt refused", err)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, b := range first {
			if len(b) > 0 && b[0] != tlsHandshakeRecord {
				t.Errorf("the listener was sent %q, want nothing but a TLS handshake", b)
			}
		}
		if len(dialed()) == 0 {
			t.Error("the push dialed nothing, so the case shows nothing")
		}
	})
}

// TestLoginAuthorityIsTheLiteralLoopbackAddress pins the address `k3sm registry
// login` stores the token under on a server.
func TestLoginAuthorityIsTheLiteralLoopbackAddress(t *testing.T) {
	workDir := asServer(t, 16471)
	got, err := loginAuthority(t.Context(), workDir, nil)
	if err != nil || got != "127.0.0.1:16471" {
		t.Errorf("loginAuthority = %q, %v; want 127.0.0.1:16471", got, err)
	}
}
