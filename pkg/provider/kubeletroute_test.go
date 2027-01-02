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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"k3sm.io/k3sm/pkg/certs"
)

// TestKubeletRouteIdentity holds that a route with an identity of its own serves it
// alone, that the identity reaches nothing else, and that the posture it was added to
// is unchanged.
func TestKubeletRouteIdentity(t *testing.T) {
	const own, route = "own-client", "/own/route"
	pki := newKubeletTestPKI(t)
	base, err := NewKubeletEndpointAuth(pki.signing.CertPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := base.WithRouteIdentity(own, route)
	if err != nil {
		t.Fatal(err)
	}
	state := func(cn string) *tls.ConnectionState {
		if cn == "" {
			return &tls.ConnectionState{}
		}
		certPEM, _, err := pki.signing.IssueClient(cn, nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		leaf := parseLeafPEM(t, certPEM)
		return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}
	for _, tc := range []struct {
		name string
		auth *KubeletEndpointAuth
		cn   string
		path string
		want int
	}{
		{"own identity on its route", auth, own, route, http.StatusOK},
		{"own identity on exec", auth, own, execPath, http.StatusForbidden},
		{"own identity below its route", auth, own, route + "/x", http.StatusForbidden},
		{"own identity on metrics", auth, own, "/metrics/resource", http.StatusForbidden},
		{"apiserver on the route", auth, certs.APIServerKubeletClientCN, route, http.StatusForbidden},
		{"apiserver on exec", auth, certs.APIServerKubeletClientCN, execPath, http.StatusOK},
		{"a node on the route", auth, "system:node:worker-2", route, http.StatusForbidden},
		{"nobody on the route", auth, "", route, http.StatusUnauthorized},
		{"own identity on the posture before", base, own, route, http.StatusForbidden},
		{"apiserver on the posture before", base, certs.APIServerKubeletClientCN, route, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			served := false
			h := tc.auth.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true }))
			r := httptest.NewRequest(http.MethodPost, tc.path, nil)
			r.TLS = state(tc.cn)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want || served != (tc.want == http.StatusOK) {
				t.Errorf("status = %d, served = %v, want %d", w.Code, served, tc.want)
			}
		})
	}
}

// TestKubeletRouteIdentityRefused holds that no call takes a route from the identity
// that has it, or gives the apiserver's identity a meaning of its own.
func TestKubeletRouteIdentityRefused(t *testing.T) {
	pki := newKubeletTestPKI(t)
	base, err := NewKubeletEndpointAuth(pki.signing.CertPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := base.WithRouteIdentity("own-client", "/own/route")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, cn string
		paths    []string
	}{
		{"no identity", "", []string{"/a"}},
		{"the apiserver's identity", certs.APIServerKubeletClientCN, []string{"/a"}},
		{"no paths", "second", nil},
		{"a relative path", "second", []string{"a"}},
		{"a taken path", "second", []string{"/a", "/own/route"}},
		{"a path given twice", "second", []string{"/a", "/a"}},
		{"a token route", "second", []string{"/metrics/resource"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := auth.WithRouteIdentity(tc.cn, tc.paths...); !errors.Is(err, ErrRouteIdentity) || got != nil {
				t.Errorf("WithRouteIdentity = %v, %v, want ErrRouteIdentity", got, err)
			}
		})
	}
}
