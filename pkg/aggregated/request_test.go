//go:build k3sm_flag_pod_connect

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

package aggregated_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"k3sm.io/k3sm/pkg/aggregated"
	"k3sm.io/k3sm/pkg/certs"
	_ "k3sm.io/k3sm/pkg/connect" // registers the API under test
)

const (
	group     = "connect.k3sm.io"
	kindsPath = "/apis/" + group + "/v1alpha1/connectionkinds"
)

// authority issues client certificates.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newAuthority(t *testing.T, cn string) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := template(cn)
	tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return authority{cert, key}
}

func (a authority) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
}

func (a authority) issue(t *testing.T, cn string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, template(cn), a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func template(cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

// api returns the registered API of the group.
func api(t *testing.T) aggregated.API {
	t.Helper()
	all := aggregated.APIs()
	i := slices.IndexFunc(all, func(a aggregated.API) bool { return a.Group == group })
	if i < 0 {
		t.Fatalf("no API of group %s is registered", group)
	}
	return all[i]
}

// env is the handler of the registered API on a loopback TLS listener. Its cluster
// grants alice every right and nobody else any.
type env struct {
	srv *httptest.Server

	mu      sync.Mutex // guards reviews
	reviews []authzv1.SubjectAccessReviewSpec
}

func newEnv(t *testing.T, requestHeaderCA []byte) *env {
	t.Helper()
	e := &env{}
	client := fake.NewClientset()
	client.PrependReactor("create", "subjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		sar := a.(k8stesting.CreateAction).GetObject().(*authzv1.SubjectAccessReview).DeepCopy()
		e.mu.Lock()
		defer e.mu.Unlock()
		e.reviews = append(e.reviews, sar.Spec)
		sar.Status.Allowed = sar.Spec.User == "alice"
		return true, sar, nil
	})
	h, err := api(t).Handler(aggregated.Host{
		Client:          client,
		RequestHeaderCA: requestHeaderCA,
		NodeConn: func(context.Context, string) (grpc.ClientConnInterface, error) {
			return nil, errors.New("no node is needed")
		},
		Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	// The listener asks for a certificate and checks none, so that every refusal
	// here is the handler's own.
	e.srv = httptest.NewUnstartedServer(h)
	e.srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) asked() []authzv1.SubjectAccessReviewSpec {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.reviews)
}

// get sends a GET with a client certificate, or with none, and returns the code and
// the kind and reason of the JSON answer.
func (e *env) get(t *testing.T, cert *tls.Certificate, path string, header http.Header) (code int, kind string, reason metav1.StatusReason) {
	t.Helper()
	tr := e.srv.Client().Transport.(*http.Transport).Clone()
	t.Cleanup(tr.CloseIdleConnections)
	if cert != nil {
		tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Kind   string              `json:"kind"`
		Reason metav1.StatusReason `json:"reason"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("GET %s: %d, and the body is not JSON: %v", path, resp.StatusCode, err)
	}
	return resp.StatusCode, body.Kind, body.Reason
}

// TestRequestUserComesFromTheHeaders holds that the rights are checked for the whole
// user that the front proxy names, and for nobody when it names none.
func TestRequestUserComesFromTheHeaders(t *testing.T) {
	ca := newAuthority(t, "request-header-ca")
	proxy := ca.issue(t, certs.ProxyClientCN)
	for _, tc := range []struct {
		name   string
		header http.Header
		code   int
		reason metav1.StatusReason
		user   string // whom the review is for; none when empty
	}{
		{"a user with the right", http.Header{
			"X-Remote-User": {"alice"}, "X-Remote-Uid": {"7"}, "X-Remote-Group": {"dev", "ops"}, "X-Remote-Extra-Team": {"red"},
		}, http.StatusOK, "", "alice"},
		{"a user without it", http.Header{
			"X-Remote-User": {"bob"}, "X-Remote-Uid": {"7"}, "X-Remote-Group": {"dev", "ops"}, "X-Remote-Extra-Team": {"red"},
		}, http.StatusForbidden, metav1.StatusReasonForbidden, "bob"},
		{"groups without a user", http.Header{"X-Remote-Group": {"system:masters"}}, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, ""},
		{"no headers", nil, http.StatusUnauthorized, metav1.StatusReasonUnauthorized, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, ca.pem())
			code, _, reason := e.get(t, proxy, kindsPath, tc.header)
			if code != tc.code || reason != tc.reason {
				t.Fatalf("answer = %d %q, want %d %q", code, reason, tc.code, tc.reason)
			}
			asked := e.asked()
			if tc.user == "" {
				if len(asked) != 0 {
					t.Fatalf("rights were checked for %+v, want nobody", asked)
				}
				return
			}
			if len(asked) != 1 {
				t.Fatalf("%d reviews, want one", len(asked))
			}
			s := asked[0]
			if s.User != tc.user || s.UID != "7" || !slices.Equal(s.Groups, []string{"dev", "ops"}) || !slices.Equal(s.Extra["team"], []string{"red"}) {
				t.Errorf("the review is for %+v, want %s with its uid, groups and extra", s, tc.user)
			}
			if a := s.ResourceAttributes; a == nil || a.Verb != "list" || a.Group != group || a.Resource != "connectionkinds" {
				t.Errorf("the review asks for %+v, want list connectionkinds", a)
			}
		})
	}
}

// TestRequestIsRoutedByGroup holds that the handler answers for the group it is
// registered under and for no other.
func TestRequestIsRoutedByGroup(t *testing.T) {
	ca := newAuthority(t, "request-header-ca")
	proxy := ca.issue(t, certs.ProxyClientCN)
	e := newEnv(t, ca.pem())
	for _, tc := range []struct {
		path string
		code int
		kind string
	}{
		{"/apis", http.StatusOK, "APIGroupList"},
		{"/apis/" + group, http.StatusOK, "APIGroup"},
		{"/apis/" + group + "/v1alpha1", http.StatusOK, "APIResourceList"},
		{kindsPath, http.StatusOK, "ConnectionKindList"},
		{"/apis/" + group + "/v2", http.StatusNotFound, "Status"},
		{"/apis/other.k3sm.io", http.StatusNotFound, "Status"},
		{"/apis/other.k3sm.io/v1alpha1/connectionkinds", http.StatusNotFound, "Status"},
		{"/api/v1/pods", http.StatusNotFound, "Status"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			code, kind, _ := e.get(t, proxy, tc.path, http.Header{"X-Remote-User": {"alice"}})
			if code != tc.code || kind != tc.kind {
				t.Fatalf("answer = %d %s, want %d %s", code, kind, tc.code, tc.kind)
			}
		})
	}
}

// TestRequestWithoutTheFrontProxyIsRefused holds that identity headers count for
// nothing from a client that does not prove it is the front proxy.
func TestRequestWithoutTheFrontProxyIsRefused(t *testing.T) {
	ca, other := newAuthority(t, "request-header-ca"), newAuthority(t, "signing-ca")
	for _, tc := range []struct {
		name string
		cert *tls.Certificate
	}{
		{"no certificate", nil},
		{"another name of the same CA", ca.issue(t, "system:node:mac-2")},
		{"the same name of another CA", other.issue(t, certs.ProxyClientCN)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, ca.pem())
			code, kind, reason := e.get(t, tc.cert, kindsPath, http.Header{
				"X-Remote-User": {"alice"}, "X-Remote-Group": {"system:masters"}, "Authorization": {"Bearer x"},
			})
			if code != http.StatusUnauthorized || kind != "Status" || reason != metav1.StatusReasonUnauthorized {
				t.Fatalf("answer = %d %s %q, want 401 Unauthorized", code, kind, reason)
			}
			if asked := e.asked(); len(asked) != 0 {
				t.Fatalf("rights were checked for %+v, want nobody", asked)
			}
		})
	}
}

// TestHandlerNeedsTheFrontProxyCA holds that a server with no CA to know the front
// proxy by serves nothing, rather than something unauthenticated.
func TestHandlerNeedsTheFrontProxyCA(t *testing.T) {
	for _, tc := range []struct {
		name string
		ca   []byte
	}{
		{"none", nil},
		{"not PEM", []byte("ca")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := api(t).Handler(aggregated.Host{
				Client:          fake.NewClientset(),
				RequestHeaderCA: tc.ca,
				NodeConn: func(context.Context, string) (grpc.ClientConnInterface, error) {
					return nil, errors.New("no node is needed")
				},
			})
			if err == nil {
				t.Fatal("a handler without the front proxy's CA was made")
			}
		})
	}
}
