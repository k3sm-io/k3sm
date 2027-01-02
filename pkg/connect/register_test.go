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

package connect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authentication/user"

	"k3sm.io/k3sm/pkg/addons"
	"k3sm.io/k3sm/pkg/aggregated"
	"k3sm.io/k3sm/pkg/certs"
)

// TestPublish holds what a server applies, under which manager, and that it is
// nothing until the group is declared as served or where no Service can reach.
func TestPublish(t *testing.T) {
	good := aggregated.Endpoint{Node: "mac-1", Address: netip.MustParseAddr("100.64.0.1"), Port: 6460, CABundle: []byte("pem")}
	loopback := good
	loopback.Address = netip.MustParseAddr("127.0.0.1")
	for _, tc := range []struct {
		name     string
		declared bool
		endpoint aggregated.Endpoint
		err      error
		kinds    string
	}{
		{"declared", true, good, nil, "Service EndpointSlice APIService"},
		{"not declared", false, good, errNotDeclared, ""},
		{"loopback", true, loopback, aggregated.ErrNoEndpoint, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := groupDeclared
			t.Cleanup(func() { groupDeclared = old })
			groupDeclared = func(group string) bool { return tc.declared && group == "connect.k3sm.io" }
			var kinds []string
			err := publish(t.Context(), func(_ context.Context, obj runtime.Object, manager string) error {
				kinds = append(kinds, obj.GetObjectKind().GroupVersionKind().Kind)
				if manager != addons.AggregatedAPIFieldManager {
					t.Errorf("applied under %q, want %q", manager, addons.AggregatedAPIFieldManager)
				}
				if s, ok := obj.(*discoveryv1.EndpointSlice); ok {
					if s.Name != addons.AggregatedAPISliceName(ServiceName, "mac-1") || s.Labels[discoveryv1.LabelServiceName] != ServiceName ||
						len(s.Endpoints) != 1 || *s.Endpoints[0].NodeName != "mac-1" {
						t.Errorf("slice = %+v, want this node's endpoint alone", s)
					}
				}
				return nil
			}, tc.endpoint)
			if !errors.Is(err, tc.err) {
				t.Fatalf("publish = %v, want %v", err, tc.err)
			}
			if got := strings.Join(kinds, " "); got != tc.kinds {
				t.Fatalf("applied %q, want %q", got, tc.kinds)
			}
		})
	}
}

// issue returns a certificate for cn, signed by parent or by itself.
func issue(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if parent == nil {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// TestFrontProxy holds that the identity headers are read behind the front proxy's
// certificate and behind no other.
func TestFrontProxy(t *testing.T) {
	ca, caKey := issue(t, "request-header-ca", nil, nil)
	other, otherKey := issue(t, "signing-ca", nil, nil)
	proxy, _ := issue(t, certs.ProxyClientCN, ca, caKey)
	node, _ := issue(t, "system:node:mac-2", ca, caKey)
	forged, _ := issue(t, certs.ProxyClientCN, other, otherKey)
	authn, err := FrontProxy(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		certs []*x509.Certificate
		ok    bool
	}{
		{"the front proxy", []*x509.Certificate{proxy}, true},
		{"another name of the same CA", []*x509.Certificate{node}, false},
		{"the same name of another CA", []*x509.Certificate{forged}, false},
		{"no certificate", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: tc.certs}, Header: http.Header{
				"X-Remote-User": {"alice"}, "X-Remote-Group": {"dev"}, "Authorization": {"Bearer x"},
			}}
			resp, ok, err := authn.AuthenticateRequest(r)
			if ok != tc.ok {
				t.Fatalf("authenticated = %v, %v, want %v", ok, err, tc.ok)
			}
			if ok && (resp.User.GetName() != "alice" || resp.User.GetGroups()[0] != "dev") {
				t.Fatalf("user = %+v, want alice", resp.User)
			}
		})
	}
	if _, err := FrontProxy(nil); err == nil {
		t.Error("a front proxy without a CA was accepted")
	}
}

type fakeReviewer struct {
	got    *authzv1.SubjectAccessReview
	status authzv1.SubjectAccessReviewStatus
	err    error
}

func (f *fakeReviewer) Create(_ context.Context, sar *authzv1.SubjectAccessReview, _ metav1.CreateOptions) (*authzv1.SubjectAccessReview, error) {
	f.got = sar
	return &authzv1.SubjectAccessReview{Status: f.status}, f.err
}

// TestAccessReviews holds that only a plain yes allows, and that the review names
// the whole user.
func TestAccessReviews(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  authzv1.SubjectAccessReviewStatus
		err     error
		allowed bool
	}{
		{"allowed", authzv1.SubjectAccessReviewStatus{Allowed: true}, nil, true},
		{"not allowed", authzv1.SubjectAccessReviewStatus{}, nil, false},
		{"allowed and denied", authzv1.SubjectAccessReviewStatus{Allowed: true, Denied: true}, nil, false},
		{"not evaluated", authzv1.SubjectAccessReviewStatus{EvaluationError: "no"}, nil, false},
		{"not answered", authzv1.SubjectAccessReviewStatus{Allowed: true}, errors.New("away"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeReviewer{status: tc.status, err: tc.err}
			u := &user.DefaultInfo{Name: "alice", UID: "7", Groups: []string{"dev"}, Extra: map[string][]string{"k": {"v"}}}
			allowed, _ := AccessReviews{Client: f}.Authorize(t.Context(), u, authzv1.ResourceAttributes{Verb: "get", Resource: "pods"})
			if allowed != tc.allowed {
				t.Fatalf("allowed = %v, want %v", allowed, tc.allowed)
			}
			s := f.got.Spec
			if s.User != "alice" || s.UID != "7" || s.Groups[0] != "dev" || s.Extra["k"][0] != "v" || s.ResourceAttributes.Verb != "get" {
				t.Errorf("the review asks for %+v", s)
			}
		})
	}
}
