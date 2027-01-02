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

package bootstrap_test

import (
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"k3sm.io/k3sm/pkg/bootstrap"
	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/registrysvc"
)

// TestNodeNameThatIsAServiceNameRefused pins that a node cannot take a Service DNS
// name, at the join or at either signer, and that ordinary names which only resemble
// one still join and still get a certificate naming them.
func TestNodeNameThatIsAServiceNameRefused(t *testing.T) {
	t.Parallel()
	const custom = "corp.internal"
	for _, tc := range []struct {
		name string
		node string
		// domain is the server's configured cluster domain.
		domain  string
		refused bool
		// underConfigured marks a name only the configured domain refuses.
		underConfigured bool
		// notCanonical marks a spelling the join refuses before it judges the name.
		notCanonical bool
	}{
		{name: "the svc form", node: "x.ns.svc", refused: true},
		{name: "the full form", node: "x.ns.svc.cluster.local", refused: true},
		{name: "the svc form under another domain", node: "x.ns.svc.example.test", refused: true},
		{name: "svc alone", node: "svc", refused: true},
		{name: "a Pod name under the default domain", node: "10-0-0-1.ns.pod.cluster.local", refused: true},
		{name: "the default domain itself", node: "cluster.local", refused: true},
		{name: "the default domain when another is configured", node: "worker.cluster.local", domain: custom, refused: true},
		{name: "the configured domain", node: "worker.corp.internal", domain: custom, refused: true, underConfigured: true},
		{name: "the configured domain itself", node: "corp.internal", domain: custom, refused: true, underConfigured: true},
		{name: "a configured domain in mixed case with a trailing dot", node: "worker.corp.internal", domain: "Corp.Internal.", refused: true, underConfigured: true},
		{name: "mixed case svc form", node: "X.ns.SVC", refused: true, notCanonical: true},
		{name: "mixed case full form", node: "x.ns.Svc.Cluster.Local", refused: true, notCanonical: true},
		{name: "svc form with a trailing dot", node: "x.ns.svc.", refused: true, notCanonical: true},
		{name: "full form with a trailing dot", node: "x.ns.svc.cluster.local.", refused: true, notCanonical: true},

		{name: "a plain name", node: "node1"},
		{name: "a hyphenated name", node: "mac-studio"},
		{name: "a domain name", node: "a.example.com"},
		{name: "svc inside a label", node: "svc1"},
		{name: "a label ending in svc", node: "mysvc.example.com"},
		{name: "a last label ending in svc", node: "node.mysvc"},
		{name: "a leading svc label", node: "svc.example.com"},
		{name: "a label ending in the default domain's first", node: "node.mycluster.local"},
		{name: "a custom domain that is not configured", node: "worker.corp.internal"},
		{name: "a label ending in the configured domain's first", node: "node.mycorp.internal", domain: custom},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := bootstrap.CheckServiceNodeName(tc.node, tc.domain); errors.Is(err, bootstrap.ErrReservedNodeName) != tc.refused {
				t.Errorf("CheckServiceNodeName(%q, %q) = %v, want refused %v", tc.node, tc.domain, err, tc.refused)
			}
			// The agent's own refusal and warning rest on this one, which knows only
			// the default domain.
			if err := bootstrap.CheckReservedNodeName(tc.node, nil); errors.Is(err, bootstrap.ErrReservedNodeName) != (tc.refused && !tc.underConfigured) {
				t.Errorf("CheckReservedNodeName(%q, nil) = %v, want refused %v", tc.node, err, tc.refused && !tc.underConfigured)
			}
			t.Run("join", func(t *testing.T) {
				t.Parallel()
				testServiceNameJoin(t, tc.node, tc.domain, tc.refused, tc.notCanonical)
			})
			t.Run("CSR", func(t *testing.T) {
				t.Parallel()
				testServiceNameCSR(t, tc.node, tc.domain, tc.refused, tc.underConfigured)
			})
		})
	}
}

// testServiceNameJoin posts one join for node. A refusal binds no node-password and
// runs no enroll.
func testServiceNameJoin(t *testing.T, node, domain string, refused, notCanonical bool) {
	t.Helper()
	passwords := bootstrap.NewMemoryNodePasswords()
	enroller := newPeerStoreEnroller("100.64.3.0/24", "100.64.3.1")
	srv, token := reservedJoinServer(t, enroller, nil, func(cfg *bootstrap.ServerConfig) {
		cfg.ClusterDomain = domain
		cfg.NodePasswords = passwords
	})
	status, body := postReservedJoin(t, srv, token, node, nil, []string{node})
	if !refused {
		if status != http.StatusOK {
			t.Errorf("status = %d (%s), want 200", status, body)
		}
		return
	}
	if status != http.StatusBadRequest {
		t.Errorf("status = %d (%s), want 400", status, body)
	}
	if !notCanonical && (!strings.Contains(body, node) || !strings.Contains(body, "Service DNS name") || !strings.Contains(body, "--node-name")) {
		t.Errorf("refusal %q must name the node, say why, and name the remedy", body)
	}
	if _, bound := passwords.StoredHash(node); bound {
		t.Error("a refused name was bound to a node-password")
	}
	if n := enroller.calls(); n != 0 {
		t.Errorf("the enroller ran %d times for a refused name", n)
	}
}

// testServiceNameCSR drives both signers with the identity node, and the SAN check
// the join runs before its enroll.
func testServiceNameCSR(t *testing.T, node, domain string, refused, underConfigured bool) {
	t.Helper()
	ca, err := certs.NewCA("k3sm-cluster-ca")
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	id := bootstrap.NodeIdentity{NodeName: node, InternalIP: "100.64.3.1", ClusterDomain: domain}
	csr := newTestCSR(t, pkix.Name{CommonName: node}, nil, nil)
	servingPEM, servingErr := bootstrap.ApproveAndSignKubeletServing(ca, csr, id, time.Hour)
	_, clientErr := bootstrap.ApproveAndSignNodeCSR(ca, csr, id, time.Hour)
	listing := newTestCSR(t, pkix.Name{CommonName: node}, []string{node}, nil)
	sanErr := bootstrap.CheckNodeCSR(listing, node)

	if !refused {
		if clientErr != nil || sanErr != nil {
			t.Errorf("client signer = %v, CheckNodeCSR = %v, want both to accept", clientErr, sanErr)
		}
		if servingErr != nil {
			t.Fatalf("serving signer = %v, want it to accept", servingErr)
		}
		if leaf := parseCertPEM(t, servingPEM); !slices.Equal(leaf.DNSNames, []string{node}) {
			t.Errorf("DNS SANs = %v, want the node name alone", leaf.DNSNames)
		}
		return
	}
	if !errors.Is(servingErr, bootstrap.ErrReservedNodeName) {
		t.Errorf("serving signer = %v, want ErrReservedNodeName", servingErr)
	}
	if !errors.Is(clientErr, bootstrap.ErrReservedNodeName) {
		t.Errorf("client signer = %v, want ErrReservedNodeName", clientErr)
	}
	// CheckNodeCSR takes no cluster domain, so it judges the default one alone.
	if !underConfigured && !errors.Is(sanErr, bootstrap.ErrCrossNodeSAN) {
		t.Errorf("CheckNodeCSR = %v, want ErrCrossNodeSAN", sanErr)
	}
}

// TestRegistryServiceNamesRefusedAsNodeNames pins that no node takes a name the
// cluster's clients verify the registry by, the short forms included, when a server
// reserves them.
func TestRegistryServiceNamesRefusedAsNodeNames(t *testing.T) {
	t.Parallel()
	reserved := registrysvc.FlatServiceDNSNames("")
	for _, node := range []string{"registry-k3sm", "registry-k3sm.k3sm-registry"} {
		t.Run(node+" at the join", func(t *testing.T) {
			t.Parallel()
			enroller := newPeerStoreEnroller("100.64.3.0/24", "100.64.3.1")
			srv, token := reservedJoinServer(t, enroller, reserved)
			status, body := postReservedJoin(t, srv, token, node, nil, []string{node})
			if status != http.StatusBadRequest {
				t.Errorf("status = %d (%s), want 400", status, body)
			}
			if !strings.Contains(body, node) || !strings.Contains(body, "cluster registry") || !strings.Contains(body, "--node-name") {
				t.Errorf("refusal %q must name the node, say why, and name the remedy", body)
			}
			if n := enroller.calls(); n != 0 {
				t.Errorf("the enroller ran %d times for a refused name", n)
			}
		})
		t.Run(node+" at the CSR", func(t *testing.T) {
			t.Parallel()
			ca, err := certs.NewCA("k3sm-cluster-ca")
			if err != nil {
				t.Fatalf("CA: %v", err)
			}
			id := bootstrap.NodeIdentity{NodeName: node, InternalIP: "100.64.3.1", Reserved: reserved}
			csr := newTestCSR(t, pkix.Name{CommonName: node}, []string{node}, nil)
			if _, err := bootstrap.ApproveAndSignKubeletServing(ca, csr, id, time.Hour); !errors.Is(err, bootstrap.ErrReservedNodeName) {
				t.Errorf("serving signer = %v, want ErrReservedNodeName", err)
			}
			if _, err := bootstrap.ApproveAndSignNodeCSR(ca, csr, id, time.Hour); !errors.Is(err, bootstrap.ErrReservedNodeName) {
				t.Errorf("client signer = %v, want ErrReservedNodeName", err)
			}
			if err := bootstrap.CheckServingCSR(csr, node, reserved...); !errors.Is(err, bootstrap.ErrCrossNodeSAN) {
				t.Errorf("CheckServingCSR = %v, want ErrCrossNodeSAN", err)
			}
		})
	}
}
