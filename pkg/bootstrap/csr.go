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

package bootstrap

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"k3sm.io/k3sm/pkg/certs"
	"k3sm.io/k3sm/pkg/defaults"
)

// The canonical kubelet identity. The Node authorizer keys off exactly this
// subject: CN=system:node:<nodeName>, O=system:nodes. --client-ca-file is wired
// unconditionally so these certs authenticate in every posture.
const (
	systemNodePrefix = "system:node:"
	systemNodesGroup = "system:nodes"
)

// Sentinel errors. Compare with errors.Is.
var (
	// ErrEmptyIdentity is returned when a NodeIdentity is missing its name or IP.
	ErrEmptyIdentity = errors.New("bootstrap: node identity missing name or InternalIP")
	// ErrCrossNodeSAN is returned when a CSR requests a SAN (an IP or a node name)
	// that is not bound to the authenticated node — the approver refuses to mint a
	// certificate naming a node other than the one the bootstrap identity proved.
	ErrCrossNodeSAN = errors.New("bootstrap: CSR requests a SAN bound to a different node")
	// ErrUnsupportedCSRKey is returned when a CSR's public key is not one a node
	// credential may be issued over: an unknown algorithm, a curve outside the NIST
	// set the rest of the stack speaks, or an RSA modulus outside the accepted
	// size range.
	ErrUnsupportedCSRKey = errors.New("bootstrap: CSR public key is not an acceptable node key")
	// ErrNetserveCSRSAN is returned when a netserve CSR requests any SAN. The
	// netserve identity is a client identity named by its subject alone, so a SAN
	// in its CSR is either a mistake or an attempt to have the signer vouch for
	// a name it never checked.
	ErrNetserveCSRSAN = errors.New("bootstrap: a netserve CSR may request no SAN")
)

// The RSA modulus bounds a node CSR may carry. k3sm's own client mints P-256
// (join.go generateCSR); the bounds exist for a CSR this server did not generate.
//
// The UPPER bound is not a cryptographic judgement — a larger modulus is stronger
// — it is a cost one. Verifying a CSR's self-signature is work the server does for
// an unauthenticated caller, and it grows steeply with the modulus, so an
// unbounded key size is an amount of CPU per request that the request chooses.
// 4096 is well above anything a node will present and far below the sizes that
// make the verification expensive.
const (
	minRSAKeyBits = 2048
	maxRSAKeyBits = 4096
)

// CheckNodeCSR validates everything about a joining node's CSR that can be judged
// WITHOUT the mesh address the enroll has not yet assigned: the self-signature
// (the proof that the requester holds the private key), the public key, and the
// half of the SAN policy that does not depend on the address — no DNS SAN naming
// another identity, reserved for the apiserver (reserved adds a server's
// configured names) or naming a Service, and no more IP SANs than the one a node
// may assert about itself.
//
// It exists to be called BEFORE the enroll. The enroll ALLOCATES this node's pod
// /24, so every rejection on its far side leaves a MeshPeer and an index behind;
// a token holder could otherwise burn the cluster's index space with joins that
// abort at a CSR it never intended to be signed. What this cannot judge — whether
// an IP SAN is the address the allocator actually assigned — stays with the
// approver (NodeIdentity.checkSANs), which is the only thing left on the far side.
func CheckNodeCSR(csr *x509.CertificateRequest, nodeName string, reserved ...string) error {
	if csr == nil {
		return ErrEmptyIdentity
	}
	return checkNodeCSR(csr, csr.DNSNames, nodeName, reserved)
}

// CheckServingCSR is CheckNodeCSR for a kubelet serving request. It differs in one
// way: released k3sm agents list localhost in this request, so that one entry is
// disregarded rather than refused. A request's SANs are never copied into the
// certificate, which names only the node and its assigned address.
func CheckServingCSR(csr *x509.CertificateRequest, nodeName string, reserved ...string) error {
	if csr == nil {
		return ErrEmptyIdentity
	}
	return checkNodeCSR(csr, withoutLocalhost(csr.DNSNames), nodeName, reserved)
}

// withoutLocalhost returns names with the localhost entry released agents send
// taken out.
func withoutLocalhost(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == "localhost" })
}

// checkNodeCSR is the shared body of CheckNodeCSR and CheckServingCSR, judging
// dnsNames as the request's DNS SANs.
func checkNodeCSR(csr *x509.CertificateRequest, dnsNames []string, nodeName string, reserved []string) error {
	if nodeName == "" {
		return ErrEmptyIdentity
	}
	// The KEY is judged before the SIGNATURE, deliberately. Verifying the
	// self-signature is the expensive step and its cost is set by the key the
	// caller chose; refusing an unacceptable key first means an oversized modulus
	// costs a bit-length comparison rather than a verification.
	if err := checkCSRKey(csr.PublicKey); err != nil {
		return err
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("verify CSR self-signature: %w", err)
	}
	if err := checkDNSSANs(dnsNames, nodeName, reserved); err != nil {
		return err
	}
	if len(csr.IPAddresses) > 1 {
		return fmt.Errorf("%w: %d IP SANs requested, and a node asserts at most its own address", ErrCrossNodeSAN, len(csr.IPAddresses))
	}
	return nil
}

// checkCSRKey accepts the key types a node credential may be issued over: NIST
// ECDSA, Ed25519, and RSA between minRSAKeyBits and maxRSAKeyBits. Anything else
// is refused rather than handed to the CA, because a key the signer accepts but
// the kubelet's TLS stack cannot use fails much later and much less legibly — and
// because an oversized modulus is CPU the request is spending on the server's
// behalf (see the bounds).
func checkCSRKey(pub any) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return nil
		}
		return fmt.Errorf("%w: the ECDSA curve is outside P-256/P-384/P-521", ErrUnsupportedCSRKey)
	case ed25519.PublicKey:
		return nil
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		if bits < minRSAKeyBits {
			return fmt.Errorf("%w: the RSA key is %d bits, below the %d-bit minimum", ErrUnsupportedCSRKey, bits, minRSAKeyBits)
		}
		if bits > maxRSAKeyBits {
			return fmt.Errorf("%w: the RSA key is %d bits, above the %d-bit maximum", ErrUnsupportedCSRKey, bits, maxRSAKeyBits)
		}
		return nil
	default:
		return fmt.Errorf("%w: %T", ErrUnsupportedCSRKey, pub)
	}
}

// checkDNSSANs rejects any DNS SAN not bound to nodeName, and any reserved name
// (isReservedName, with reserved as the configured names) or Service DNS name
// (IsServiceDNSName) whatever the node is called. The permitted set — the bare node
// name and its system:node: form — is fixed by the node's NAME alone, which is what
// makes this half of the SAN policy decidable before the enroll assigns an address
// (see CheckNodeCSR).
func checkDNSSANs(names []string, nodeName string, reserved []string) error {
	for _, d := range names {
		bare := strings.TrimPrefix(d, systemNodePrefix)
		if isReservedName(bare, reserved) {
			return fmt.Errorf("%w: DNS SAN %q is reserved for the apiserver, the cluster registry or the local host", ErrCrossNodeSAN, d)
		}
		// The default domain is enough here: a SAN must equal the node name, and
		// that name is judged under the configured domain by the join handler and
		// by NodeIdentity.validate.
		if IsServiceDNSName(bare, "") {
			return fmt.Errorf("%w: DNS SAN %q is a Service DNS name", ErrCrossNodeSAN, d)
		}
		switch d {
		case nodeName, systemNodePrefix + nodeName:
		default:
			return fmt.Errorf("%w: DNS SAN %q is not node %q", ErrCrossNodeSAN, d, nodeName)
		}
	}
	return nil
}

// NodeIdentity is the authenticated bootstrap context a CSR is approved against: the
// node name the node-password bound and the node's InternalIP. The approver binds
// the issued certificate's subject + SANs to THIS identity, so a node cannot obtain
// a credential or serving cert for any name/address but its own.
type NodeIdentity struct {
	// NodeName is the node name the node-password is bound to.
	NodeName string
	// InternalIP is the node's advertised InternalIP — the only IP SAN the approver
	// permits in an issued certificate.
	InternalIP string
	// Reserved holds the configured DNS names no node may take (a server's
	// --tls-san and the cluster registry's Service names), beside the fixed set isReservedName always refuses.
	Reserved []string
	// ClusterDomain is the configured cluster DNS domain, under which no node may be
	// named (CheckServiceNodeName). Empty means the default domain alone.
	ClusterDomain string
}

// ErrReservedNodeAddress refuses an identity whose address is the kubernetes
// Service IP, the address a worker verifies its apiserver against. The allocator
// assigns from the cluster pod range and never yields it; this keeps that true at
// the signer. Compare with errors.Is.
var ErrReservedNodeAddress = errors.New("the address is the kubernetes Service IP, which no node may hold")

// kubernetesServiceIP is the first address of defaults.ServiceCIDR.
var kubernetesServiceIP = net.IP(netip.MustParsePrefix(defaults.ServiceCIDR).Masked().Addr().Next().AsSlice())

// validate checks the identity is fully specified and neither reserved nor holding
// a reserved address, and returns the parsed IP.
func (id NodeIdentity) validate() (net.IP, error) {
	if id.NodeName == "" || id.InternalIP == "" {
		return nil, ErrEmptyIdentity
	}
	ip := net.ParseIP(id.InternalIP)
	if ip == nil {
		return nil, fmt.Errorf("%w: InternalIP %q is not an IP", ErrEmptyIdentity, id.InternalIP)
	}
	if err := CheckReservedNodeName(id.NodeName, id.Reserved); err != nil {
		return nil, err
	}
	if err := CheckServiceNodeName(id.NodeName, id.ClusterDomain); err != nil {
		return nil, err
	}
	if ip.Equal(kubernetesServiceIP) {
		return nil, fmt.Errorf("node %q: %w", id.NodeName, ErrReservedNodeAddress)
	}
	return ip, nil
}

// checkSANs rejects any SAN in the CSR not bound to id: an IP SAN other than the
// node InternalIP, or a DNS SAN in dnsNames naming a node other than id.NodeName
// (system:node: and the bare name are the only permitted DNS SANs). This is the
// cross-node-SAN guard the CSR auto-approver enforces.
func (id NodeIdentity) checkSANs(csr *x509.CertificateRequest, dnsNames []string, ip net.IP) error {
	for _, reqIP := range csr.IPAddresses {
		if !reqIP.Equal(ip) {
			return fmt.Errorf("%w: IP SAN %s is not node %q InternalIP %s", ErrCrossNodeSAN, reqIP, id.NodeName, id.InternalIP)
		}
	}
	return checkDNSSANs(dnsNames, id.NodeName, id.Reserved)
}

// ApproveAndSignNodeCSR validates csr against id (rejecting any cross-node SAN) and,
// on success, signs it with the SIGNING CA as a CLIENT certificate with the
// authoritative subject CN=system:node:<id.NodeName>, O=system:nodes and exactly the
// node InternalIP as an IP SAN. The CSR's own subject is ignored — the server sets
// the identity. This is the HTTP-CSR issuance the join exchange uses to hand a node
// its kubelet client credential (never the admin kubeconfig).
func ApproveAndSignNodeCSR(signingCA *certs.CA, csr *x509.CertificateRequest, id NodeIdentity, validFor time.Duration) ([]byte, error) {
	ip, err := id.validate()
	if err != nil {
		return nil, err
	}
	if err := id.checkSANs(csr, csr.DNSNames, ip); err != nil {
		return nil, err
	}
	subject := pkix.Name{
		CommonName:   systemNodePrefix + id.NodeName,
		Organization: []string{systemNodesGroup},
	}
	return signingCA.SignClientCSR(csr, subject, nil, []net.IP{ip}, validFor)
}

// ApproveAndSignKubeletServing validates csr against id and signs it with the
// CLUSTER CA as a SERVING certificate (CN=id.NodeName) carrying only the node
// InternalIP + name as SANs, so the apiserver — started --kubelet-certificate-authority=<cluster
// CA> — verifies the node's :10250 endpoint and remote exec/logs are not MITM-able.
// The node keeps its own serving private key (the server signs only its CSR).
func ApproveAndSignKubeletServing(clusterCA *certs.CA, csr *x509.CertificateRequest, id NodeIdentity, validFor time.Duration) ([]byte, error) {
	ip, err := id.validate()
	if err != nil {
		return nil, err
	}
	if err := id.checkSANs(csr, withoutLocalhost(csr.DNSNames), ip); err != nil {
		return nil, err
	}
	subject := pkix.Name{CommonName: id.NodeName}
	return clusterCA.SignServingCSR(csr, subject, []string{id.NodeName}, []net.IP{ip}, validFor)
}

// CheckNetserveCSR validates a netserve CSR as far as the request alone allows:
// an acceptable key, a valid self-signature (proof the requester holds the
// private key) and no SAN of any kind. The key is judged before the signature for
// the reason CheckNodeCSR gives.
func CheckNetserveCSR(csr *x509.CertificateRequest) error {
	if csr == nil {
		return ErrEmptyIdentity
	}
	if err := checkCSRKey(csr.PublicKey); err != nil {
		return err
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("verify CSR self-signature: %w", err)
	}
	if len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return ErrNetserveCSRSAN
	}
	return nil
}

// ApproveAndSignNetserveCSR validates csr (CheckNetserveCSR) and signs it with
// the SIGNING CA as nodeName's netserve CLIENT certificate: the authoritative
// subject certs.NetserveSubject(nodeName), no SANs, ExtKeyUsageClientAuth. The
// CSR's own subject is ignored. nodeName must already be authenticated by the
// caller: the join's node-password binding, or the presenting node certificate
// on NetserveCertPath.
func ApproveAndSignNetserveCSR(signingCA *certs.CA, csr *x509.CertificateRequest, nodeName string, validFor time.Duration) ([]byte, error) {
	if nodeName == "" {
		return nil, ErrEmptyIdentity
	}
	if err := CheckNetserveCSR(csr); err != nil {
		return nil, err
	}
	return signingCA.SignClientCSR(csr, certs.NetserveSubject(nodeName), nil, nil, validFor)
}
