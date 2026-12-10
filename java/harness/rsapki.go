package main

// rsapki.go — the RSA certificate chains of the client's RSA floor tests (NIST SP 800-131A: RSA below 2048 bits is
// refused). The server chains: the fake serves each on a gRPC and a JSON listener of its own,
// under cipheron's TLS policy, and writes the CA file the chain verifies through and the chain it presents.
//
//	ok                 an RSA-2048 leaf, under an RSA-2048 intermediate, under an RSA-2048 root: it passes
//	leaf1024           an RSA-1024 leaf under the same intermediate and root
//	intermediate1024   an RSA-2048 leaf under an RSA-1024 intermediate, under the RSA-2048 root
//	root1024           an RSA-2048 leaf under an RSA-2048 intermediate, under an RSA-1024 root
//	cross              an RSA-2048 leaf under an RSA-2048 intermediate cross-signed by an RSA-1024 root and by an
//	                   RSA-2048 root: the server presents the leaf and both intermediates, the CA file holds both
//	                   roots — one of its two verified chains passes
//	otherName          an RSA-2048 leaf under the RSA-2048 intermediate and root, for another server: it names
//	                   otherServerName and otherServerID only — the client must refuse it by host name and by SPIFFE
//	                   id (deep revision 2026-12-10, CL-9)
//
// The client chains, written as files only (certFile, keyFile), which the client must refuse at load when any RSA
// key in them is below 2048 bits:
//
//	client                  an RSA-2048 client leaf under the RSA-2048 intermediate: it passes
//	clientLeaf1024          an RSA-1024 client leaf under the RSA-2048 intermediate
//	clientIntermediate1024  an RSA-2048 client leaf under the RSA-1024 intermediate
//
// Every server leaf names serverID, localhost, 127.0.0.1 and ::1, as the fake's own leaf does; every client leaf
// names clientID. Keys are shared between the chains (three RSA-2048 keys and one RSA-1024 key), so the fake starts
// fast enough; only `harness fake -rsa` makes them.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"

	"github.com/nnicora/cipheron/cipherontest"
)

// rsaReady is one RSA chain's listeners and files: a server chain's listeners, CA file and presented chain, or a
// client chain's certificate and key files.
type rsaReady struct {
	TLS       string `json:"tls,omitempty"`
	HTTPTLS   string `json:"httpTls,omitempty"`
	CAFile    string `json:"caFile,omitempty"`
	ChainFile string `json:"chainFile,omitempty"`
	CertFile  string `json:"certFile,omitempty"`
	KeyFile   string `json:"keyFile,omitempty"`
}

// rsaChain is a chain: the certificates presented (leaf first), the leaf's key, and — for a server chain — the roots
// of its CA file.
type rsaChain struct {
	present []*x509.Certificate
	key     *rsa.PrivateKey
	roots   []*x509.Certificate
}

// certKind is what rsaCert issues.
type certKind int

const (
	kindCA certKind = iota
	kindServer
	kindClient
	kindOtherServer
)

// otherServerName and otherServerID are what the otherName leaf names: neither the address the client dials nor
// the fake's SPIFFE id.
const (
	otherServerName = "another-server.cipheron.test"
	otherServerID   = "spiffe://cipheron.test/another-server"
)

// serveRSAChains makes the chains, serves each server chain on a gRPC and a JSON listener (configure is the
// listeners' own, the handshake recorder; clientCA the CA of the client certificate they require), and writes every
// chain's files to dir.
func serveRSAChains(tb *shim, fake *cipherontest.Server, clientCA *cipherontest.CA, dir string,
	configure func(*tls.Config),
) (map[string]rsaReady, error) {
	k2048 := make([]*rsa.PrivateKey, 3)
	for i := range k2048 {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		k2048[i] = k
	}
	k1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}
	rootKey, interKey, leafKey := k2048[0], k2048[1], k2048[2]

	var firstErr error
	cert := func(cn string, kind certKind, key *rsa.PrivateKey, parent *x509.Certificate,
		parentKey crypto.Signer,
	) *x509.Certificate {
		if firstErr != nil {
			return nil
		}
		c, err := rsaCert(cn, kind, key, parent, parentKey)
		if err != nil {
			firstErr = fmt.Errorf("%s: %w", cn, err)
		}
		return c
	}
	root2048 := cert("rsa-2048 root", kindCA, rootKey, nil, nil)
	root1024 := cert("rsa-1024 root", kindCA, k1024, nil, nil)
	inter2048 := cert("rsa-2048 intermediate", kindCA, interKey, root2048, rootKey)
	inter1024 := cert("rsa-1024 intermediate", kindCA, k1024, root2048, rootKey)
	interUnder1024 := cert("rsa-2048 intermediate under the rsa-1024 root", kindCA, interKey, root1024, k1024)
	// One intermediate (one name, one key), signed by both roots.
	crossBy1024 := cert("rsa-2048 cross-signed intermediate", kindCA, interKey, root1024, k1024)
	crossBy2048 := cert("rsa-2048 cross-signed intermediate", kindCA, interKey, root2048, rootKey)
	leaf2048 := cert("rsa-2048 leaf", kindServer, leafKey, inter2048, interKey)
	leaf1024 := cert("rsa-1024 leaf", kindServer, k1024, inter2048, interKey)
	leafOther := cert("rsa-2048 leaf of another server", kindOtherServer, leafKey, inter2048, interKey)
	leafUnderInter1024 := cert("rsa-2048 leaf under the rsa-1024 intermediate", kindServer, leafKey, inter1024, k1024)
	leafUnderRoot1024 := cert("rsa-2048 leaf under the rsa-1024 root", kindServer, leafKey, interUnder1024, interKey)
	leafUnderCross := cert("rsa-2048 leaf under the cross-signed intermediate", kindServer, leafKey, crossBy1024,
		interKey)
	client2048 := cert("rsa-2048 client", kindClient, leafKey, inter2048, interKey)
	client1024 := cert("rsa-1024 client", kindClient, k1024, inter2048, interKey)
	clientUnderInter1024 := cert("rsa-2048 client under the rsa-1024 intermediate", kindClient, leafKey, inter1024,
		k1024)
	if firstErr != nil {
		return nil, firstErr
	}
	servers := map[string]rsaChain{
		"ok":               {[]*x509.Certificate{leaf2048, inter2048}, leafKey, []*x509.Certificate{root2048}},
		"leaf1024":         {[]*x509.Certificate{leaf1024, inter2048}, k1024, []*x509.Certificate{root2048}},
		"otherName":        {[]*x509.Certificate{leafOther, inter2048}, leafKey, []*x509.Certificate{root2048}},
		"intermediate1024": {[]*x509.Certificate{leafUnderInter1024, inter1024}, leafKey, []*x509.Certificate{root2048}},
		"root1024":         {[]*x509.Certificate{leafUnderRoot1024, interUnder1024}, leafKey, []*x509.Certificate{root1024}},
		"cross": {[]*x509.Certificate{leafUnderCross, crossBy1024, crossBy2048}, leafKey,
			[]*x509.Certificate{root1024, root2048}},
	}
	clients := map[string]rsaChain{
		"client":                 {[]*x509.Certificate{client2048, inter2048}, leafKey, nil},
		"clientLeaf1024":         {[]*x509.Certificate{client1024, inter2048}, k1024, nil},
		"clientIntermediate1024": {[]*x509.Certificate{clientUnderInter1024, inter1024}, leafKey, nil},
	}
	out := map[string]rsaReady{}
	for name, c := range servers {
		chainPEM, keyPEM, err := c.pems()
		if err != nil {
			return nil, err
		}
		leaf := &cipherontest.Leaf{Cert: c.present[0], ChainPEM: chainPEM, KeyPEM: keyPEM}
		httpTLS, err := serveHTTPTLS(tb, fake, leaf, clientCA, configure)
		if err != nil {
			return nil, fmt.Errorf("rsa chain %s: %w", name, err)
		}
		var caPEM []byte
		for _, r := range c.roots {
			caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Raw})...)
		}
		out[name] = rsaReady{
			TLS:       fake.ServeTLSConfig(tb, leaf, clientCA, configure),
			HTTPTLS:   httpTLS,
			CAFile:    cipherontest.Write(tb, dir, "rsa-"+name+"-ca.pem", caPEM, 0o644),
			ChainFile: cipherontest.Write(tb, dir, "rsa-"+name+"-chain.pem", chainPEM, 0o644),
		}
	}
	for name, c := range clients {
		chainPEM, keyPEM, err := c.pems()
		if err != nil {
			return nil, err
		}
		out[name] = rsaReady{
			CertFile: cipherontest.Write(tb, dir, "rsa-"+name+".pem", chainPEM, 0o644),
			KeyFile:  cipherontest.Write(tb, dir, "rsa-"+name+".key", keyPEM, 0o600),
		}
	}
	return out, nil
}

// pems is the chain's certificates and its leaf's key (PKCS #8), as PEM.
func (c rsaChain) pems() (chainPEM, keyPEM []byte, err error) {
	for _, cert := range c.present {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		return nil, nil, err
	}
	return chainPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}), nil
}

// rsaCert is a certificate named cn for key's public half — a CA, a server leaf (serverID, localhost and the loopback
// addresses) or a client leaf (clientID) — signed by parent's key, or self-signed when parent is nil.
func rsaCert(cn string, kind certKind, key *rsa.PrivateKey, parent *x509.Certificate, parentKey crypto.Signer,
) (*x509.Certificate, error) {
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          sn.Add(sn, big.NewInt(1)),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	switch kind {
	case kindCA:
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	case kindServer:
		id, err := url.Parse(serverID)
		if err != nil {
			return nil, err
		}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
		tmpl.URIs = []*url.URL{id}
	case kindOtherServer:
		id, err := url.Parse(otherServerID)
		if err != nil {
			return nil, err
		}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{otherServerName}
		tmpl.URIs = []*url.URL{id}
	case kindClient:
		id, err := url.Parse(clientID)
		if err != nil {
			return nil, err
		}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		tmpl.URIs = []*url.URL{id}
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
