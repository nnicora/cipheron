package client

// rsafloor_cross_test.go — "one passing verified chain is enough" (checkVerifiedChains), on a real cross-signed PKI:
// an RSA-2048 server leaf under one intermediate (one subject, one key) certified twice, by an RSA-1024 root and by an
// RSA-2048 root, both roots trusted. x509 verification returns two chains, one through each root; the floor refuses the
// one through the RSA-1024 root and must accept the server on the other. The order x509 returns them in follows the
// order the server presents the two intermediate certificates in, so every case runs both orders and the test asserts
// that each order occurred: judging only the first chain, or refusing on the first failing one, fails here whatever
// order a given Go release produces.

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"testing"
	"time"
)

// crossPKI is the cross-signed PKI: the two roots, the intermediate's two certificates, the server leaf and its key.
type crossPKI struct {
	weakRoot, strongRoot   *x509.Certificate
	weakInter, strongInter *x509.Certificate
	leaf                   tls.Certificate
}

func newCrossPKI(t *testing.T) *crossPKI {
	t.Helper()
	serial := int64(0)
	issue := func(tmpl, parent *x509.Certificate, pub any, signer any) *x509.Certificate {
		serial++
		tmpl.SerialNumber = big.NewInt(time.Now().UnixNano() + serial)
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(nil, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ca := func(cn string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	weakKey, strongKey, interKey, leafKey := floorKey(t, 1024), floorKey(t, 2048), floorKey(t, 0), floorKey(t, 2048)
	p := &crossPKI{}
	p.weakRoot = issue(ca("cross root RSA-1024"), nil, weakKey.Public(), weakKey)
	p.strongRoot = issue(ca("cross root RSA-2048"), nil, strongKey.Public(), strongKey)
	p.weakInter = issue(ca("cross intermediate"), p.weakRoot, interKey.Public(), weakKey)
	p.strongInter = issue(ca("cross intermediate"), p.strongRoot, interKey.Public(), strongKey)
	id, _ := url.Parse("spiffe://prod.example.org/cipheron")
	leaf := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "cross leaf RSA-2048"}, DNSNames: []string{"localhost"},
		URIs: []*url.URL{id}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, p.strongInter, leafKey.Public(), interKey)
	p.leaf = tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: leafKey, Leaf: leaf}
	return p
}

// inters is the intermediate's two certificates, the RSA-1024 root's first when weakFirst.
func (p *crossPKI) inters(weakFirst bool) []*x509.Certificate {
	if weakFirst {
		return []*x509.Certificate{p.weakInter, p.strongInter}
	}
	return []*x509.Certificate{p.strongInter, p.weakInter}
}

// roots is both roots, added in the weakFirst order.
func (p *crossPKI) roots(weakFirst bool) *x509.CertPool {
	pool := x509.NewCertPool()
	pair := []*x509.Certificate{p.strongRoot, p.weakRoot}
	if weakFirst {
		pair[0], pair[1] = pair[1], pair[0]
	}
	for _, r := range pair {
		pool.AddCert(r)
	}
	return pool
}

// server is the server's certificate: the leaf and both intermediate certificates, in the weakFirst order.
func (p *crossPKI) server(weakFirst bool) *floorChain {
	pair := p.leaf
	pair.Certificate = [][]byte{p.leaf.Certificate[0]}
	for _, c := range p.inters(weakFirst) {
		pair.Certificate = append(pair.Certificate, c.Raw)
	}
	return &floorChain{pair: pair}
}

// endsIn is, for each chain, the root it ends in: "weak", "strong" or "other".
func (p *crossPKI) endsIn(chains [][]*x509.Certificate) []string {
	out := make([]string, 0, len(chains))
	for _, ch := range chains {
		switch last := ch[len(ch)-1]; {
		case last.Equal(p.weakRoot):
			out = append(out, "weak")
		case last.Equal(p.strongRoot):
			out = append(out, "strong")
		default:
			out = append(out, "other")
		}
	}
	return out
}

func TestOnePassingCrossSignedServerChainIsEnough(t *testing.T) {
	p := newCrossPKI(t)
	own := newFloorChain(t, 0, 0, 0)
	firsts := map[string]bool{} // which root the FIRST verified chain ended in, over every case below

	// checkVerifiedChains on the chains x509 itself returned.
	for _, weakFirst := range []bool{true, false} {
		inter := x509.NewCertPool()
		for _, c := range p.inters(weakFirst) {
			inter.AddCert(c)
		}
		chains, err := p.leaf.Leaf.Verify(x509.VerifyOptions{Roots: p.roots(weakFirst), Intermediates: inter,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		ends := p.endsIn(chains)
		if err != nil || len(chains) != 2 || !slices.Contains(ends, "weak") || !slices.Contains(ends, "strong") {
			t.Fatalf("weakFirst=%v: x509 verified %v (%v), want one chain through each root", weakFirst, ends, err)
		}
		firsts[ends[0]] = true
		if err := checkVerifiedChains(chains); err != nil {
			t.Errorf("weakFirst=%v: checkVerifiedChains of %v: %v, want accepted on the chain through the RSA-2048 root",
				weakFirst, ends, err)
		}
	}

	// A real handshake, by hostname (the TLS stack's verification) and by SPIFFE ID (the client's own).
	for _, weakFirst := range []bool{true, false} {
		for _, spiffeID := range []string{"", "spiffe://prod.example.org/cipheron"} {
			t.Run(fmt.Sprintf("weakFirst=%v,spiffeID=%q", weakFirst, spiffeID), func(t *testing.T) {
				cfg, err := clientTLS(&tls.Config{RootCAs: p.roots(weakFirst), ServerName: "localhost",
					Certificates: []tls.Certificate{own.pair}}, spiffeID)
				if err != nil {
					t.Fatal(err)
				}
				if err := floorHandshake(t, cfg, p.server(weakFirst)); err != nil {
					t.Errorf("a server with a passing cross-signed chain was refused: %v", err)
				}
			})
		}
	}
	if !firsts["weak"] || !firsts["strong"] {
		t.Errorf("the first verified chain always ended in the same root (%v): the cases do not cover both orders", firsts)
	}
}
