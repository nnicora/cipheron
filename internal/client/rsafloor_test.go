package client

// rsafloor_test.go — the RSA floor of a network client's TLS (NIST SP 800-131A: RSA below 2048 bits is refused): the
// client's own certificate (leaf or chain) and its CA bundle are refused when given, a renewal to an RSA-1024
// certificate keeps the last good one, and a server whose chain holds an RSA-1024 key — leaf, intermediate or root —
// is refused in the handshake as a server whose certificate does not verify (ErrServerIdentity). RSA-2048, the floor
// itself, and EC pass. The wording is the Java client's and Crypton's.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// floorKey is an EC P-256 key (bits 0) or an RSA key of bits.
func floorKey(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	if bits == 0 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// floorChain is a root, an intermediate and a leaf (serverAuth and clientAuth, localhost and a SPIFFE ID), each on
// the key size given (0: EC).
type floorChain struct {
	root, inter, leaf *x509.Certificate
	pair              tls.Certificate
	rootPEM           string
	leafPEM, keyPEM   string // the leaf and the intermediate; the leaf's key
}

func newFloorChain(t *testing.T, rootBits, interBits, leafBits int) *floorChain {
	t.Helper()
	serial := int64(0)
	issue := func(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, []byte) {
		serial++
		tmpl.SerialNumber = big.NewInt(time.Now().UnixNano() + serial)
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, der
	}
	ca := func(cn string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	rootKey, interKey, leafKey := floorKey(t, rootBits), floorKey(t, interBits), floorKey(t, leafBits)
	f := &floorChain{}
	var rootDER, interDER, leafDER []byte
	f.root, rootDER = issue(ca("floor root"), nil, rootKey.Public(), rootKey)
	f.inter, interDER = issue(ca("floor intermediate"), f.root, interKey.Public(), rootKey)
	id, _ := url.Parse("spiffe://prod.example.org/cipheron")
	f.leaf, leafDER = issue(&x509.Certificate{Subject: pkix.Name{CommonName: "floor leaf"}, DNSNames: []string{"localhost"},
		URIs: []*url.URL{id}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}, f.inter, leafKey.Public(), interKey)
	p8, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	block := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	f.rootPEM = block("CERTIFICATE", rootDER)
	f.leafPEM = block("CERTIFICATE", leafDER) + block("CERTIFICATE", interDER)
	f.keyPEM = block("PRIVATE KEY", p8)
	if f.pair, err = tls.X509KeyPair([]byte(f.leafPEM), []byte(f.keyPEM)); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *floorChain) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(f.root)
	return p
}

func wantFloorRefusal(t *testing.T, err error, names ...string) {
	t.Helper()
	if !errors.Is(err, errRSAModulusTooSmall) {
		t.Fatalf("not refused by the RSA floor: %v", err)
	}
	for _, n := range append(names, "RSA below 2048 bits is refused: NIST SP 800-131A disallows an RSA modulus under "+
		"2048 bits (less than 112 bits of security strength): this key has 1024 bits, the minimum is 2048") {
		if !strings.Contains(err.Error(), n) {
			t.Errorf("the refusal does not name %q: %v", n, err)
		}
	}
}

// The client's own certificate of RSA-1024 — its leaf or an intermediate it presents — is refused when the
// configuration is given; RSA-2048 and EC pass.
func TestAnRSA1024ClientCertificateIsRefused(t *testing.T) {
	server := newFloorChain(t, 0, 0, 0)
	for name, tc := range map[string]struct {
		c    *floorChain
		want string
	}{
		"leaf":         {newFloorChain(t, 0, 0, 1024), "the client certificate's leaf"},
		"intermediate": {newFloorChain(t, 0, 1024, 0), "intermediate 1"},
	} {
		_, err := clientTLS(&tls.Config{RootCAs: server.pool(), Certificates: []tls.Certificate{tc.c.pair}}, "")
		wantFloorRefusal(t, err, name, tc.want)
	}
	for name, c := range map[string]*floorChain{"EC": newFloorChain(t, 0, 0, 0), "RSA-2048": newFloorChain(t, 2048, 2048, 2048)} {
		if _, err := clientTLS(&tls.Config{RootCAs: server.pool(), Certificates: []tls.Certificate{c.pair}}, ""); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One read at each handshake (GetClientCertificate) is held to it too.
	weak := newFloorChain(t, 0, 0, 1024)
	cfg, err := clientTLS(&tls.Config{RootCAs: server.pool(), GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &weak.pair, nil
	}}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = cfg.GetClientCertificate(nil)
	wantFloorRefusal(t, err, "the client certificate's leaf")
}

func floorFiles(t *testing.T, dir string, c *floorChain, caPEM string) (cert, key, ca string) {
	t.Helper()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return write("c.crt", c.leafPEM, 0o644), write("c.key", c.keyPEM, 0o600), write("ca.pem", caPEM, 0o644)
}

// TLSFromFiles refuses an RSA-1024 CA in its bundle and an RSA-1024 client certificate; a renewal to an RSA-1024
// certificate is not presented — the last good one is.
func TestTLSFromFilesHoldsItsFilesToTheRSAFloor(t *testing.T) {
	ec := newFloorChain(t, 0, 0, 0)
	weak := newFloorChain(t, 1024, 0, 1024)
	_, err := TLSFromFiles(floorFiles(t, t.TempDir(), ec, ec.rootPEM+weak.rootPEM))
	wantFloorRefusal(t, err, "cipheron CA file", "the CA")
	_, err = TLSFromFiles(floorFiles(t, t.TempDir(), weak, ec.rootPEM))
	wantFloorRefusal(t, err, "cipheron client certificate")

	dir := t.TempDir()
	cfg, err := TLSFromFiles(floorFiles(t, dir, ec, ec.rootPEM))
	if err != nil {
		t.Fatal(err)
	}
	floorFiles(t, dir, weak, ec.rootPEM)
	c, err := cfg.GetClientCertificate(nil)
	if err != nil || !c.Leaf.Equal(ec.leaf) {
		t.Fatalf("after a renewal to RSA-1024: %v, want the last good certificate presented", err)
	}
}

// floorHandshake runs a handshake of the client configuration against a server presenting server's leaf, and returns
// the client's error.
func floorHandshake(t *testing.T, client *tls.Config, server *floorChain) error {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv := tls.Server(b, &tls.Config{Certificates: []tls.Certificate{server.pair}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequestClientCert})
	go func() { _ = srv.HandshakeContext(ctx); _ = srv.Close() }()
	return tls.Client(a, client).HandshakeContext(ctx)
}

// A server whose chain holds an RSA-1024 key — its leaf, its intermediate or the root it verified through — is
// refused in the handshake, as a server whose certificate does not verify; by hostname and by SPIFFE ID alike.
// RSA-2048 and EC servers pass.
func TestAServerChainWithRSA1024IsRefused(t *testing.T) {
	own := newFloorChain(t, 0, 0, 0)
	for name, tc := range map[string]struct {
		server *floorChain
		want   string
	}{
		"leaf":         {newFloorChain(t, 0, 0, 1024), "the leaf"},
		"intermediate": {newFloorChain(t, 0, 1024, 0), "intermediate 1"},
		"root":         {newFloorChain(t, 1024, 0, 0), "the root"},
	} {
		for _, spiffeID := range []string{"", "spiffe://prod.example.org/cipheron"} {
			cfg, err := clientTLS(&tls.Config{RootCAs: tc.server.pool(), ServerName: "localhost",
				Certificates: []tls.Certificate{own.pair}}, spiffeID)
			if err != nil {
				t.Fatal(err)
			}
			err = floorHandshake(t, cfg, tc.server)
			if !isIdentityError(err) {
				t.Errorf("%s (SPIFFE ID %q): %v, want an identity refusal", name, spiffeID, err)
			}
			if fips140.Enabled() && spiffeID == "" && strings.Contains(err.Error(), "no FIPS compatible certificate chains") {
				// Under fips140=on crypto/tls verifies by host name itself and keeps no chain holding RSA below 2048
				// bits, so the refusal is the TLS stack's, before the floor is asked. By SPIFFE ID the client verifies
				// the chain itself, and the floor answers.
				continue
			}
			wantFloorRefusal(t, err, "the server's certificate chain", tc.want)
		}
	}
	for name, server := range map[string]*floorChain{"EC": newFloorChain(t, 0, 0, 0), "RSA-2048": newFloorChain(t, 2048, 2048, 2048)} {
		cfg, err := clientTLS(&tls.Config{RootCAs: server.pool(), ServerName: "localhost", Certificates: []tls.Certificate{own.pair}}, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := floorHandshake(t, cfg, server); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
