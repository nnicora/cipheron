package client

// rsafloor.go — the RSA floor of a network client's TLS (NIST SP 800-131A: RSA below 2048 bits is refused). It
// reaches every certificate the connection relies on:
//
//   - the client's OWN certificate — its leaf and every certificate of the chain it presents — when the configuration
//     is given (WithTLS, TLSFromFiles) and at every handshake that reads it again (GetClientCertificate);
//   - the CA bundle TLSFromFiles reads;
//   - the SERVER's chain, at every handshake (requireTLSPolicy): a server whose chain — its leaf, an intermediate or
//     the root it verified through — holds an RSA key below 2048 bits is refused. With several verified chains,
//     one that passes is enough.
//
// The wording is the Java client's (Pem.java) and Crypton's (strength.CheckRSAModulus), so a refusal reads the same
// wherever it is met.

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

// minRSAModulusBits is the smallest RSA modulus a certificate of a cipheron connection may have: 2048 bits, 112 bits of
// security strength (NIST SP 800-131A; Java: Pem.MIN_RSA_MODULUS_BITS; Crypton: strength.MinRSAModulusBits).
const minRSAModulusBits = 2048

// errRSAModulusTooSmall is wrapped by every refusal of the floor.
var errRSAModulusTooSmall = errors.New("RSA below 2048 bits is refused: NIST SP 800-131A disallows an RSA modulus " +
	"under 2048 bits (less than 112 bits of security strength)")

// checkCertificateKey refuses c, naming it (role and subject), when its key is RSA below minRSAModulusBits.
func checkCertificateKey(role string, c *x509.Certificate) error {
	if c == nil {
		return nil
	}
	k, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok || k == nil || k.N == nil {
		return nil
	}
	if bits := k.N.BitLen(); bits < minRSAModulusBits {
		return fmt.Errorf("%s %q: %w: this key has %d bits, the minimum is %d", role, c.Subject.String(),
			errRSAModulusTooSmall, bits, minRSAModulusBits)
	}
	return nil
}

// checkOwnCertificate refuses a client certificate whose leaf or any certificate of the chain it presents is RSA below
// 2048 bits, or does not parse.
func checkOwnCertificate(cert *tls.Certificate) error {
	for i, der := range cert.Certificate {
		c := cert.Leaf
		if i > 0 || c == nil {
			var err error
			if c, err = x509.ParseCertificate(der); err != nil {
				return fmt.Errorf("cipheron: the client certificate's chain: certificate %d does not parse: %w", i, err)
			}
		}
		role := "cipheron: the client certificate's leaf"
		if i > 0 {
			role = fmt.Sprintf("cipheron: the client certificate's chain: intermediate %d", i)
		}
		if err := checkCertificateKey(role, c); err != nil {
			return err
		}
	}
	return nil
}

// checkServerChain refuses a server whose certificate chain holds an RSA key below 2048 bits: the chains the TLS
// stack verified (one passing is enough), or — where a verification of the configuration's own ran instead
// (WithServerSPIFFEID, which floors the chains it verified itself; VerifyConnection) — what the server presented.
func checkServerChain(cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) > 0 {
		return checkVerifiedChains(cs.VerifiedChains)
	}
	if err := checkChain(cs.PeerCertificates, false); err != nil {
		return fmt.Errorf("cipheron: the server's certificate chain: %w", err)
	}
	return nil
}

// checkVerifiedChains is nil when one of the verified chains (leaf to root) holds no RSA key below 2048 bits, and
// otherwise the first chain's refusal.
func checkVerifiedChains(chains [][]*x509.Certificate) error {
	var first error
	for _, chain := range chains {
		err := checkChain(chain, true)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		return nil
	}
	return fmt.Errorf("cipheron: the server's certificate chain: %w", first)
}

// checkChain refuses a chain (leaf first) holding an RSA certificate below 2048 bits, naming the first; anchored:
// it ends at a trust anchor, named the root.
func checkChain(chain []*x509.Certificate, anchored bool) error {
	for i, c := range chain {
		role := fmt.Sprintf("intermediate %d", i)
		switch {
		case i == 0:
			role = "the leaf"
		case anchored && i == len(chain)-1:
			role = "the root"
		}
		if err := checkCertificateKey(role, c); err != nil {
			return err
		}
	}
	return nil
}
