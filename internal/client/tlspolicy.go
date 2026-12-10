package client

import (
	"crypto/tls"
	"fmt"
)

// The TLS policy of every connection to cipheron's network listener: TLS 1.3 only, with the post-quantum hybrid key
// exchange X25519MLKEM768 required. cipheron's listener accepts nothing else, and a client that settled for less
// would protect its traffic with a key exchange a recorded session could later be broken through ("harvest now,
// decrypt later"). The caller's configuration does not lower it: a server that speaks only TLS 1.2, or TLS 1.3 with
// classical key exchanges only, is refused in the handshake, and a call to it waits as for a server that is not up
// (gRPC) or fails UNAVAILABLE (HTTP) — the refusal is unauthenticated, so it is not a definitive one (refusal.go).

// tlsPolicyGroup is the one key exchange a connection to cipheron may use.
const tlsPolicyGroup = tls.X25519MLKEM768

// requireTLSPolicy holds c, the client's own clone, to the policy: TLS 1.3 only (which fixes the cipher suites),
// X25519MLKEM768 the only key exchange offered, and every handshake checked for both after it completed, before the
// verification of the server the caller configured — and, after that verification, the server's certificate chain
// held to the RSA floor (rsafloor.go): a server whose chain holds an RSA key below 2048 bits is refused, as a
// server whose certificate does not verify is (ErrServerIdentity).
func requireTLSPolicy(c *tls.Config) *tls.Config {
	c.MinVersion, c.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	c.CurvePreferences = []tls.CurveID{tlsPolicyGroup}
	c.CipherSuites = nil
	prev := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := checkTLSPolicy(cs); err != nil {
			return err
		}
		if prev != nil {
			if err := prev(cs); err != nil {
				return err
			}
		}
		if err := checkServerChain(cs); err != nil {
			return &identityError{err}
		}
		return nil
	}
	return c
}

// checkTLSPolicy refuses a connection that is not TLS 1.3 with X25519MLKEM768, naming what it negotiated.
func checkTLSPolicy(cs tls.ConnectionState) error {
	if cs.Version != tls.VersionTLS13 {
		return fmt.Errorf("cipheron: the connection negotiated %s; cipheron is reached over TLS 1.3 only, with "+
			"X25519MLKEM768", tls.VersionName(cs.Version))
	}
	if cs.CurveID != tlsPolicyGroup {
		return fmt.Errorf("cipheron: the connection's key exchange is %v; cipheron is reached with the "+
			"post-quantum hybrid X25519MLKEM768 only", cs.CurveID)
	}
	return nil
}
