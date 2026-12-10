package client

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"

	"google.golang.org/grpc/status"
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
		return &policyError{fmt.Errorf("cipheron: the connection negotiated %s; cipheron is reached over TLS 1.3 only, "+
			"with X25519MLKEM768", tls.VersionName(cs.Version))}
	}
	if cs.CurveID != tlsPolicyGroup {
		return &policyError{fmt.Errorf("cipheron: the connection's key exchange is %v; cipheron is reached with the "+
			"post-quantum hybrid X25519MLKEM768 only", cs.CurveID)}
	}
	return nil
}

// policyError is checkTLSPolicy's refusal of a connection.
type policyError struct{ err error }

func (e *policyError) Error() string { return e.err.Error() }
func (e *policyError) Unwrap() error { return e.err }

// policyAlerts are the TLS alerts by which a server that cannot speak this client's policy ends the handshake:
// protocol_version (it has no TLS 1.3), handshake_failure (no key exchange in common: no X25519MLKEM768) and
// insufficient_security.
var policyAlerts = []tls.AlertError{70, 40, 71}

// isPolicyRefusal reports whether err, a failed handshake's, is a refusal for the TLS policy: checkTLSPolicy's, or
// the server's alert that it cannot speak it. Like every alert in a handshake it is not authenticated (refusal.go):
// it never fails a call — it names the last attempt in the error of a call that ended without a connection (CL-11).
func isPolicyRefusal(err error) bool {
	var pe *policyError
	if errors.As(err, &pe) {
		return true
	}
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return false
	}
	msg := op.Err.Error()
	return slices.ContainsFunc(policyAlerts, func(a tls.AlertError) bool { return a.Error() == msg })
}

// lastPolicyRefusal is a gRPC Client's last connection attempt refused for the TLS policy (deep revision 2026-12-10,
// CL-11, as the Java client's TlsPolicy.last): set by such a handshake, cleared by one that completed, on any
// connection of the Client's pool. A call that ends UNAVAILABLE or DEADLINE_EXCEEDED while it is set names it
// (Client.namePolicy), so a server that speaks only TLS 1.2 or classical key exchanges is not a bare timeout.
type lastPolicyRefusal struct{ err atomic.Pointer[error] }

// handshake records a handshake's outcome.
func (l *lastPolicyRefusal) handshake(err error) {
	switch {
	case l == nil:
	case err == nil:
		l.err.Store(nil)
	case isPolicyRefusal(err):
		l.err.Store(&err)
	}
}

// last is the last refusal, nil when none was since a handshake completed.
func (l *lastPolicyRefusal) last() error {
	if l == nil {
		return nil
	}
	if p := l.err.Load(); p != nil {
		return *p
	}
	return nil
}

// policyNamedError is the error of a call that ended UNAVAILABLE or DEADLINE_EXCEEDED, naming the Client's last attempt
// refused for the TLS policy. Its gRPC status is the call's — its code unchanged — with the refusal named in its message.
type policyNamedError struct {
	err     error // the call's
	refusal error
}

func (e *policyNamedError) Error() string {
	return e.err.Error() + "; the last connection attempt: " + e.refusal.Error()
}

func (e *policyNamedError) Unwrap() error { return e.err }

// GRPCStatus is the call's status (the context's, for the context's own error), its message naming the refusal.
func (e *policyNamedError) GRPCStatus() *status.Status {
	s, ok := status.FromError(e.err)
	if !ok {
		s = status.FromContextError(e.err)
	}
	return status.New(s.Code(), s.Message()+"; the last connection attempt: "+e.refusal.Error())
}

// PolicyRefusalOf is the refusal for the TLS policy a call's error names (Client.namePolicy), nil when it names
// none. Package cipheron keeps it in the error it returns for a call
// its context ended: that error is still context.DeadlineExceeded or context.Canceled (errors.Is).
func PolicyRefusalOf(err error) error {
	var p *policyNamedError
	if errors.As(err, &p) {
		return p.refusal
	}
	return nil
}
