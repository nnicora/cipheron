package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// identityError marks a connection the client refused because of who answered: the socket's process runs as
// another uid (WithServerUID), or the server's certificate or SPIFFE ID did not verify. It is what turns a call
// that would otherwise wait until its deadline into ErrServerIdentity.
type identityError struct{ err error }

func (e *identityError) Error() string { return e.err.Error() }
func (e *identityError) Unwrap() error { return e.err }

// isIdentityError reports whether err is a refusal of the server's identity: one of this package's, or
// crypto/tls's verification of the server's certificate (by hostname against RootCAs).
func isIdentityError(err error) bool {
	var ie *identityError
	var ce *tls.CertificateVerificationError
	return errors.As(err, &ie) || errors.As(err, &ce)
}

// identityState is what ONE gRPC connection of a Client (one grpc.ClientConn of its pool) knows of its connection
// attempts: for each address it connects to, whether the last attempt was refused because of the server's identity
// (deep revision 2026-12-10, CL-2, owner decision D4: a refusal is scoped to the attempt that met it). gRPC retries a
// connection that fails, and a call that waits for the connection to be ready (the default, so an application may
// start before cipheron has unsealed) would wait until its deadline and fail as a timeout. Instead:
//   - every connection attempt reports here, under the address it dialled (the socket's path, the TCP address gRPC
//     dialled — each address the target resolves to): refused for identity (attempt with the refusal), no server
//     reached (unreachable: nothing listens, or the listener hung up before its credentials were read), or a server
//     reached and not refused for identity (attempt with nil);
//   - the connection is REFUSED while at least one address's last attempt was an identity refusal and no address's
//     last attempt reached a server it did not refuse. One address refused while another connects, or serves, is
//     not: under WithRoundRobin one replica with a bad certificate costs nothing to the calls the others serve. An
//     address nothing listens on neither refuses nor clears the connection: "localhost" resolves to ::1 and
//     127.0.0.1, and an impostor listening on one of them is refused as such, not waited for until the deadline;
//   - a refused connection that gRPC reports as failed (TRANSIENT_FAILURE: no address of it connects) ends the calls
//     waiting on it that have not reached a server, with the refusal as their cause (ErrServerIdentity); a call that
//     reached a server (its request was marshalled to a stream: connect) is never ended or relabelled by a refusal —
//     cipheron's answer, served or refused, is the call's answer;
//   - while the connection is refused, a new call does not wait for a ready connection: it fails at once with what
//     gRPC knows (UNAVAILABLE) — unless an address becomes ready — and the call answers ErrServerIdentity (outcome).
//
// The calls of the pool's other connections are not touched: each has its own state. Nothing is remembered beyond
// each address's last attempt: the next attempt to it that is not an identity refusal clears it.
type identityState struct {
	mu      sync.Mutex
	state   func() connectivity.State // the connection's state (watch sets it); nil before
	addrs   map[string]error          // address → its last attempt's identity refusal; nil: not one; errNoServer: none reached
	latest  error                     // the latest identity refusal: the cause the calls are ended with
	dialed  map[net.Conn]string       // a TCP connection dialled, not yet handshaken → the address it was dialled for
	seq     uint64
	waiting map[uint64]*identityCall
}

// identityCall is one gRPC call registered with its connection's identityState (begin).
type identityCall struct {
	s         *identityState
	id        uint64
	cancel    context.CancelCauseFunc
	connected bool // its request was marshalled to a stream on a verified connection (connect)
	ended     bool // a refusal ended it before it connected
}

func newIdentityState() *identityState {
	return &identityState{addrs: map[string]error{}, dialed: map[net.Conn]string{}, waiting: map[uint64]*identityCall{}}
}

// watch follows conn's state until it shuts down: state answers it for attempt, and each time the connection
// fails (TRANSIENT_FAILURE) while refused, the waiting calls that have not connected are ended.
func (s *identityState) watch(conn *grpc.ClientConn) {
	s.mu.Lock()
	s.state = conn.GetState
	s.mu.Unlock()
	for st := conn.GetState(); st != connectivity.Shutdown; st = conn.GetState() {
		if st == connectivity.TransientFailure {
			s.mu.Lock()
			s.endLocked()
			s.mu.Unlock()
		}
		conn.WaitForStateChange(context.Background(), st)
	}
}

// attempt records the outcome of a connection attempt to addr: err is its identity refusal, nil when it was not one.
// A refusal that leaves the connection refused while gRPC already reports it as failed (a connection that stays in
// TRANSIENT_FAILURE across attempts) ends the waiting calls now; one that leaves it refused while it is still
// connecting waits for gRPC's failure (watch) — another address of it may still connect. A nil s records nothing
// (the HTTP client: its calls get their connection's error themselves).
func (s *identityState) attempt(addr string, err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addrs[addr] = err
	if err == nil {
		return
	}
	s.latest = err
	if s.state != nil && s.state() == connectivity.TransientFailure {
		s.endLocked()
	}
}

// errNoServer is an address's last attempt that reached no server (unreachable): it says nothing of who listens.
var errNoServer = errors.New("cipheron: no server reached")

// unreachable records a connection attempt to addr that reached no server: nothing listens on it (yet), or the
// listener closed the connection before its credentials were read (errServerHungUp). It clears addr's refusal, and
// it is not a server that checked: the connection is refused while another address's last attempt was a refusal.
func (s *identityState) unreachable(addr string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addrs[addr] = errNoServer
	if s.state != nil && s.state() == connectivity.TransientFailure {
		s.endLocked()
	}
}

// refusedLocked reports whether the connection is refused: the last attempt of at least one address it attempted
// was an identity refusal, and that of none reached a server it did not refuse.
func (s *identityState) refusedLocked() bool {
	refused := false
	for _, err := range s.addrs {
		if err == nil {
			return false
		}
		if !errors.Is(err, errNoServer) {
			refused = true
		}
	}
	return refused
}

// endLocked ends, when the connection is refused, the registered calls that have not connected.
func (s *identityState) endLocked() {
	if !s.refusedLocked() {
		return
	}
	cause := identityFailure(s.latest)
	for id, c := range s.waiting {
		if !c.connected {
			c.ended = true
			c.cancel(cause)
			delete(s.waiting, id)
		}
	}
}

// dial records that conn was dialled for addr; its handshake reports under that address (addrOf).
func (s *identityState) dial(conn net.Conn, addr string) {
	s.mu.Lock()
	s.dialed[conn] = addr
	s.mu.Unlock()
}

// addrOf is the address conn was dialled for (dial), forgotten here; conn's remote address when it was not recorded.
func (s *identityState) addrOf(conn net.Conn) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	addr, ok := s.dialed[conn]
	if !ok {
		return conn.RemoteAddr().String()
	}
	delete(s.dialed, conn)
	return addr
}

// begin registers a gRPC call: the context the call runs with (ended by an identity refusal while the call has not
// connected), the call (connect, outcome), the call options (no waiting for a ready connection while the connection
// is refused), and done, to call when the call ends.
func (s *identityState) begin(ctx context.Context) (context.Context, *identityCall, []grpc.CallOption, func()) {
	cctx, cancel := context.WithCancelCause(ctx)
	s.mu.Lock()
	refused := s.refusedLocked()
	s.seq++
	c := &identityCall{s: s, id: s.seq, cancel: cancel}
	s.waiting[c.id] = c
	s.mu.Unlock()
	var opts []grpc.CallOption
	if refused {
		opts = []grpc.CallOption{grpc.WaitForReady(false)}
	}
	return cctx, c, opts, func() {
		s.mu.Lock()
		delete(s.waiting, c.id)
		s.mu.Unlock()
		cancel(nil)
	}
}

// connect marks the call as having reached a server: gRPC marshals its request (callCodec) once the call has a
// stream on a ready — verified — connection. From then on no identity refusal ends or relabels it. A call a refusal
// ended first is not sent: its cause is the error.
func (c *identityCall) connect() error {
	if c == nil {
		return nil
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if c.ended {
		return identityFailure(c.s.latest)
	}
	c.connected = true
	return nil
}

// refusal is ErrServerIdentity, with the latest refusal, when the call never reached a server and its connection is
// refused; nil otherwise.
func (c *identityCall) refusal() error {
	if c == nil {
		return nil
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if c.connected || !c.s.refusedLocked() {
		return nil
	}
	return identityFailure(c.s.latest)
}

// outcome is the error of a call begun with begin (call: its registration, nil for none): ErrServerIdentity when an
// identity refusal ended it, or when it failed without reaching a server (UNAVAILABLE, a deadline, a cancellation)
// while its connection is refused; and cipheron's refusal of this client's certificate (a PERMISSION_DENIED
// refusedError, refusal.go) when that ended it. An answer carrying cipheron's ErrorInfo is never relabelled: it is
// cipheron's (owner decision D4).
//
// The error carries the call's request id (requestid.go: RequestIDOf), its text and status unchanged.
func outcome(cctx context.Context, a *sendAuth, call *identityCall, err error) error {
	if err == nil {
		return nil
	}
	if f := a.failure(); f != nil {
		return withID(f, outgoingRequestID(cctx)) // signing refused (ErrClosed): gRPC reports it as a marshalling INTERNAL
	}
	cause := context.Cause(cctx)
	var r *refusedError
	if cause != nil && (errors.Is(cause, ErrServerIdentity) || errors.As(cause, &r)) {
		return withID(cause, outgoingRequestID(cctx))
	}
	if ref, _, ok := refusalOf(err); ok && !ref.HasErrorInfo {
		switch status.Code(err) {
		case codes.Canceled, codes.DeadlineExceeded, codes.Unavailable:
			if refused := call.refusal(); refused != nil {
				return withID(refused, outgoingRequestID(cctx))
			}
		}
	}
	return withID(err, outgoingRequestID(cctx))
}

// watchedCreds reports every TLS handshake's outcome to the connection's identity state, under the address dialled,
// to the Client's last refusal for the TLS policy (tlspolicy.go), and to the connection's refusals
// (nil: none) — on a TLS 1.3 connection whose handshake completed, cipheron's refusal of this client's
// certificate is read after the handshake, so the connection is wrapped to watch for it (refusal.go).
type watchedCreds struct {
	credentials.TransportCredentials

	id     *identityState
	deny   *refusals
	policy *lastPolicyRefusal
}

func (w watchedCreds) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := w.TransportCredentials.ClientHandshake(ctx, authority, raw)
	var refusal error
	if isIdentityError(err) {
		refusal = err
	}
	w.id.attempt(w.id.addrOf(raw), refusal)
	w.policy.handshake(err)
	if w.deny != nil {
		w.deny.clear()
		if ti, ok := info.(credentials.TLSInfo); ok && err == nil {
			conn = watchRefusals(conn, ti.State, w.deny.refused)
		}
	}
	return conn, info, err
}

func (w watchedCreds) Clone() credentials.TransportCredentials {
	return watchedCreds{TransportCredentials: w.TransportCredentials.Clone(), id: w.id, deny: w.deny, policy: w.policy}
}
