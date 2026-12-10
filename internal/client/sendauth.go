package client

// sendauth.go — a request is signed when it is SENT, not when it is built (deep revision 2026-12-10, CL-1, owner
// decision D1).
//
// WHY. A request's signature carries the time it was made (RequestAuth.timestamp_ms), and cipheron refuses one older
// than its maxSkew (30 s by default) as PERMISSION_DENIED — before its start barrier, which would have answered the
// retryable CIPHERON_STARTING. A gRPC call waits for a ready connection (wait-for-ready: an application may start
// before cipheron, or call across its restart), and an HTTP call waits for a free connection of its pool: a request
// signed when the call began and sent after such a wait longer than maxSkew was refused as a misconfiguration, never
// retried. Signed when it leaves, its timestamp measures the transit, not the queueing.
//
// HOW. A call builds its request with placeholders where the signature and the nonce go (newSendAuth: a nonce of
// zeroes, an auth of the longest timestamp and a zero signature — the request's size is then at least what it will
// be, which the gRPC size declaration (declareRequestBytes) and the HTTP Content-Length rely on), and hands the
// transport a sendAuth. The transport calls sign once the request is on its way:
//   - gRPC: the call's codec (callCodec) signs as it marshals the message, which gRPC does after the call has a
//     ready connection and a stream on it (grpc.ClientConn.Invoke: newClientStream, then SendMsg). gRPC must never
//     send those bytes again on its own — its transparent retry replays the marshalled message, signed when it was
//     first sent, after waiting for a connection again — so the call commits to its first attempt once the message is
//     marshalled (grpc.MaxRetryRPCBufferSize(0)): a stream cipheron did not process (a GOAWAY race) fails UNAVAILABLE,
//     which WithRetry sends again — signed again;
//   - HTTP: the request body (signedBody) signs and marshals itself at its first read, which net/http makes once it
//     has a connection for the request (its write loop, after the dial or the wait for a free connection), padding the
//     JSON with spaces to the length announced (trailing whitespace is valid JSON; cipheron's decoder admits it).
//
// Every attempt is a fresh sendAuth: the SDK's own retries (afterStart, WithRetry) sign each attempt anew. The answer
// is verified against what was sent (sent): the nonce and the signature this request carried.
//
// A sign refused because Close has begun (auth: ErrClosed) is the call's error (failure), whatever the transport made
// of it.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	// gRPC's protobuf codec, which signingCodec marshals with: registered by its package.
	_ "google.golang.org/grpc/encoding/proto"

	cipheronv1 "github.com/nnicora/cipheron/proto/v1"
	"github.com/nnicora/cipheron/wire/transport"
)

// authSlot is one auth field of a request: the profile and transcript label its signature is made for.
type authSlot struct {
	profile string
	op      transport.Operation
}

// sendAuth is what a request is signed with when it is sent: the client's request key (c.auth), the request's
// payload digest, and the auth fields it carries — one, or two for a cross-profile ReEncrypt (auth and to_auth, both
// over the same nonce and digest). put writes a nonce and the auths into the request message.
type sendAuth struct {
	c      *Client
	digest [sha256.Size]byte
	slots  []authSlot
	put    func(nonce []byte, auths []*cipheronv1.RequestAuth)

	mu     sync.Mutex
	signed bool
	nonce  []byte
	auths  []*cipheronv1.RequestAuth
	err    error
}

// newSendAuth is the sendAuth of a request whose payload digest is digest, carrying one auth per slot, and puts the
// placeholders into the request (put): a zero nonce of transport.NonceLen bytes and, with a request key, auths of the
// longest timestamp and a zero signature. Without a request key the auths are nil, as cipheron's socket-only entries
// read them.
func newSendAuth(c *Client, digest [sha256.Size]byte, put func(nonce []byte, auths []*cipheronv1.RequestAuth),
	slots ...authSlot,
) *sendAuth {
	a := &sendAuth{c: c, digest: digest, slots: slots, put: put}
	auths := make([]*cipheronv1.RequestAuth, len(slots))
	if c.requestKey != nil {
		for i := range auths {
			auths[i] = &cipheronv1.RequestAuth{TimestampMs: math.MaxInt64, Signature: make([]byte, ed25519.SignatureSize)}
		}
	}
	put(make([]byte, transport.NonceLen), auths)
	return a
}

// sign draws a fresh nonce, signs every auth of the request now and puts them into it. A second sign of the same
// request is refused: every attempt is a sendAuth of its own, and what a transport sends once is what the answer is
// verified against.
func (a *sendAuth) sign() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.signLocked()
}

func (a *sendAuth) signLocked() error {
	if a.signed {
		return errSignedTwice
	}
	nonce := newNonce()
	auths := make([]*cipheronv1.RequestAuth, len(a.slots))
	for i, s := range a.slots {
		auth, err := a.c.auth(s.profile, s.op, nonce, a.digest)
		if err != nil {
			a.err = err
			return err
		}
		auths[i] = auth
	}
	a.put(nonce, auths)
	a.signed, a.nonce, a.auths = true, nonce, auths
	return nil
}

// errSignedTwice is a transport that asked for a request's signature twice: a defect of this package, refused
// rather than sending a request whose answer is verified against another.
var errSignedTwice = errors.New("cipheron: the request was signed already (one signature per attempt)")

// signThen signs the request, then runs f — the transport's marshalling of it — under the same lock, so whatever f
// reads of the request is ordered before the caller's reads of sent.
func (a *sendAuth) signThen(f func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.signLocked(); err != nil {
		return err
	}
	return f()
}

// sent is the nonce and the auths the request was sent with; false when it was never signed (never sent).
func (a *sendAuth) sent() ([]byte, []*cipheronv1.RequestAuth, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.nonce, a.auths, a.signed
}

// failure is the error sign returned (ErrClosed: Close had begun), nil when it did not fail. A transport hides it in
// its own error (gRPC's marshalling INTERNAL, net/http's body error): the call answers this instead.
func (a *sendAuth) failure() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.err
}

// errNotSent is an answer to a request that was never signed: a transport that answered without sending.
var errNotSent = errors.New("cipheron: an answer came back for a request that was never sent")

// sentAuth is the nonce and the first auth the request was sent with, or errNotSent.
func (a *sendAuth) sentAuth() ([]byte, *cipheronv1.RequestAuth, error) {
	nonce, auths, ok := a.sent()
	if !ok {
		return nil, nil, errNotSent
	}
	return nonce, auths[0], nil
}

// grpcCallOptions are a gRPC call's options for its request: the codec that marshals it (callCodec) and, for a request
// signed when it is sent (a; nil: PublicKey), the commitment to the first attempt once the message is marshalled (no
// transparent replay of a signed message).
func grpcCallOptions(a *sendAuth, call *identityCall) []grpc.CallOption {
	opts := []grpc.CallOption{grpc.ForceCodecV2(callCodec{a: a, call: call})}
	if a != nil {
		opts = append(opts, grpc.MaxRetryRPCBufferSize(0))
	}
	return opts
}

// protoCodec is gRPC's protobuf codec.
var protoCodec = encoding.GetCodecV2("proto")

// callCodec is a call's gRPC codec: protobuf, which gRPC asks to marshal the request once the call has a stream on a
// ready connection. It tells the call's identity registration that the call reached a server (identityCall.connect:
// no identity refusal ends or relabels it afterwards), and signs the request (sendAuth; nil: unsigned) as it
// marshals it.
type callCodec struct {
	a    *sendAuth
	call *identityCall
}

func (s callCodec) Marshal(v any) (mem.BufferSlice, error) {
	if err := s.call.connect(); err != nil {
		return nil, err
	}
	if s.a == nil {
		return protoCodec.Marshal(v)
	}
	var out mem.BufferSlice
	err := s.a.signThen(func() error {
		var err error
		out, err = protoCodec.Marshal(v)
		return err
	})
	return out, err
}

func (callCodec) Unmarshal(data mem.BufferSlice, v any) error {
	return protoCodec.Unmarshal(data, v)
}

func (callCodec) Name() string { return protoCodec.Name() }

// signedBody is an HTTP request's body that signs the request (sendAuth) and marshals it at its first read — once
// net/http has a connection for it — padded with spaces to n bytes, the length the request announced (the JSON of the
// placeholders, which the signed request never exceeds).
type signedBody struct {
	a   *sendAuth
	req proto.Message
	n   int
	r   *bytes.Reader
}

func (b *signedBody) Read(p []byte) (int, error) {
	if b.r == nil {
		var body []byte
		err := b.a.signThen(func() error {
			var err error
			body, err = protojson.Marshal(b.req)
			return err
		})
		if err != nil {
			return 0, err
		}
		if len(body) > b.n {
			return 0, fmt.Errorf("cipheron: the signed request is %d bytes, more than the %d announced", len(body), b.n)
		}
		body = append(body, bytes.Repeat([]byte{' '}, b.n-len(body))...)
		b.r = bytes.NewReader(body)
	}
	return b.r.Read(p)
}

func (*signedBody) Close() error { return nil }

var _ io.ReadCloser = (*signedBody)(nil)

// signer is the sendAuth of a request carrying one auth, for profile under the transcript label op, whose payload
// digest is digest: set writes the nonce and the auth into the request.
func (c *Client) signer(profile string, op transport.Operation, digest [sha256.Size]byte,
	set func(nonce []byte, auth *cipheronv1.RequestAuth),
) *sendAuth {
	return newSendAuth(c, digest, func(nonce []byte, auths []*cipheronv1.RequestAuth) { set(nonce, auths[0]) },
		authSlot{profile: profile, op: op})
}
