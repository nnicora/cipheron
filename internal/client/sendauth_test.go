//go:build linux || darwin

package client

// sendauth_test.go — a request is signed when it is sent (deep revision 2026-12-10, CL-1/D1): a call that waits for a
// connection longer than cipheron's maxSkew is served, not refused as out of skew.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/nnicora/cipheron/cipherontest"
	cipheronv1 "github.com/nnicora/cipheron/proto/v1"
	"github.com/nnicora/cipheron/wire/transport"
)

// testSkew is the fake's maxSkew in these tests: a wait three times as long is past it.
const testSkew = 300 * time.Millisecond

// skewedFake is a fake of profile "ledger" that requires priv's signature and refuses a timestamp more than testSkew
// from its clock.
func skewedFake(t *testing.T) (*cipherontest.Server, ed25519.PrivateKey) {
	t.Helper()
	fake := cipherontest.New(t, "ledger")
	fake.SetMaxSkew(testSkew)
	priv, _ := cipherontest.RequestKey(t, t.TempDir(), "request.key")
	pub, _ := priv.Public().(ed25519.PublicKey)
	fake.RequireRequestKey("ledger", pub)
	return fake, priv
}

// serveAt serves fake's gRPC on a unix socket at path until stop is called (or the test ends).
func serveAt(t *testing.T, fake *cipherontest.Server, path string) (stop func()) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer()
	cipheronv1.RegisterCipherServiceServer(g, fake)
	go func() { _ = g.Serve(l) }()
	t.Cleanup(g.Stop)
	return g.Stop
}

// TestARequestWaitingForTheServerIsSignedWhenSent: cipheron is down (its socket gone) when the call is made, and comes
// back after longer than its maxSkew. The call waited for the connection (wait-for-ready) and is served: its request
// was signed when it was sent, after the wait — signed when the call began, cipheron would have refused it as out of
// skew (PERMISSION_DENIED, never retried). A single call and a batch, each across its own outage.
func TestARequestWaitingForTheServerIsSignedWhenSent(t *testing.T) {
	fake, priv := skewedFake(t)
	path := filepath.Join(cipherontest.SocketDir(t), "c.sock")
	stop := serveAt(t, fake, path)
	c, err := DialGRPC(path, WithServerUID(uint32(os.Getuid())), WithRequestKey(priv))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	if _, err := c.Keys(ctx, "ledger"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"Encrypt", func() error { _, err := c.Encrypt(ctx, "ledger", []byte("p")); return err }},
		{"EncryptBatch", func() error {
			_, err := c.EncryptBatch(ctx, "ledger", []BatchItem{{Data: []byte("a")}, {Data: []byte("b")}})
			return err
		}},
	} {
		stop()
		done := make(chan error, 1)
		go func() { done <- tc.call() }()
		time.Sleep(3 * testSkew) // the call waits for a connection, longer than the skew
		select {
		case err := <-done:
			t.Fatalf("%s: answered while cipheron was down: %v", tc.name, err)
		default:
		}
		stop = serveAt(t, fake, path)
		if err := <-done; err != nil {
			t.Fatalf("%s after waiting %s for cipheron (maxSkew %s): %v", tc.name, 3*testSkew, testSkew, err)
		}
	}
	if _, _, refused := fake.Auth(); refused != 0 {
		t.Fatalf("%d requests refused for their auth", refused)
	}
}

// TestAnHTTPRequestWaitingForAConnectionIsSignedWhenSent: an HTTP client of one connection, held by a key fetch the
// fake does not answer yet; an Encrypt waits for that connection longer than the fake's maxSkew and is served once it
// is free — signed when its body was written, not when the call began.
func TestAnHTTPRequestWaitingForAConnectionIsSignedWhenSent(t *testing.T) {
	fake, priv := skewedFake(t)
	c := dialFake(t, fake, true, WithRequestKey(priv), WithConnections(1))
	ctx := ctxT(t)
	if _, err := c.Keys(ctx, "ledger"); err != nil {
		t.Fatal(err)
	}
	before := fake.PublicKeyCalls()
	release := fake.HoldPublicKey()
	t.Cleanup(release)
	held := make(chan error, 1)
	go func() { _, err := c.Keys(ctx, "ledger"); held <- err }()
	for deadline := time.Now().Add(10 * time.Second); fake.PublicKeyCalls() == before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the key fetch never reached the fake")
		}
	}
	done := make(chan error, 1)
	go func() { _, err := c.Encrypt(ctx, "ledger", []byte("p")); done <- err }()
	time.Sleep(3 * testSkew) // the Encrypt waits for the client's one connection, longer than the skew
	release()
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Encrypt after waiting %s for a connection (maxSkew %s): %v", 3*testSkew, testSkew, err)
	}
	if _, _, refused := fake.Auth(); refused != 0 {
		t.Fatalf("%d requests refused for their auth", refused)
	}
}

// TestARequestIsSignedOnce: a transport that asks for a request's signature twice is refused (errSignedTwice) — every
// attempt is a sendAuth of its own, and the answer is verified against the one signature sent; before it is signed,
// nothing was sent (errNotSent).
func TestARequestIsSignedOnce(t *testing.T) {
	fake, priv := skewedFake(t)
	c := dialFake(t, fake, false, WithRequestKey(priv))
	req := &cipheronv1.EncryptRequest{}
	a := c.signer("ledger", transport.OpEncrypt, [32]byte{}, func(n []byte, au *cipheronv1.RequestAuth) { req.RequestNonce, req.Auth = n, au })
	if _, _, err := a.sentAuth(); !errors.Is(err, errNotSent) {
		t.Fatalf("before the sign: %v", err)
	}
	if len(req.GetRequestNonce()) != 16 || len(req.GetAuth().GetSignature()) != ed25519.SignatureSize {
		t.Fatal("no placeholders")
	}
	if err := a.sign(); err != nil {
		t.Fatal(err)
	}
	nonce, auth, err := a.sentAuth()
	if err != nil || &nonce[0] != &req.GetRequestNonce()[0] || auth != req.GetAuth() {
		t.Fatalf("sent: %v", err)
	}
	if time.Since(time.UnixMilli(auth.GetTimestampMs())).Abs() > time.Second {
		t.Fatalf("timestamp %d", auth.GetTimestampMs())
	}
	if err := a.sign(); !errors.Is(err, errSignedTwice) {
		t.Fatalf("a second sign: %v", err)
	}
	_ = c.Close()
	b := c.signer("ledger", transport.OpEncrypt, [32]byte{}, func([]byte, *cipheronv1.RequestAuth) {})
	if err := b.sign(); !errors.Is(err, ErrClosed) || !errors.Is(b.failure(), ErrClosed) {
		t.Fatalf("a sign after Close: %v", err)
	}
}
