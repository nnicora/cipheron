//go:build linux || darwin

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"
	"google.golang.org/grpc/status"

	"github.com/nnicora/cipheron/cipherontest"
	"github.com/nnicora/cipheron/wire/transport"
)

// TestWithRoundRobinSpreadsOverEveryResolvedAddress (gap review D8): a name that resolves to two replicas (here a
// manual resolver standing in for a headless Service's DNS) gets a verified connection to EACH, and calls are served
// by both; without WithRoundRobin one connection reaches one of them. Every connection is verified as one is (the
// server certificate by the name, the profile's pin).
func TestWithRoundRobinSpreadsOverEveryResolvedAddress(t *testing.T) {
	const profile = "credentials"
	ca := cipherontest.NewCA(t, "ca")
	fake := cipherontest.New(t, profile)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	fake.RequireRequestKey(profile, pub)
	var hs [2]atomic.Int64
	addrs := make([]string, 2)
	for i := range addrs {
		addrs[i] = fake.ServeTLSConfig(t, ca.Server(t, ""), ca, func(c *tls.Config) {
			c.VerifyConnection = func(tls.ConnectionState) error { hs[i].Add(1); return nil }
		})
	}
	rb := manual.NewBuilderWithScheme("cphtest")
	var state []resolver.Address
	for _, a := range addrs {
		state = append(state, resolver.Address{Addr: a})
	}
	rb.InitialState(resolver.State{Addresses: state})
	saved := roundRobinTarget
	roundRobinTarget = func(address string) (string, []grpc.DialOption) {
		return "cphtest:///" + address, []grpc.DialOption{grpc.WithResolvers(rb)}
	}
	t.Cleanup(func() { roundRobinTarget = saved })

	tc := cipherontest.ClientTLS(t, ca, "spiffe://prod.example.org/ns/app/sa/app", ca.Pool)
	// "localhost:1": the name the server certificate is verified by; the manual resolver gives the real addresses.
	c, err := DialGRPC("localhost:1", WithTLS(tc), WithRequestKey(priv), WithConnections(1), WithRoundRobin(),
		WithProfileFingerprint(profile, fake.Fingerprint(profile)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for range 8 {
		ct, err := c.Encrypt(ctx, profile, []byte("spread"))
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := c.Decrypt(ctx, profile, ct); err != nil || string(pt) != "spread" {
			t.Fatalf("Decrypt: %q %v", pt, err)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for (hs[0].Load() == 0 || hs[1].Load() == 0) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if hs[0].Load() == 0 || hs[1].Load() == 0 {
		t.Fatalf("handshakes per replica %d, %d: round_robin did not connect to every resolved address", hs[0].Load(), hs[1].Load())
	}
}

// TestWithRoundRobinIsNetworkGRPCOnly: a socket address and the HTTP client refuse it.
func TestWithRoundRobinIsNetworkGRPCOnly(t *testing.T) {
	if _, err := DialGRPC("/run/cipheron/private/cipheron.sock", WithAnyServer(), WithRoundRobin()); err == nil ||
		!strings.Contains(err.Error(), "WithRoundRobin") {
		t.Fatalf("a socket with WithRoundRobin: %v", err)
	}
	ca := cipherontest.NewCA(t, "ca")
	tc := cipherontest.ClientTLS(t, ca, "spiffe://prod.example.org/ns/app/sa/app", ca.Pool)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := DialHTTP("localhost:8443", WithTLS(tc), WithRequestKey(priv), WithRoundRobin()); err == nil ||
		!strings.Contains(err.Error(), "WithRoundRobin") {
		t.Fatalf("DialHTTP with WithRoundRobin: %v", err)
	}
}

// rrClient is a WithRoundRobin client of fake's profile over addrs (a manual resolver standing in for DNS), whose
// server certificates are verified against ca by the name "localhost".
func rrClient(t *testing.T, fake *cipherontest.Server, profile string, ca *cipherontest.CA, priv ed25519.PrivateKey,
	addrs ...string,
) *Client {
	t.Helper()
	rb := manual.NewBuilderWithScheme("cphtest")
	var state []resolver.Address
	for _, a := range addrs {
		state = append(state, resolver.Address{Addr: a})
	}
	rb.InitialState(resolver.State{Addresses: state})
	saved := roundRobinTarget
	roundRobinTarget = func(address string) (string, []grpc.DialOption) {
		return "cphtest:///" + address, []grpc.DialOption{grpc.WithResolvers(rb)}
	}
	t.Cleanup(func() { roundRobinTarget = saved })
	tc := cipherontest.ClientTLS(t, ca, "spiffe://prod.example.org/ns/app/sa/app", ca.Pool)
	c, err := DialGRPC("localhost:1", WithTLS(tc), WithRequestKey(priv), WithConnections(1), WithRoundRobin(),
		WithProfileFingerprint(profile, fake.Fingerprint(profile)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestOneImpostorReplicaDoesNotFailTheOthers (deep revision 2026-12-10, CL-2/D4): under WithRoundRobin one of two
// replicas presents a certificate of another CA. Its every connection attempt is an identity refusal — and the
// calls the healthy replica serves meanwhile all succeed: none is ended, none relabelled ErrServerIdentity. Four
// callers call for three seconds, across several of the impostor's reconnection attempts.
func TestOneImpostorReplicaDoesNotFailTheOthers(t *testing.T) {
	const profile = "credentials"
	ca, other := cipherontest.NewCA(t, "ca"), cipherontest.NewCA(t, "other")
	fake := cipherontest.New(t, profile)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	fake.RequireRequestKey(profile, pub)
	var refused atomic.Int64
	bad := fake.ServeTLSConfig(t, other.Server(t, ""), ca, func(c *tls.Config) {
		c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { refused.Add(1); return c, nil }
	})
	good := fake.ServeTLS(t, ca.Server(t, ""), ca)
	c := rrClient(t, fake, profile, ca, priv, bad, good)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	until := time.Now().Add(3 * time.Second)
	errs := make(chan error, 4)
	var calls atomic.Int64
	for range 4 {
		go func() {
			for time.Now().Before(until) {
				if _, err := c.Encrypt(ctx, profile, []byte("p")); err != nil {
					errs <- err
					return
				}
				calls.Add(1)
			}
			errs <- nil
		}()
	}
	for range 4 {
		if err := <-errs; err != nil {
			t.Fatalf("a call the healthy replica could serve failed (after %d calls, %d refused handshakes): %v",
				calls.Load(), refused.Load(), err)
		}
	}
	if refused.Load() < 2 {
		t.Fatalf("the impostor replica was attempted %d times: the test proves nothing", refused.Load())
	}
}

// TestCipheronsAnswerIsNeverRelabelled (CL-2/D4): with the impostor replica's last attempt refused, an answer of the
// healthy replica carrying cipheron's ErrorInfo — UNAVAILABLE CIPHERON_NO_WRITER — is the call's error as cipheron
// gave it, not ErrServerIdentity.
func TestCipheronsAnswerIsNeverRelabelled(t *testing.T) {
	const profile = "credentials"
	ca, other := cipherontest.NewCA(t, "ca"), cipherontest.NewCA(t, "other")
	fake := cipherontest.New(t, profile)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	fake.RequireRequestKey(profile, pub)
	var refused atomic.Int64
	bad := fake.ServeTLSConfig(t, other.Server(t, ""), ca, func(c *tls.Config) {
		c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { refused.Add(1); return c, nil }
	})
	good := fake.ServeTLS(t, ca.Server(t, ""), ca)
	c := rrClient(t, fake, profile, ca, priv, bad, good)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := c.Encrypt(ctx, profile, []byte("p")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); refused.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the impostor replica was never attempted")
		}
	}
	time.Sleep(100 * time.Millisecond) // the client has read the impostor's certificate
	fake.Fail(cipherontest.NoWriter)
	_, err := c.Encrypt(ctx, profile, []byte("p"))
	if errors.Is(err, ErrServerIdentity) || status.Code(err) != codes.Unavailable {
		t.Fatalf("cipheron's NO_WRITER answer: %v", err)
	}
	if r, _, ok := refusalOf(err); !ok || r.Reason != transport.ReasonNoWriter {
		t.Fatalf("the answer lost its ErrorInfo: %v", err)
	}
}
