//go:build linux || darwin

package cipheron_test

// tlspolicy_deadline_test.go — a call that waited for a connection whose last attempt the TLS policy refused names
// that refusal when its context ends (deep revision 2026-12-10, CL-11, as the Java client does), and is still the
// context's error.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nnicora/cipheron"
	"github.com/nnicora/cipheron/cipherontest"
)

func TestADeadlineNamesTheLastTLSPolicyRefusal(t *testing.T) {
	ca := cipherontest.NewCA(t, "ca")
	fake := cipherontest.New(t, profile)
	_, rk, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		configure func(*tls.Config)
		want      string
	}{
		"a TLS 1.2 server": {func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 },
			"protocol version"},
		"a classical-only server": {func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} },
			"handshake failure"},
	} {
		addr := fake.ServeTLSConfig(t, ca.Server(t, idServer), ca, c.configure)
		cl, err := cipheron.New(addr, cipheron.WithTLSConfig(cipherontest.ClientTLS(t, ca, idApp, ca.Pool)),
			cipheron.WithServerSPIFFEID(idServer), cipheron.WithRequestKey(rk))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		_, err = cl.Encrypt(ctx, profile, []byte("x"))
		cancel()
		_ = cl.Close()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v; want the context's deadline", name, err)
			continue
		}
		if !strings.Contains(err.Error(), "the last connection attempt") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q names no refusal for the TLS policy (%q)", name, err, c.want)
		}
	}
}
