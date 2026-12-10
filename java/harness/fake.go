package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnicora/cipheron/cipherontest"
	"github.com/nnicora/cipheron/wire/transport"
)

// The fake's server and client identities: the server certificate names serverID (and localhost, 127.0.0.1, ::1),
// the client certificate names clientID.
const (
	serverID = "spiffe://cipheron.test/cipheron"
	clientID = "spiffe://cipheron.test/java-client"
)

// shim is the testing.TB cipherontest asks for, outside `go test`: Helper does nothing, Fatal ends the process with
// the message (the Java test reads it as the harness failing), Cleanup runs at exit. Any other method of
// testing.TB is the nil interface's and panics: cipherontest uses none.
type shim struct {
	testing.TB

	mu       sync.Mutex
	cleanups []func()
}

func (t *shim) Helper() {}

func (t *shim) Fatal(args ...any) { t.die(fmt.Sprint(args...)) }

func (t *shim) Fatalf(format string, args ...any) { t.die(fmt.Sprintf(format, args...)) }

func (t *shim) Errorf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "harness fake: "+format+"\n", args...)
}

func (t *shim) Cleanup(f func()) {
	t.mu.Lock()
	t.cleanups = append(t.cleanups, f)
	t.mu.Unlock()
}

func (t *shim) cleanup() {
	t.mu.Lock()
	cs := t.cleanups
	t.cleanups = nil
	t.mu.Unlock()
	for i := len(cs) - 1; i >= 0; i-- {
		cs[i]()
	}
}

func (t *shim) die(msg string) {
	fmt.Fprintln(os.Stderr, "harness fake:", msg)
	t.cleanup()
	os.Exit(2)
}

// ready is the line the fake writes once it serves: where, and what to pin.
type ready struct {
	Socket     string `json:"socket"`
	HTTPSocket string `json:"httpSocket"`
	TLS        string `json:"tls"`
	HTTPTLS    string `json:"httpTls"`
	// The listeners below the TLS policy (gRPC and the JSON API): TLS 1.3 with X25519 alone, TLS 1.2 alone.
	TLSClassical  string                  `json:"tlsClassical"`
	HTTPClassical string                  `json:"httpTlsClassical"`
	TLS12         string                  `json:"tls12"`
	HTTPTLS12     string                  `json:"httpTls12"`
	CAFile        string                  `json:"caFile"`
	ClientCert    string                  `json:"clientCert"`
	ClientKey     string                  `json:"clientKey"`
	RequestKey    string                  `json:"requestKey"`
	ServerID      string                  `json:"serverId"`
	UID           int                     `json:"uid"`
	Profiles      map[string]profileReady `json:"profiles"`
	// The RSA chains of the RSA floor tests (rsapki.go), with -rsa only.
	RSA map[string]rsaReady `json:"rsa,omitempty"`
}

type profileReady struct {
	Fingerprint   string `json:"fingerprint"`
	ContextDigest string `json:"contextDigest"`
}

// runFake serves cipherontest's fake for the Java library's integration tests:
//
//	harness fake -profiles ledger,people:derived,docs:wrapped
//
// on a gRPC unix socket, an HTTP unix socket, gRPC over mutual TLS and the JSON API over mutual TLS (both on
// 127.0.0.1, under cipheron's TLS policy: TLS 1.3 with X25519MLKEM768), both again below that policy (TLS 1.3 with
// X25519 alone, TLS 1.2 alone), writes one JSON line (ready) on standard output, then reads control commands on standard input, one
// JSON object per line, and answers each with one line ({"ok":...} or {"error":"..."}). It exits when its standard
// input closes. With -rsa it also serves the RSA chains of the RSA floor tests (rsapki.go).
func runFake(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("fake", flag.ContinueOnError)
	profiles := fs.String("profiles", "ledger", "profiles to serve: name[:shared|wrapped|derived], comma-separated")
	withRSA := fs.Bool("rsa", false, "also serve the RSA chains of the RSA floor tests (rsapki.go)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tb := &shim{}
	defer tb.cleanup()
	names, kinds, err := parseProfiles(*profiles)
	if err != nil {
		return err
	}
	fake := cipherontest.New(tb, names...)
	for i, n := range names {
		switch kinds[i] {
		case "wrapped":
			fake.MakePerTenant(n)
		case "derived":
			fake.MakeDerived(n)
		}
	}
	dir, err := os.MkdirTemp("", "cph-java")
	if err != nil {
		return err
	}
	tb.Cleanup(func() { _ = os.RemoveAll(dir) })
	ca := cipherontest.NewCA(tb, "cipheron test CA")
	client := ca.Client(tb, clientID)
	_, requestKeyFile := cipherontest.RequestKey(tb, dir, "request.key")
	// While refuse is set, both TLS listeners refuse every client certificate in the handshake, as cipheron refuses
	// an identity no profile lists: crypto/tls answers the failed VerifyConnection with a bad_certificate alert,
	// which TLS 1.3 sends after the server's Finished (refuseCertificates). Every listener records the last
	// handshake it saw: what the client offered and what was negotiated (lastHandshake).
	var refuse atomic.Bool
	seen := &handshakes{}
	verify := func(c *tls.Config) {
		c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			seen.hello(hello)
			return nil, nil //nolint:nilnil // crypto/tls: the listener's own configuration
		}
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			seen.done(cs)
			if refuse.Load() {
				return errNotListed
			}
			return nil
		}
	}
	// The listeners below cipheron's TLS policy, which the client must refuse by name: TLS 1.3 with the classical
	// X25519 alone, and TLS 1.2 alone.
	classical := func(c *tls.Config) {
		verify(c)
		c.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	tls12 := func(c *tls.Config) {
		verify(c)
		c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		c.CurvePreferences = nil
	}
	leaf := ca.Server(tb, serverID)
	httpTLS, err := serveHTTPTLS(tb, fake, leaf, ca, verify)
	if err != nil {
		return err
	}
	httpClassical, err := serveHTTPTLS(tb, fake, leaf, ca, classical)
	if err != nil {
		return err
	}
	httpTLS12, err := serveHTTPTLS(tb, fake, leaf, ca, tls12)
	if err != nil {
		return err
	}
	r := ready{
		Socket:        fake.ServeSocket(tb),
		HTTPSocket:    fake.ServeHTTPSocket(tb),
		TLS:           fake.ServeTLSConfig(tb, leaf, ca, verify),
		HTTPTLS:       httpTLS,
		TLSClassical:  fake.ServeTLSConfig(tb, leaf, ca, classical),
		HTTPClassical: httpClassical,
		TLS12:         fake.ServeTLSConfig(tb, leaf, ca, tls12),
		HTTPTLS12:     httpTLS12,
		CAFile:        cipherontest.Write(tb, dir, "ca.pem", ca.PEM, 0o644),
		ClientCert:    cipherontest.Write(tb, dir, "client.pem", client.ChainPEM, 0o644),
		ClientKey:     cipherontest.Write(tb, dir, "client.key", client.KeyPEM, 0o600),
		RequestKey:    requestKeyFile,
		ServerID:      serverID,
		UID:           os.Getuid(),
		Profiles:      map[string]profileReady{},
	}
	if *withRSA {
		if r.RSA, err = serveRSAChains(tb, fake, ca, dir, verify); err != nil {
			return err
		}
	}
	for _, n := range names {
		r.Profiles[n] = profileReady{Fingerprint: fake.Fingerprint(n), ContextDigest: fake.ContextDigest(n)}
	}
	out := json.NewEncoder(os.Stdout)
	if err := out.Encode(r); err != nil {
		return err
	}
	return control(ctx, &harness{fake: fake, refuse: &refuse, seen: seen}, out, os.Stdin)
}

var errNotListed = errors.New("no profile lists the identity")

// handshakes is the last TLS handshake any listener saw: what the client offered in its ClientHello and, once the
// handshake got as far as the server's verification of the client, the version and key exchange it negotiated.
type handshakes struct {
	mu   sync.Mutex
	last handshake
}

type handshake struct {
	OfferedVersions []string `json:"offeredVersions"`
	OfferedGroups   []string `json:"offeredGroups"`
	Version         string   `json:"version"`
	Group           string   `json:"group"`
}

func (h *handshakes) hello(hello *tls.ClientHelloInfo) {
	var hs handshake
	for _, v := range hello.SupportedVersions {
		hs.OfferedVersions = append(hs.OfferedVersions, tls.VersionName(v))
	}
	for _, g := range hello.SupportedCurves {
		hs.OfferedGroups = append(hs.OfferedGroups, g.String())
	}
	h.mu.Lock()
	h.last = hs
	h.mu.Unlock()
}

func (h *handshakes) done(cs tls.ConnectionState) {
	h.mu.Lock()
	h.last.Version, h.last.Group = tls.VersionName(cs.Version), cs.CurveID.String()
	h.mu.Unlock()
}

func (h *handshakes) get() handshake {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.last
}

// serveHTTPTLS serves the fake's JSON API over mutual TLS on 127.0.0.1, as cipheron's network listener serves it to
// a client that offers ALPN http/1.1 — TLS 1.3 only, with the post-quantum hybrid X25519MLKEM768 required, unless
// configure says otherwise: the server presents leaf and requires a client certificate issued by clientCA. It
// returns the address.
func serveHTTPTLS(tb *shim, fake *cipherontest.Server, leaf *cipherontest.Leaf, clientCA *cipherontest.CA,
	configure func(*tls.Config),
) (string, error) {
	pair, err := tls.X509KeyPair(leaf.ChainPEM, leaf.KeyPEM)
	if err != nil {
		return "", err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCA.Pool,
		// cipheron's listener: TLS 1.3 only, with the post-quantum hybrid X25519MLKEM768 required.
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{"http/1.1"},
	}
	configure(cfg)
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	hs := &http.Server{Handler: fake.HTTPHandler(tb), TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = hs.ServeTLS(l, "", "") }()
	tb.Cleanup(func() { _ = hs.Close() })
	return l.Addr().String(), nil
}

// harness is what the control commands act on: the fake, the TLS listeners' refusal switch, and the last handshake
// they saw.
type harness struct {
	fake   *cipherontest.Server
	refuse *atomic.Bool
	seen   *handshakes

	release func() // holdPublicKey's, until releasePublicKey
}

func parseProfiles(s string) (names, kinds []string, err error) {
	for _, p := range strings.Split(s, ",") {
		name, kind, _ := strings.Cut(strings.TrimSpace(p), ":")
		switch kind {
		case "", "shared":
			kind = "shared"
		case "wrapped", "derived":
		default:
			return nil, nil, fmt.Errorf("profile %q: a tenancy of shared, wrapped or derived", p)
		}
		names, kinds = append(names, name), append(kinds, kind)
	}
	return names, kinds, nil
}

// command is one control line: an operation and its arguments.
type command struct {
	Op      string   `json:"op"`
	Profile string   `json:"profile,omitempty"`
	Tenant  string   `json:"tenant,omitempty"`
	Mode    string   `json:"mode,omitempty"`
	Fault   string   `json:"fault,omitempty"`
	KeyID   string   `json:"keyId,omitempty"`
	Version string   `json:"version,omitempty"`
	PEM     string   `json:"pem,omitempty"`
	Ops     []string `json:"ops,omitempty"`
	N       int64    `json:"n,omitempty"`
}

func control(ctx context.Context, h *harness, out *json.Encoder, in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		var c command
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			if err := out.Encode(map[string]string{"error": err.Error()}); err != nil {
				return err
			}
			continue
		}
		result, err := h.apply(c)
		if err != nil {
			if err := out.Encode(map[string]string{"error": err.Error()}); err != nil {
				return err
			}
			continue
		}
		if err := out.Encode(map[string]any{"ok": result}); err != nil {
			return err
		}
	}
	return sc.Err()
}

var modes = map[string]cipherontest.Mode{
	"Honest": cipherontest.Honest, "JunkCiphertext": cipherontest.JunkCiphertext,
	"GarbledPlaintext": cipherontest.GarbledPlaintext, "ForeignResponseSignature": cipherontest.ForeignResponseSignature,
	"NoResponseSignature": cipherontest.NoResponseSignature, "ShortSignature": cipherontest.ShortSignature,
	"ForeignSignature": cipherontest.ForeignSignature, "UnknownKeyID": cipherontest.UnknownKeyID,
	"WrongFormatCiphertext": cipherontest.WrongFormatCiphertext, "ForgedKeysSignature": cipherontest.ForgedKeysSignature,
	"KeysForOtherProfile": cipherontest.KeysForOtherProfile, "KeysForOtherContext": cipherontest.KeysForOtherContext,
	"KeysOfAnotherIdentity": cipherontest.KeysOfAnotherIdentity, "UnsignedExtraKey": cipherontest.UnsignedExtraKey,
	"UnknownTenancy": cipherontest.UnknownTenancy, "UnknownFormatCiphertext": cipherontest.UnknownFormatCiphertext,
	"UnknownVersionBlob": cipherontest.UnknownVersionBlob, "SignRevoked": cipherontest.SignRevoked,
	"ForgedKeyStatement": cipherontest.ForgedKeyStatement, "NoHPKESuite": cipherontest.NoHPKESuite,
	"AssociatedDataDropped": cipherontest.AssociatedDataDropped, "ReplayedKeys": cipherontest.ReplayedKeys,
	"UnknownSigningKeyState": cipherontest.UnknownSigningKeyState, "AnswerOtherContext": cipherontest.AnswerOtherContext,
	"LongCiphertext": cipherontest.LongCiphertext, "OtherKeyIDCiphertext": cipherontest.OtherKeyIDCiphertext,
	"NoSecondSignature": cipherontest.NoSecondSignature, "ShortBatch": cipherontest.ShortBatch,
}

var faults = map[string]cipherontest.Fault{
	"NoFault": cipherontest.NoFault, "Busy": cipherontest.Busy, "NoWriter": cipherontest.NoWriter,
	"Internal": cipherontest.Internal, "Unimplemented": cipherontest.Unimplemented,
	"Overloaded": cipherontest.Overloaded, "ProfileSealed": cipherontest.ProfileSealed,
}

func (h *harness) apply(c command) (any, error) {
	fake := h.fake
	switch c.Op {
	case "refuseCertificates":
		h.refuse.Store(c.N != 0)
	case "lastHandshake":
		return h.seen.get(), nil
	case "setMode":
		m, ok := modes[c.Mode]
		if !ok {
			return nil, fmt.Errorf("no mode %q", c.Mode)
		}
		fake.SetMode(m)
	case "fail", "failPublicKey":
		f, ok := faults[c.Fault]
		if !ok {
			return nil, fmt.Errorf("no fault %q", c.Fault)
		}
		if c.Op == "fail" {
			fake.Fail(f)
		} else {
			fake.FailPublicKey(f)
		}
	case "rotateSigning":
		return hex.EncodeToString(fake.RotateSigning(c.Profile)), nil
	case "addSigningKey":
		return hex.EncodeToString(fake.AddSigningKey(c.Profile)), nil
	case "activateSigning", "revokeSigning", "unrevokeSigning":
		id, err := hex.DecodeString(c.KeyID)
		if err != nil {
			return nil, err
		}
		switch c.Op {
		case "activateSigning":
			fake.ActivateSigning(c.Profile, id)
		case "revokeSigning":
			fake.RevokeSigning(c.Profile, id)
		default:
			fake.UnrevokeSigning(c.Profile, id)
		}
	case "activeKeyId":
		return hex.EncodeToString(fake.ActiveKeyID(c.Profile)), nil
	case "setWriteVersion":
		fake.SetWriteVersion(c.Profile, c.Version)
	case "retireVersion":
		fake.RetireVersion(c.Profile, c.Version)
	case "listVersion":
		fake.ListVersion(c.Profile, c.Version)
	case "rekey":
		fake.Rekey(c.Profile)
	case "requireRequestKey":
		pub, err := publicKeyOf(c.PEM)
		if err != nil {
			return nil, err
		}
		fake.RequireRequestKey(c.Profile, pub)
	case "grant":
		ops := make([]transport.Operation, len(c.Ops))
		for i, o := range c.Ops {
			ops[i] = transport.Operation(o)
		}
		fake.Grant(c.Profile, ops...)
	case "setMaxSkew":
		fake.SetMaxSkew(time.Duration(c.N) * time.Millisecond)
	case "holdPublicKey":
		if h.release != nil {
			return nil, errors.New("PublicKey is held already")
		}
		h.release = fake.HoldPublicKey()
	case "releasePublicKey":
		if h.release == nil {
			return nil, errors.New("PublicKey is not held")
		}
		h.release()
		h.release = nil
	case "restart":
		fake.Restart(time.Now().Add(time.Duration(c.N) * time.Millisecond))
	case "setBatchMaxItems":
		fake.SetBatchMaxItems(int(c.N))
	case "setBatchMaxBytes":
		fake.SetBatchMaxBytes(c.N)
	case "newTenantKey":
		return hex.EncodeToString(fake.NewTenantKey(c.Profile, c.Tenant)), nil
	case "fingerprint":
		return fake.Fingerprint(c.Profile), nil
	case "contextDigest":
		return fake.ContextDigest(c.Profile), nil
	case "counters":
		verified, absent, refused := fake.Auth()
		return map[string]int64{"publicKeyCalls": fake.PublicKeyCalls(), "batchCalls": fake.BatchCalls(),
			"authVerified": verified, "authAbsent": absent, "authRefused": refused}, nil
	default:
		return nil, fmt.Errorf("no operation %q", c.Op)
	}
	return true, nil
}

// publicKeyOf reads a PEM PKIX Ed25519 public key, or derives it from a PEM PKCS #8 private key.
func publicKeyOf(s string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	switch block.Type {
	case "PUBLIC KEY":
		return transport.ParseRequestPublicKey([]byte(s))
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("not an Ed25519 key")
		}
		pub, ok := priv.Public().(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("not an Ed25519 key")
		}
		return pub, nil
	}
	return nil, fmt.Errorf("a PEM %q block is no request key", block.Type)
}
