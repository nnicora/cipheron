package io.github.nnicora.cipheron;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The RSA floor of the server's chain (NIST SP 800-131A: RSA below 2048 bits is refused;
 * {@code internal/client/rsafloor.go}), against Go's crypto/tls serving RSA chains (the harness's {@code -rsa}): an
 * RSA-2048 chain passes; a server whose leaf or intermediate is RSA-1024 is refused by name, by host
 * name and by SPIFFE id, over gRPC and the JSON API, as a server whose certificate does not check is (fast); a CA file
 * holding an RSA-1024 root, or a client chain holding an RSA-1024 leaf or intermediate, is refused at load. The root
 * at the handshake, a cross-signed chain and a renewal: {@code internal/client/RsaFloorServerTest}. A leaf of the same
 * CA for another server is refused by name too ({@link #aLeafOfTheSameCaForAnotherServerIsRefused}).
 */
@Tag("fake")
class RsaFloorTest {
    private static FakeServer fake;
    private static final byte[] DATA = "large moduli".getBytes(StandardCharsets.UTF_8);
    private static final String FLOOR = "RSA below 2048 bits is refused: NIST SP 800-131A disallows an RSA modulus "
            + "under 2048 bits (less than 112 bits of security strength): this key has 1024 bits, the minimum is 2048";

    @BeforeAll
    static void start() throws Exception {
        fake = FakeServer.start("ledger", "-rsa");
        fake.op("requireRequestKey", "profile", "ledger", "pem", Files.readString(fake.file("requestKey")));
    }

    @AfterAll
    static void stop() throws Exception {
        if (fake != null) {
            fake.close();
        }
    }

    /** A client of {@code chain}'s listener on {@code t}: by SPIFFE id, or by host name (localhost). */
    private static CipheronClient client(String chain, Transport t, boolean spiffe) {
        String address = fake.rsa(chain, t == Transport.HTTP ? "httpTls" : "tls");
        if (!spiffe) {
            address = "localhost:" + address.substring(address.lastIndexOf(':') + 1);
        }
        CipheronClient.Builder b = CipheronClient.builder(address)
                .tlsFiles(fake.file("clientCert"), fake.file("clientKey"), Path.of(fake.rsa(chain, "caFile")))
                .requestKeyFile(fake.file("requestKey")).profileFingerprint("ledger", fake.fingerprint("ledger"))
                .transport(t).connections(1).defaultTimeout(Duration.ofSeconds(15));
        return (spiffe ? b.serverSpiffeId(fake.serverId()) : b).build();
    }

    private static String messages(Throwable t) {
        StringBuilder s = new StringBuilder();
        for (int d = 0; t != null && d < 32; d++, t = t.getCause()) {
            s.append(t.getMessage()).append(" | ");
        }
        return s.toString();
    }

    @Test
    void anRsa2048ChainPasses() throws Exception {
        for (Transport t : Transport.values()) {
            for (boolean spiffe : new boolean[] {true, false}) {
                try (CipheronClient c = client("ok", t, spiffe)) {
                    assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)), t + " spiffe=" + spiffe);
                }
            }
        }
    }

    @Test
    void anRsa1024LeafIsRefusedByName() {
        refused("leaf1024", "the leaf \"CN=rsa-1024 leaf\"");
    }

    @Test
    void anRsa1024IntermediateIsRefusedByName() {
        refused("intermediate1024", "intermediate 1 \"CN=rsa-1024 intermediate\"");
    }

    private static void refused(String chain, String role) {
        String want = "TLS handshake refused (rsa_modulus_too_small): cipheron: the server's certificate chain: " + role
                + ": " + FLOOR;
        for (Transport t : Transport.values()) {
            for (boolean spiffe : new boolean[] {true, false}) {
                String what = chain + " " + t + " spiffe=" + spiffe;
                try (CipheronClient c = client(chain, t, spiffe)) {
                    long t0 = System.nanoTime();
                    ServerIdentityException e = assertThrows(ServerIdentityException.class,
                            () -> c.encrypt("ledger", DATA), what);
                    assertTrue(messages(e).contains(want), what + ": " + messages(e));
                    assertTrue(System.nanoTime() - t0 < Duration.ofSeconds(10).toNanos(), what + ": not a timeout");
                }
            }
        }
    }

    /**
     * A leaf the client's own CA issued, to another server (another host name, another SPIFFE id), is refused by host
     * name and by SPIFFE id, over gRPC and the JSON API, on Bouncy Castle's TLS (deep revision 2026-12-10, CL-9): the
     * CA vouching for the chain is not enough.
     */
    @Test
    void aLeafOfTheSameCaForAnotherServerIsRefused() {
        for (Transport t : Transport.values()) {
            for (boolean spiffe : new boolean[] {true, false}) {
                String what = "otherName " + t + " spiffe=" + spiffe;
                try (CipheronClient c = client("otherName", t, spiffe)) {
                    long t0 = System.nanoTime();
                    ServerIdentityException e = assertThrows(ServerIdentityException.class,
                            () -> c.encrypt("ledger", DATA), what);
                    String m = messages(e);
                    assertTrue(spiffe ? m.contains("spiffe://cipheron.test/another-server")
                            : m.contains("localhost") || m.contains("another-server.cipheron.test"), what + ": " + m);
                    assertTrue(System.nanoTime() - t0 < Duration.ofSeconds(10).toNanos(), what + ": not a timeout");
                }
            }
        }
    }

    @Test
    void aClientChainWithRsa1024IsRefusedAtLoad() {
        String[][] cases = {
            {"clientLeaf1024", "the client certificate's leaf \"CN=rsa-1024 client\""},
            {"clientIntermediate1024", "the client certificate's chain: intermediate 1 \"CN=rsa-1024 intermediate\""},
        };
        for (String[] k : cases) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ownChain(k[0]).close(),
                    k[0]);
            assertTrue(messages(e).contains("cipheron client certificate " + fake.rsa(k[0], "certFile")
                    + ": cipheron: " + k[1] + ": " + FLOOR), k[0] + ": " + messages(e));
        }
        ownChain("client").close();
    }

    /** A client presenting the RSA client chain {@code chain} (built only: the listeners take the fake's EC CA). */
    private static CipheronClient ownChain(String chain) {
        return CipheronClient.builder(fake.rsa("ok", "tls"))
                .tlsFiles(Path.of(fake.rsa(chain, "certFile")), Path.of(fake.rsa(chain, "keyFile")),
                        Path.of(fake.rsa("ok", "caFile")))
                .requestKeyFile(fake.file("requestKey")).serverSpiffeId(fake.serverId()).build();
    }

    @Test
    void aCaFileWithAnRsa1024RootIsRefusedAtLoad() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> client("root1024", Transport.GRPC, true).close());
        assertTrue(messages(e).contains("cipheron CA file " + fake.rsa("root1024", "caFile") + ": the CA \"CN=rsa-1024 "
                + "root\": " + FLOOR), messages(e));
    }
}
