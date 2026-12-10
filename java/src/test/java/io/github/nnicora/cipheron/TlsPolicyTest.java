package io.github.nnicora.cipheron;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The network path's TLS policy against Go's crypto/tls (the harness's listeners): every connection is TLS 1.3 with
 * the post-quantum hybrid X25519MLKEM768, offered alone, and a server that speaks only TLS 1.2, or TLS 1.3 with
 * classical key exchanges only, is refused by name — the reasons of the Go SDK and of cipheron's listener
 * ({@code tls_version_below_1_3}, {@code no_hybrid_key_exchange}), never a silent fallback
 * ({@code internal/client/tlspolicy.go}).
 */
@Tag("fake")
class TlsPolicyTest {
    private static FakeServer fake;
    private static final byte[] DATA = "post-quantum".getBytes(StandardCharsets.UTF_8);

    @BeforeAll
    static void start() throws Exception {
        fake = FakeServer.start("ledger");
        fake.op("requireRequestKey", "profile", "ledger", "pem", Files.readString(fake.file("requestKey")));
    }

    @AfterAll
    static void stop() throws Exception {
        if (fake != null) {
            fake.close();
        }
    }

    private static CipheronClient.Builder network(String address, Duration timeout) {
        return CipheronClient.builder(address)
                .tlsFiles(fake.file("clientCert"), fake.file("clientKey"), fake.file("caFile"))
                .serverSpiffeId(fake.serverId()).requestKeyFile(fake.file("requestKey"))
                .profileFingerprint("ledger", fake.fingerprint("ledger")).defaultTimeout(timeout);
    }

    @Test
    void bothApisNegotiateX25519Mlkem768WithGosCryptoTls() throws Exception {
        for (Transport t : Transport.values()) {
            String address = t == Transport.HTTP ? fake.httpTls() : fake.tls();
            try (CipheronClient c = network(address, Duration.ofSeconds(20)).transport(t).connections(1).build()) {
                assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)), t.name());
            }
            JsonObject hs = fake.lastHandshake();
            assertEquals("TLS 1.3", hs.get("version").getAsString(), t + ": " + hs);
            assertEquals("X25519MLKEM768", hs.get("group").getAsString(), t + ": " + hs);
            assertEquals(one("X25519MLKEM768"), hs.getAsJsonArray("offeredGroups"), t + ": the client offered " + hs);
            assertEquals(one("TLS 1.3"), hs.getAsJsonArray("offeredVersions"), t + ": the client offered " + hs);
        }
    }

    @Test
    void aServerWithoutTheHybridIsRefusedByName() throws Exception {
        refused(Transport.HTTP, fake.listener("httpTlsClassical"), "no_hybrid_key_exchange");
        refused(Transport.GRPC, fake.listener("tlsClassical"), "no_hybrid_key_exchange");
    }

    @Test
    void aTls12ServerIsRefusedByName() throws Exception {
        refused(Transport.HTTP, fake.listener("httpTls12"), "tls_version_below_1_3");
        refused(Transport.GRPC, fake.listener("tls12"), "tls_version_below_1_3");
    }

    /**
     * A call to {@code address} fails naming {@code reason}, and the server never completed a handshake with the
     * client: over the JSON API at once, UNAVAILABLE; over gRPC at the call's deadline, the call having waited for a
     * connection as for a server not up (the refusal is unauthenticated, so it is not a definitive one).
     */
    private static void refused(Transport t, String address, String reason) throws Exception {
        try (CipheronClient c = network(address, Duration.ofSeconds(3)).transport(t).connections(1).build()) {
            long start = System.nanoTime();
            CipheronException e = assertThrows(CipheronException.class, () -> c.encrypt("ledger", DATA), t.name());
            assertTrue(e.getMessage().contains("TLS handshake refused (" + reason + ")"), t + ": " + e.getMessage());
            if (t == Transport.HTTP) {
                assertInstanceOf(UnavailableException.class, e, e.getMessage());
                assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofSeconds(2)) < 0,
                        "the JSON call waited");
            } else {
                assertInstanceOf(DeadlineExceededException.class, e, e.getMessage());
            }
        }
        JsonObject hs = fake.lastHandshake();
        assertEquals("", hs.get("version").getAsString(), t + ": the server completed a handshake: " + hs);
    }

    private static JsonArray one(String s) {
        JsonArray a = new JsonArray();
        a.add(s);
        return a;
    }
}
