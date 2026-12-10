package io.github.nnicora.cipheron;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * A request is signed when it is sent, not when it is built (deep revision 2026-12-10, CL-1, owner decision D1;
 * {@code internal/client/sendauth_test.go}): a call that waits for a connection longer than cipheron's maxSkew is
 * served, not refused as out of skew. The fake's maxSkew is set short ({@code setMaxSkew}) rather than waiting out
 * cipheron's 30 seconds.
 */
@Tag("fake")
class SendTimeSigningTest {
    private static final long SKEW_MS = 300;
    private static final long WAIT_MS = 3 * SKEW_MS;
    private static final byte[] DATA = "sent late".getBytes(StandardCharsets.UTF_8);

    private static FakeServer fake;

    @BeforeAll
    static void start() throws Exception {
        fake = FakeServer.start("ledger,archive");
        String key = Files.readString(fake.file("requestKey"));
        for (String p : List.of("ledger", "archive")) {
            fake.op("requireRequestKey", "profile", p, "pem", key);
        }
        com.google.gson.JsonObject c = new com.google.gson.JsonObject();
        c.addProperty("op", "setMaxSkew");
        c.addProperty("n", SKEW_MS);
        fake.send(c);
    }

    @AfterAll
    static void stop() throws Exception {
        if (fake != null) {
            fake.close();
        }
    }

    private static long refused() throws IOException {
        return fake.op("counters").getAsJsonObject().get("authRefused").getAsLong();
    }

    /**
     * cipheron is down (its socket gone) when the call is made, and comes back after longer than its maxSkew: the
     * call waits for the connection (wait-for-ready) and is served — signed when it was sent, after the wait. A single
     * call and a batch, each across its own outage.
     */
    @Test
    void aGrpcRequestWaitingForTheServerIsSignedWhenSent() throws Exception {
        Path dir = Files.createTempDirectory("cph");
        try (Relay proxy = Relay.unix(dir.resolve("p.sock"), Path.of(fake.socket()));
                CipheronClient c = CipheronClient.builder(dir.resolve("p.sock").toString()).serverUid(fake.uid())
                        .requestKeyFile(fake.file("requestKey")).profileFingerprint("ledger", fake.fingerprint("ledger"))
                        .defaultTimeout(Duration.ofSeconds(20)).build()) {
            proxy.up();
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
            List<Runnable> calls = List.of(() -> assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger",
                    DATA))), () -> {
                        List<BatchResult> r = c.encryptBatch("ledger", List.of(BatchItem.of(DATA, null),
                                BatchItem.of(DATA, null)));
                        assertEquals(2, r.size());
                        assertTrue(r.get(0).ok() && r.get(1).ok());
                    });
            for (Runnable call : calls) {
                proxy.down();
                CompletableFuture<Void> done = CompletableFuture.runAsync(call);
                Thread.sleep(WAIT_MS); // the call waits for a connection, longer than the skew
                assertFalse(done.isDone(), "answered while cipheron was down");
                proxy.up();
                done.get(20, TimeUnit.SECONDS);
            }
        } finally {
            Files.deleteIfExists(dir.resolve("p.sock"));
            Files.deleteIfExists(dir);
        }
        assertEquals(0, refused(), "requests refused for their auth");
    }

    /**
     * A JSON client of one connection, held by a key fetch the fake does not answer yet; an encrypt waits for that
     * connection longer than the fake's maxSkew and is served once it is free — signed when its body was written,
     * not when the call began.
     */
    @Test
    void aJsonRequestWaitingForAConnectionIsSignedWhenSent() throws Exception {
        try (CipheronClient c = CipheronClient.builder(fake.httpSocket()).serverUid(fake.uid())
                .transport(Transport.HTTP).connections(1).requestKeyFile(fake.file("requestKey"))
                .profileFingerprint("ledger", fake.fingerprint("ledger"))
                .profileFingerprint("archive", fake.fingerprint("archive")).defaultTimeout(Duration.ofSeconds(20))
                .build()) {
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
            long before = fake.op("counters").getAsJsonObject().get("publicKeyCalls").getAsLong();
            fake.op("holdPublicKey");
            CompletableFuture<byte[]> held;
            CompletableFuture<byte[]> done;
            try {
                held = CompletableFuture.supplyAsync(() -> c.encrypt("archive", DATA)); // its key fetch is held
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (fake.op("counters").getAsJsonObject().get("publicKeyCalls").getAsLong() == before) {
                    assertTrue(System.nanoTime() < deadline, "the key fetch never reached the fake");
                    Thread.sleep(10);
                }
                done = CompletableFuture.supplyAsync(() -> c.encrypt("ledger", DATA));
                Thread.sleep(WAIT_MS); // the encrypt waits for the client's one connection, longer than the skew
                assertFalse(done.isDone(), "answered while the client's one connection was held");
            } finally {
                fake.op("releasePublicKey");
            }
            assertArrayEquals(DATA, c.decrypt("archive", held.get(20, TimeUnit.SECONDS)));
            assertArrayEquals(DATA, c.decrypt("ledger", done.get(20, TimeUnit.SECONDS)));
        }
        assertEquals(0, refused(), "requests refused for their auth");
    }
}
