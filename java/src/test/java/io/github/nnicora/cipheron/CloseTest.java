package io.github.nnicora.cipheron;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Closing the client ends what its calls wait for (deep revision 2026-12-10, CL-10; {@code Client.Close}): a call
 * waiting out a retry's backoff when the client is closed ends at once, closed, instead of sleeping the backoff out.
 */
@Tag("fake")
class CloseTest {
    private static final byte[] DATA = "closing".getBytes(StandardCharsets.UTF_8);

    private static FakeServer fake;

    @BeforeAll
    static void start() throws Exception {
        fake = FakeServer.start("ledger");
    }

    @AfterAll
    static void stop() throws Exception {
        if (fake != null) {
            fake.close();
        }
    }

    @Test
    void aRetryWaitEndsWhenTheClientIsClosed() throws Exception {
        CountDownLatch retrying = new CountDownLatch(1);
        CipheronClient c = CipheronClient.builder(fake.socket()).serverUid(fake.uid())
                .profileFingerprint("ledger", fake.fingerprint("ledger"))
                .retry(new RetryPolicy(5, Duration.ofSeconds(8), Duration.ofSeconds(16)))
                .observer((profile, kind) -> {
                    if (kind.equals("retry")) {
                        retrying.countDown();
                    }
                }).defaultTimeout(Duration.ofSeconds(60)).build();
        try {
            c.encrypt("ledger", DATA);
            fake.op("fail", "fault", "Busy"); // retried, after a backoff of 4 to 8 seconds
            CompletableFuture<byte[]> call = CompletableFuture.supplyAsync(() -> c.encrypt("ledger", DATA));
            assertTrue(retrying.await(20, TimeUnit.SECONDS), "the call never waited to retry");
            long t0 = System.nanoTime();
            c.close();
            try {
                call.get(30, TimeUnit.SECONDS);
                throw new AssertionError("a call of a closed client was served");
            } catch (ExecutionException e) {
                assertTrue(e.getCause() instanceof ClosedException, "not closed: " + e.getCause());
            }
            long waited = System.nanoTime() - t0;
            assertTrue(waited < Duration.ofSeconds(2).toNanos(), "the call slept out its backoff after close: "
                    + Duration.ofNanos(waited));
        } finally {
            fake.op("fail", "fault", "NoFault");
            c.close();
        }
    }
}
