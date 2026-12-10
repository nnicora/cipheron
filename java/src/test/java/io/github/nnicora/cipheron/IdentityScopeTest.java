package io.github.nnicora.cipheron;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * An identity refusal is scoped to the connection attempt that met it, and cipheron's answer is never relabelled
 * (deep revision 2026-12-10, CL-2, owner decision D4; {@code internal/client/roundrobin_test.go}). A client of two
 * connections over mutual TLS reaches the fake through a relay that sends its first connection to the fake and every
 * later one to an impostor (a server of another CA): one connection of the pool serves, the other is refused at every
 * attempt.
 */
@Tag("fake")
class IdentityScopeTest {
    private static final byte[] DATA = "scoped".getBytes(StandardCharsets.UTF_8);

    private static FakeServer fake;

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

    @Test
    void aRefusedConnectionNeitherFailsTheOthersNorRelabelsCipheronsAnswer() throws Exception {
        try (Relay relay = Relay.tcp(n -> Relay.at(n == 1 ? fake.tls() : fake.rsa("ok", "tls")));
                CipheronClient c = CipheronClient.builder("127.0.0.1:" + relay.port())
                        .tlsFiles(fake.file("clientCert"), fake.file("clientKey"), fake.file("caFile"))
                        .serverSpiffeId(fake.serverId()).requestKeyFile(fake.file("requestKey"))
                        .profileFingerprint("ledger", fake.fingerprint("ledger")).connections(2)
                        .defaultTimeout(Duration.ofSeconds(10)).build()) {
            // The healthy connection serves; a call that lands on the impostor's connection is refused as such.
            int served = 0;
            int refused = 0;
            for (int i = 0; i < 40; i++) {
                try {
                    assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
                    served++;
                } catch (ServerIdentityException e) {
                    refused++;
                }
            }
            assertTrue(served > 0, "no call was served");
            assertTrue(refused > 0, "the impostor's connection was never attempted: the test proves nothing");
            // cipheron's NO_WRITER answer on the healthy connection is the call's error as cipheron gave it, while
            // the other connection is refused — never ServerIdentityException.
            fake.op("fail", "fault", "NoWriter");
            int answered = 0;
            try {
                for (int i = 0; i < 20; i++) {
                    try {
                        c.encrypt("ledger", DATA);
                        fail("cipheron failed every call NO_WRITER, and one was served");
                    } catch (NoWriterException e) {
                        answered++;
                    } catch (ServerIdentityException e) {
                        if (e.getMessage().contains("NO_WRITER") || e.getMessage().contains("writer")) {
                            fail("cipheron's NO_WRITER answer was relabelled: " + e.getMessage());
                        }
                        // A call on the impostor's connection.
                    }
                }
            } finally {
                fake.op("fail", "fault", "NoFault");
            }
            assertTrue(answered > 0, "cipheron's NO_WRITER answer never reached the caller as such");
        }
    }
}
