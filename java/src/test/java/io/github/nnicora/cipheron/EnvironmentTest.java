package io.github.nnicora.cipheron;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The sidecar's environment, the pins directory and its live reload, and the files a client trusts. */
@Tag("fake")
class EnvironmentTest {
    private static FakeServer fake;
    private static final byte[] DATA = "env".getBytes(StandardCharsets.UTF_8);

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

    private static Path pins(Path dir, String fingerprint) throws IOException {
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"));
        Path f = dir.resolve("ledger.fingerprint");
        Path tmp = dir.resolve(".tmp");
        Files.writeString(tmp, fingerprint + "\n");
        Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-r--r--"));
        Files.move(tmp, f, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        return dir;
    }

    @Test
    void theEnvironmentConfiguresASidecarClient(@TempDir Path dir) throws IOException {
        IllegalArgumentException missing = assertThrows(IllegalArgumentException.class,
                () -> CipheronClient.builder("").environment(Map.of()).build());
        assertTrue(missing.getMessage().contains("CIPHERON_SOCKET"));
        assertTrue(missing.getMessage().contains("CIPHERON_PINS_DIR"), "production requires pins");

        try (CipheronClient c = CipheronClient.builder("").environment(Map.of("CIPHERON_SOCKET", fake.socket(),
                "CIPHERON_SERVER_UID", Long.toString(fake.uid()), "CIPHERON_ENVIRONMENT", "development")).build()) {
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
        }
        pins(dir, fake.fingerprint("ledger"));
        try (CipheronClient c = CipheronClient.builder("").environment(Map.of("CIPHERON_SOCKET", fake.socket(),
                "CIPHERON_SERVER_UID", Long.toString(fake.uid()), "CIPHERON_PINS_DIR", dir.toString())).build()) {
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
            assertThrows(PinRequiredException.class, () -> c.encrypt("other", DATA), "production requires a pin");
        }
    }

    /** Tells of {@code pins_reload_failed}, as "profile/kind". */
    private static final class Told implements java.util.function.BiConsumer<String, String> {
        private final java.util.List<String> got = new java.util.concurrent.CopyOnWriteArrayList<>();

        @Override
        public void accept(String profile, String kind) {
            got.add(profile + "/" + kind);
        }

        long count(String what) {
            return got.stream().filter(what::equals).count();
        }
    }

    /**
     * The pins directory is live, and fails closed (deep revision 2026-12-10, CL-4; {@code livepins_test.go}): a
     * fingerprint pinned for a profile never changes — an update that pins another is not applied, reported once —
     * and a profile whose file disappears keeps its pin, reported once with the profile; a good update applies again.
     */
    @Test
    void theLivePinsNeverChangeOrDropAPinnedFingerprint(@TempDir Path dir) throws Exception {
        pins(dir, fake.fingerprint("ledger"));
        Told told = new Told();
        try (CipheronClient c = CipheronClient.builder(fake.socket()).serverUid(fake.uid()).pinsDir(dir)
                .observer(told).pinsReloadInterval(Duration.ofMillis(50)).defaultTimeout(Duration.ofSeconds(10))
                .build()) {
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
            pins(dir, "sha256:" + "0".repeat(64)); // another identity for a profile already pinned
            Thread.sleep(500);
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)), "another fingerprint applied");
            assertEquals(1, told.count("/pins_reload_failed"), "reported once per distinct failure: " + told.got);
            Files.delete(dir.resolve("ledger.fingerprint")); // the pin file disappears: the pin stays
            Thread.sleep(500);
            assertEquals(1, told.count("ledger/pins_reload_failed"), "a kept pin reported once: " + told.got);
            // The pin kept is the fingerprint, not "no pin": another identity for the profile is still not applied.
            pins(dir, "sha256:" + "0".repeat(64));
            Thread.sleep(500);
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)), "a kept pin was dropped");
            assertEquals(2, told.count("/pins_reload_failed"), "the failure, after a read applied: " + told.got);
            pins(dir, fake.fingerprint("ledger")); // back: the same pin, nothing more to report
            Thread.sleep(300);
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
            assertEquals(3, told.got.size(), "reported again: " + told.got);
        }
    }

    @Test
    void aKeyFileOthersCanReadIsRefused(@TempDir Path dir) throws IOException {
        Path key = dir.resolve("request.key");
        Files.copy(fake.file("requestKey"), key);
        Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("rw-r--r--"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> CipheronClient.builder(fake.socket()).serverUid(fake.uid()).requestKeyFile(key).build());
        assertTrue(e.getMessage().contains("cipheron request key " + key + " has mode -rw-r--r--: it must not be "
                + "writable by its group nor readable or writable by others (0400, 0440, 0600 or 0640)"), e.getMessage());
        Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("rw-------"));
        CipheronClient.builder(fake.socket()).serverUid(fake.uid()).requestKeyFile(key).build().close();
    }
}
