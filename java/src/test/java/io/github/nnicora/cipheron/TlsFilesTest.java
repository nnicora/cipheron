package io.github.nnicora.cipheron;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The TLS files and the request key file go through the checked reader Go's client reads them through
 * ({@code internal/client/tlsfiles.go}, {@code options.go}: {@code secpath.ReadFile}), with Go's file kinds, bounds
 * and refusals: the CA file and the client certificate are public (no group or other write, at most 1 MiB), the client
 * private key private (no group write, nothing for others: 0400, 0440, 0600, 0640; at most 64 KiB), the request key
 * private (at most 16 KiB); every path absolute, resolved one link at a time — a link is followed, as a Kubernetes
 * Secret volume's are, and the directory it is written in, the directory holding each link and the directory it
 * resolves into, with every directory above each, are owned by root or this user and writable by nobody else unless
 * sticky.
 */
@Tag("fake")
class TlsFilesTest {
    private static FakeServer fake;
    private static final byte[] DATA = "through checked files".getBytes(StandardCharsets.UTF_8);
    private static final int MAX_PEM = 1 << 20;
    private static final int MAX_KEY = 64 << 10;
    private static final int MAX_REQUEST_KEY = 16 << 10;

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

    /** The four files of a network client, copied into a directory with the modes asked for. */
    private record Files4(Path cert, Path key, Path ca, Path requestKey) {}

    private static Path put(Path src, Path dir, String name, String mode) throws IOException {
        Path p = dir.resolve(name);
        Files.copy(src, p, StandardCopyOption.REPLACE_EXISTING);
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(mode));
        return p;
    }

    private static Files4 files(Path dir) throws IOException {
        return new Files4(put(fake.file("clientCert"), dir, "client.pem", "rw-r--r--"),
                put(fake.file("clientKey"), dir, "client.key", "rw-------"),
                put(fake.file("caFile"), dir, "ca.pem", "rw-r--r--"),
                put(fake.file("requestKey"), dir, "request.key", "rw-------"));
    }

    private static CipheronClient.Builder builder(Files4 f) {
        return CipheronClient.builder(fake.tls()).tlsFiles(f.cert(), f.key(), f.ca()).requestKeyFile(f.requestKey())
                .serverSpiffeId(fake.serverId()).profileFingerprint("ledger", fake.fingerprint("ledger"))
                .defaultTimeout(Duration.ofSeconds(20));
    }

    private static void works(Files4 f) {
        try (CipheronClient c = builder(f).build()) {
            assertArrayEquals(DATA, c.decrypt("ledger", c.encrypt("ledger", DATA)));
        }
    }

    private static String refused(Files4 f) {
        return assertThrows(IllegalArgumentException.class, () -> builder(f).build().close()).getMessage();
    }

    private static void mode(Path p, String mode) throws IOException {
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(mode));
    }

    private static void contains(String got, String want) {
        assertTrue(got.contains(want), "\"" + got + "\" does not hold \"" + want + "\"");
    }

    @Test
    void filesOfTheirOwnersAreRead(@TempDir Path dir) throws IOException {
        Files4 f = files(dir);
        works(f);
        // Go's private rule: the group may read a key (0440, 0640), no one else anything.
        mode(f.key(), "rw-r-----");
        mode(f.requestKey(), "r--r-----");
        mode(f.ca(), "r--r--r--");
        works(f);
    }

    @Test
    void aPrivateKeyIsWritableByNoGroupAndReadableByNoOneElse(@TempDir Path dir) throws IOException {
        Files4 f = files(dir);
        mode(f.key(), "rw-r--r--");
        contains(refused(f), "unsafe path: cipheron client private key " + f.key() + " has mode -rw-r--r--: it must "
                + "not be writable by its group nor readable or writable by others (0400, 0440, 0600 or 0640)");
        mode(f.key(), "rw-rw----");
        contains(refused(f), "cipheron client private key " + f.key() + " has mode -rw-rw----");
        mode(f.key(), "rw-----w-");
        contains(refused(f), "cipheron client private key " + f.key() + " has mode -rw-----w-");
        mode(f.key(), "rw-------");
        mode(f.requestKey(), "rw----r--");
        contains(refused(f), "unsafe path: cipheron request key " + f.requestKey() + " has mode -rw----r--: it must "
                + "not be writable by its group nor readable or writable by others (0400, 0440, 0600 or 0640)");
        mode(f.requestKey(), "rw-------");
        // A private file has one hard link wherever it is.
        Files.createLink(dir.resolve("second.key"), f.key());
        contains(refused(f), "unsafe path: cipheron client private key " + f.key() + " has 2 hard links");
    }

    @Test
    void aCertificateOrCaFileIsWritableByItsOwnerOnly(@TempDir Path dir) throws IOException {
        Files4 f = files(dir);
        mode(f.ca(), "rw-rw-r--");
        contains(refused(f), "unsafe path: cipheron CA file " + f.ca() + " has mode -rw-rw-r--: it must not be "
                + "writable by its group or by others (0444, 0644 or stricter)");
        mode(f.ca(), "rw-r--r--");
        mode(f.cert(), "rw-r--rw-");
        contains(refused(f), "unsafe path: cipheron client certificate " + f.cert() + " has mode -rw-r--rw-");
    }

    @Test
    void aDirectoryOthersCanWriteWithoutTheStickyBitIsRefused(@TempDir Path tmp) throws IOException {
        Path open = Files.createDirectory(tmp.resolve("open"));
        Files4 o = files(open);
        // The request key is read when it is given, before the TLS files: it stays where only we can write.
        Files4 f = new Files4(o.cert(), o.key(), o.ca(), put(fake.file("requestKey"), tmp, "request.key", "rw-------"));
        try {
            mode(open, "rwxrwxrwx");
            String got = refused(f);
            contains(got, "cipheron CA file " + f.ca() + ": unsafe path: " + open + " is writable by its group or by "
                    + "others (mode -rwxrwxrwx) without the sticky bit: anyone who can write it can rename what is "
                    + "below it and put their own in its place");
            Files.setAttribute(open, "unix:mode", 01777); // sticky, as /tmp: others cannot replace what is ours
            works(f);
            // But others can make names there: a second name of a file, even a public one, may be someone else's.
            Path second = Files.createLink(open.resolve("second.pem"), f.ca());
            contains(refused(f), "unsafe path: cipheron CA file " + f.ca() + " has 2 hard links: it must have one, "
                    + "because it is a private file or its directory is writable by its group or by others");
            Files.delete(second);
            works(f);
        } finally {
            mode(open, "rwx------");
        }
        Path above = Files.createDirectory(tmp.resolve("above"));
        Path below = Files.createDirectory(above.resolve("below"));
        Files4 g = files(below);
        try {
            mode(above, "rwxrwx---"); // a directory further up, writable by its group
            contains(refused(g), above + " is writable by its group or by others (mode -rwxrwx---) without the "
                    + "sticky bit");
        } finally {
            mode(above, "rwx------");
        }
    }

    @Test
    void aKeyReachedThroughALinkIsCheckedWhereTheLinkIsAndWhereItLeads(@TempDir Path tmp) throws IOException {
        Path safe = Files.createDirectory(tmp.resolve("safe"));
        Path real = Files.createDirectory(tmp.resolve("real"));
        Path open = Files.createDirectory(tmp.resolve("open"));
        Files4 f = files(safe);
        Path target = put(fake.file("clientKey"), real, "client.key", "rw-------");
        // A Kubernetes Secret volume: the key is a link to ..data/<key>, in directories only we can write. Followed.
        Files.delete(f.key());
        Files.createSymbolicLink(f.key(), target);
        works(f);
        try {
            // The directory the key resolves into is writable by others: whoever can write it replaces the key.
            mode(real, "rwxrwxrwx");
            // The directory it resolves into is named as resolved (the temporary directory may sit below a link).
            contains(refused(f), "cipheron client private key " + f.key() + ": unsafe path: " + real.toRealPath()
                    + " is writable by its group or by others (mode -rwxrwxrwx) without the sticky bit");
        } finally {
            mode(real, "rwx------");
        }
        // The link sits in a directory others can write: whoever can write it re-points the link.
        Path planted = open.resolve("client.key");
        Files.createSymbolicLink(planted, target);
        Files4 g = new Files4(f.cert(), planted, f.ca(), f.requestKey());
        try {
            mode(open, "rwxrwxrwx");
            contains(refused(g), "cipheron client private key " + planted + ": unsafe path: " + open
                    + " is writable by its group or by others (mode -rwxrwxrwx) without the sticky bit");
        } finally {
            mode(open, "rwx------");
        }
        // A link that leads to itself.
        Path loop = safe.resolve("loop.key");
        Files.createSymbolicLink(loop, loop.getFileName());
        contains(refused(new Files4(f.cert(), loop, f.ca(), f.requestKey())),
                "cipheron client private key: resolve " + loop + ": too many levels of symbolic links");
    }

    @Test
    void aFileLargerThanItsBoundIsRefused(@TempDir Path dir) throws IOException {
        Files4 f = files(dir);
        Path ca = put(f.ca(), dir, "big-ca.pem", "rw-r--r--");
        Files.write(ca, new byte[MAX_PEM + 1]);
        contains(refused(new Files4(f.cert(), f.key(), ca, f.requestKey())),
                "file too large: cipheron CA file " + ca + " is larger than " + MAX_PEM + " bytes");
        Path cert = put(f.cert(), dir, "big.pem", "rw-r--r--");
        Files.write(cert, new byte[MAX_PEM + 1]);
        contains(refused(new Files4(cert, f.key(), f.ca(), f.requestKey())),
                "file too large: cipheron client certificate " + cert + " is larger than " + MAX_PEM + " bytes");
        Path key = put(f.key(), dir, "big.key", "rw-------");
        Files.write(key, new byte[MAX_KEY + 1]);
        contains(refused(new Files4(f.cert(), key, f.ca(), f.requestKey())),
                "file too large: cipheron client private key " + key + " is larger than " + MAX_KEY + " bytes");
        Path rk = put(f.requestKey(), dir, "big-request.key", "rw-------");
        Files.write(rk, new byte[MAX_REQUEST_KEY + 1]);
        contains(refused(new Files4(f.cert(), f.key(), f.ca(), rk)),
                "file too large: cipheron request key " + rk + " is larger than " + MAX_REQUEST_KEY + " bytes");
    }

    @Test
    void aRelativePathIsRefused(@TempDir Path dir) throws IOException {
        Files4 f = files(dir);
        contains(refused(new Files4(f.cert(), f.key(), Path.of("ca.pem"), f.requestKey())),
                "unsafe path: cipheron CA file \"ca.pem\": the path must be absolute");
    }
}
