package io.github.nnicora.cipheron.internal.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The pins directory's read ({@code internal/client/env.go}: {@code readPinsDir}; {@code internal/secpath}): deep
 * revision 2026-12-10, CL-6 — a pin file names a profile and holds a fingerprint, and the directory is checked with
 * every directory above it — and CL-5 — owners are compared by uid, never by user name.
 */
class PinsDirTest {
    private static final String FP = "sha256:" + "ab".repeat(32);

    private static Path dir(Path parent, String mode) throws IOException {
        Path d = Files.createDirectory(parent.resolve("pins"));
        Files.setPosixFilePermissions(d, PosixFilePermissions.fromString(mode));
        return d;
    }

    private static void pin(Path dir, String name, String content) throws IOException {
        Path f = dir.resolve(name);
        Files.writeString(f, content);
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-r--r--"));
    }

    private static String refused(Path dir) {
        return assertThrows(IOException.class, () -> PinsDir.read(dir)).getMessage();
    }

    @Test
    void aPinFileNamesAProfileAndHoldsAFingerprint(@TempDir Path tmp) throws IOException {
        Path d = dir(tmp, "rwxr-xr-x");
        pin(d, "ledger.fingerprint", FP + "\n");
        assertEquals(FP, PinsDir.read(d).fingerprints().get("ledger"));
        pin(d, "ledger.fingerprint", "sha256:x\n");
        assertTrue(refused(d).contains("ledger.fingerprint"), "not a fingerprint");
        pin(d, "ledger.fingerprint", FP + "\n");
        pin(d, "Not_A_Profile.fingerprint", FP + "\n");
        assertTrue(refused(d).contains("Not_A_Profile.fingerprint"), "not a profile name");
        Files.delete(d.resolve("Not_A_Profile.fingerprint"));
        pin(d, "-x.contextDigest", FP + "\n");
        assertTrue(refused(d).contains("-x.contextDigest"), "not a profile name");
    }

    @Test
    void everyDirectoryAboveThePinsIsChecked(@TempDir Path tmp) throws IOException {
        Path open = Files.createDirectory(tmp.resolve("open"));
        Path d = dir(open, "rwxr-xr-x");
        pin(d, "ledger.fingerprint", FP + "\n");
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
        try {
            // Whoever can write "open" can rename "pins" away and put their own in its place.
            assertTrue(refused(d).contains("without the sticky bit"), refused(d));
            Files.setAttribute(open, "unix:mode", 01777); // sticky, as /tmp: accepted above the pins
            assertEquals(FP, PinsDir.read(d).fingerprints().get("ledger"));
            Files.setAttribute(d, "unix:mode", 01777); // the pins directory itself: never writable by others
            assertTrue(refused(d).contains("writable by its group or by others"), refused(d));
        } finally {
            Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwx------"));
            Files.setPosixFilePermissions(d, PosixFilePermissions.fromString("rwx------"));
        }
    }

    @Test
    void aLinkOnTheWayIsCheckedWhereItLeads(@TempDir Path tmp) throws IOException {
        Path open = Files.createDirectory(tmp.resolve("open"));
        Path d = dir(open, "rwxr-xr-x");
        pin(d, "ledger.fingerprint", FP + "\n");
        Path link = Files.createSymbolicLink(tmp.resolve("link"), open).resolve("pins"); // a link on the way
        assertEquals(FP, PinsDir.read(link).fingerprints().get("ledger"));
        assertTrue(refused(Files.createSymbolicLink(tmp.resolve("leaf"), d)).contains("is a symbolic link"),
                "the pins directory itself a link");
        Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwxrwxrwx"));
        try {
            assertTrue(refused(link).contains("without the sticky bit"), "the directory the link leads into");
        } finally {
            Files.setPosixFilePermissions(open, PosixFilePermissions.fromString("rwx------"));
        }
    }

    @Test
    void anOwnerIsItsUidNotItsName(@TempDir Path tmp) throws IOException {
        Path d = dir(tmp, "rwxr-xr-x");
        pin(d, "ledger.fingerprint", FP + "\n");
        String name = System.getProperty("user.name");
        // A uid with no passwd entry (OpenShift's arbitrary uids): the JDK's user name is "?".
        System.setProperty("user.name", "?");
        try {
            assertEquals(FP, PinsDir.read(d).fingerprints().get("ledger"), "this process's own files");
        } finally {
            System.setProperty("user.name", name);
        }
        assertTrue(PinsDir.SafeFiles.ownerRefused(0) == null, "root");
        assertTrue(PinsDir.SafeFiles.ownerRefused(PinsDir.SafeFiles.selfUid()) == null, "this process's uid");
        String other = PinsDir.SafeFiles.ownerRefused(PinsDir.SafeFiles.selfUid() + 1);
        assertTrue(other != null && other.contains("uid " + (PinsDir.SafeFiles.selfUid() + 1)), other);
    }
}
