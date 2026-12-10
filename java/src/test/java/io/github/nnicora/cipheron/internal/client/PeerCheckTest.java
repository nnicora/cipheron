package io.github.nnicora.cipheron.internal.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;

import org.junit.jupiter.api.Test;

/**
 * The unix socket's server check ({@code internal/client/dial_hangup_test.go}, {@code peercred/ids.go}): a server
 * that hung up before its credentials were read is not refused as the wrong server (deep revision 2026-12-10, CL-3);
 * the peer's uid is compared as a number, and the uids that name no one include the kernel's overflow uid as the
 * kernel gives it (CL-7).
 */
class PeerCheckTest {
    private static long ownUid() throws Exception {
        Path f = Files.createTempFile("cph", ".uid");
        try {
            return ((Integer) Files.getAttribute(f, "unix:uid")).longValue();
        } finally {
            Files.delete(f);
        }
    }

    @Test
    void aServerThatHungUpBeforeTheCheckIsNotAnIdentityRefusal() throws Exception {
        Path dir = Files.createTempDirectory("hu"); // short: a unix socket path is limited to ~104 bytes on macOS
        Path sock = dir.resolve("s");
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(sock));
            try (SocketChannel c = SocketChannel.open(UnixDomainSocketAddress.of(sock))) {
                server.accept().close(); // the server hangs up at accept
                // The client has seen the hang-up: the check below runs on a connection whose peer is gone.
                assertEquals(-1, c.read(ByteBuffer.allocate(1)), "reading a connection the server closed");
                Throwable r = PeerCheck.check(c, sock.toString(), ownUid());
                // Linux reads the credentials recorded at connect whatever the peer's state (null); macOS cannot
                // (HUNG_UP). Neither is an identity refusal.
                assertTrue(r == null || r == PeerCheck.HUNG_UP, "a server that hung up was refused: " + r);
            }
        } finally {
            Files.deleteIfExists(sock);
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void aLiveServerIsCheckedByItsNumericUid() throws Exception {
        Path dir = Files.createTempDirectory("uid");
        Path sock = dir.resolve("s");
        long uid = ownUid();
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(sock));
            try (SocketChannel c = SocketChannel.open(UnixDomainSocketAddress.of(sock));
                    SocketChannel accepted = server.accept()) {
                assertTrue(accepted.isConnected());
                assertNull(PeerCheck.check(c, sock.toString(), uid));
                Throwable other = PeerCheck.check(c, sock.toString(), uid + 7);
                assertNotNull(other);
                assertTrue(other.getMessage().contains("runs as uid " + uid + ", not the expected uid " + (uid + 7)),
                        other.getMessage());
            }
        } finally {
            Files.deleteIfExists(sock);
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void aPrincipalIsReadAsItsUidNeverByName() throws Exception {
        Path f = Files.createTempFile("cph", ".owner");
        try {
            UserPrincipal owner = Files.getOwner(f);
            assertEquals(ownUid(), PeerCheck.uidOf(owner));
        } finally {
            Files.delete(f);
        }
        UserPrincipal named = () -> "1000"; // a name, of no uid: never read as one
        assertEquals(-1, PeerCheck.uidOf(named));
    }

    @Test
    void theKernelsOverflowUidIsRefused() throws Exception {
        Path f = Files.createTempFile("cph", ".overflow");
        try {
            Files.writeString(f, "4242\n");
            assertEquals(4242, PeerCheck.overflowUid(f));
            Files.writeString(f, "not a uid\n");
            assertEquals(PeerCheck.DEFAULT_OVERFLOW_ID, PeerCheck.overflowUid(f));
        } finally {
            Files.delete(f);
        }
        assertEquals(PeerCheck.DEFAULT_OVERFLOW_ID, PeerCheck.overflowUid(Path.of("/nonexistent/overflowuid")));
        assertNotNull(PeerCheck.refusedUid(4242, 4242));
        assertNull(PeerCheck.refusedUid(4242, 65534));
        for (long uid : new long[] {0, 65534, 4294967294L, 4294967295L}) {
            assertNotNull(PeerCheck.refusedUid(uid, 4242), Long.toString(uid));
        }
        assertNull(PeerCheck.refusedUid(10443, 65534));
    }
}
