package io.github.nnicora.cipheron.internal.client;

import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;

import java.io.IOException;
import java.net.SocketException;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;
import java.util.function.Consumer;

import jdk.net.ExtendedSocketOptions;
import jdk.net.UnixDomainPrincipal;

/**
 * The unix socket's server check: before a byte is written on a new connection, the user of the process at the other
 * end must be the expected uid, else the connection is closed and the attempt reported as an identity refusal
 * ({@code internal/client/dial.go}, {@code checkServerUID}). The peer is read by the JDK ({@code SO_PEERCRED}:
 * SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS) on the connection's own socket, and this is the first handler of its
 * pipeline, so the protocol's handlers see the connection only once it passed. Every attempt's outcome goes to
 * {@code outcome}: the refusal, {@link #HUNG_UP} (the server hung up first: no server reached), or null (it checked).
 */
final class PeerCheck extends ChannelInboundHandlerAdapter {
    /** The kernel's default overflow uid ({@code /proc/sys/kernel/overflowuid}), also "nobody" on most systems. */
    static final long DEFAULT_OVERFLOW_ID = 65534;

    private final String path;
    private final long expected;
    private final SocketChannel socket;
    private final Consumer<Throwable> outcome;

    PeerCheck(String path, long expected, SocketChannel socket, Consumer<Throwable> outcome) {
        this.path = path;
        this.expected = expected;
        this.socket = socket;
        this.outcome = outcome;
    }

    @Override
    public void channelActive(ChannelHandlerContext ctx) throws Exception {
        Throwable refusal = check(socket, path, expected);
        if (refusal == HUNG_UP) {
            // Not an identity refusal: the connection is discarded unused, as one to a socket nothing listens on.
            outcome.accept(HUNG_UP);
            ctx.close();
            return;
        }
        outcome.accept(refusal);
        if (refusal != null) {
            ctx.close();
            return;
        }
        ctx.pipeline().remove(this);
        super.channelActive(ctx);
    }

    /**
     * A connection the listening process closed before its credentials were read (deep revision 2026-12-10, CL-3;
     * {@code errServerHungUp}): macOS answers ENOTCONN for a peer that is gone, which says nothing about who listens —
     * cipheron closes, as it accepts it, a connection when it is restarting or shutting down, and one beyond its caps.
     * It is not an identity refusal.
     */
    static final IOException HUNG_UP = new IOException(
            "cipheron: the server closed the connection before its credentials were read");

    /**
     * Checks the process at the other end of {@code socket} (served at {@code path}): null when it runs as
     * {@code expected}, {@link #HUNG_UP} when it closed the connection before its credentials could be read, else the
     * identity refusal. The uid is compared as a number, never through a user name ({@link #uidOf}).
     */
    static Throwable check(SocketChannel socket, String path, long expected) {
        UnixDomainPrincipal peer;
        try {
            peer = socket.getOption(ExtendedSocketOptions.SO_PEERCRED);
        } catch (SocketException e) {
            if (String.valueOf(e.getMessage()).contains("not connected")) {
                return HUNG_UP; // ENOTCONN: "Socket is not connected" (macOS), "Transport endpoint is not connected"
            }
            return new IllegalStateException("cipheron: the credentials of the process serving " + path
                    + " cannot be read: " + e.getMessage(), e);
        } catch (IOException | UnsupportedOperationException e) {
            return new IllegalStateException("cipheron: the credentials of the process serving " + path
                    + " cannot be read: " + e.getMessage(), e);
        }
        long uid = uidOf(peer.user());
        if (uid < 0) {
            return new IllegalStateException("cipheron: the uid of the process serving " + path + " cannot be read "
                    + "as a number: refusing to talk to it");
        }
        if (uid != expected) {
            return new IllegalStateException("cipheron: the process serving " + path + " runs as uid " + uid
                    + ", not the expected uid " + expected + ": refusing to talk to it");
        }
        return null;
    }

    /**
     * The uid a peer credential's user stands for, as a number; -1 when it cannot be read as one (deep revision
     * 2026-12-10, CL-7). The JDK builds that user from the peer's uid alone ({@code UnixUserPrincipals.fromUid}), and
     * its principal of a uid answers the uid as its hash code — the one numeric reading the JDK offers. The user's
     * NAME is never used: a lookup by name may name another account (a user called "1000"), and a uid with no passwd
     * entry has none.
     */
    static long uidOf(UserPrincipal user) {
        if (!"sun.nio.fs.UnixUserPrincipals$User".equals(user.getClass().getName())) {
            return -1;
        }
        long uid = Integer.toUnsignedLong(user.hashCode());
        return uid == 0xffffffffL ? -1 : uid; // (uid_t)-1 is no id (and hashes by its name)
    }

    /**
     * Why {@code uid} does not name one account a peer credential can be trusted to stand for, or null when it does
     * ({@code peercred.RefusedID}, the list cipheron's server refuses too): root; the kernel's overflow uid (read from
     * {@code /proc/sys/kernel/overflowuid} where it exists) and 65534 whatever the kernel's is; (uid_t)-2 and -1.
     */
    static String refusedUid(long uid) {
        return refusedUid(uid, overflowUid(Path.of("/proc/sys/kernel/overflowuid")));
    }

    static String refusedUid(long uid, long overflow) {
        if (uid == 0) {
            return "it is root (id 0), which names no one in particular: every root process is it";
        }
        if (uid == overflow || uid == DEFAULT_OVERFLOW_ID) {
            return "it is the kernel's overflow id (\"nobody\"), which every process with an unmapped id is seen with";
        }
        if (uid >= 4294967294L) {
            return "it is (uid_t)-2 or (uid_t)-1, not an id that names one account";
        }
        return null;
    }

    /** The kernel's overflow uid read from {@code file}; {@link #DEFAULT_OVERFLOW_ID} where it cannot be read. */
    static long overflowUid(Path file) {
        try {
            long n = Long.parseLong(Files.readString(file).trim());
            return n >= 0 && n <= 0xffffffffL ? n : DEFAULT_OVERFLOW_ID;
        } catch (IOException | RuntimeException e) {
            return DEFAULT_OVERFLOW_ID;
        }
    }
}
