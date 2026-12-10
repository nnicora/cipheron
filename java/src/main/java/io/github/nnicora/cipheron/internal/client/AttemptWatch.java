package io.github.nnicora.cipheron.internal.client;

import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelPromise;

import java.net.SocketAddress;

/**
 * The first handler of every connection a gRPC channel makes: it reports the connection attempt's outcome to the
 * channel's {@link IdentityState} under the address the attempt connected to (deep revision 2026-12-10, CL-2;
 * {@code internal/client/dial.go}: {@code tcpDialer}, {@code socketDialer}) — once per connection, the first outcome:
 * <ul>
 *   <li>the server's check: the socket's peer uid ({@link PeerCheck}, which reports through {@link #report}), or the
 *       server's certificate ({@link Tls.ServerTrust}, which reports through {@link #handshake} — the engine checks
 *       the certificate as it reads the server's handshake, inside this connection's read, which this handler
 *       marks);
 *   <li>no server reached ({@link IdentityState#unreachable}): a connection that could not be opened (nothing
 *       listens), or a socket whose listener hung up before its credentials were read ({@link PeerCheck#HUNG_UP});
 *   <li>otherwise, a server reached and not refused for identity: a connection that closed before either check
 *       reported (a TLS policy refusal, a server that hung up during the handshake).
 * </ul>
 */
final class AttemptWatch extends ChannelDuplexHandler {
    /** The connection whose read runs on this thread now: the one a certificate check belongs to. */
    private static final ThreadLocal<AttemptWatch> READING = new ThreadLocal<>();

    private final IdentityState id;
    private volatile SocketAddress remote;
    private boolean reported; // guarded by this

    AttemptWatch(IdentityState id) {
        this.id = id;
    }

    /** Reports the outcome of the certificate check running on this thread to its connection's watch. */
    static void handshake(Throwable refusal) {
        AttemptWatch w = READING.get();
        if (w != null) {
            w.report(refusal);
        }
    }

    /**
     * Reports this attempt's outcome: its identity refusal, {@link PeerCheck#HUNG_UP} when no server was reached, or
     * null. Only the first report counts.
     */
    void report(Throwable refusal) {
        synchronized (this) {
            if (reported) {
                return;
            }
            reported = true;
        }
        SocketAddress at = remote;
        if (at != null && refusal == PeerCheck.HUNG_UP) {
            id.unreachable(at);
        } else if (at != null) {
            id.attempt(at, refusal);
        }
    }

    @Override
    public void connect(ChannelHandlerContext ctx, SocketAddress to, SocketAddress local, ChannelPromise promise) {
        remote = to;
        promise.addListener(f -> {
            if (!f.isSuccess()) {
                report(PeerCheck.HUNG_UP); // nothing listens (yet): no server reached
            }
        });
        ctx.connect(to, local, promise);
    }

    @Override
    public void channelRead(ChannelHandlerContext ctx, Object msg) {
        READING.set(this);
        try {
            ctx.fireChannelRead(msg);
        } finally {
            READING.remove();
        }
    }

    @Override
    public void channelInactive(ChannelHandlerContext ctx) throws Exception {
        report(null); // closed before a check reported: not an identity refusal
        super.channelInactive(ctx);
    }
}
