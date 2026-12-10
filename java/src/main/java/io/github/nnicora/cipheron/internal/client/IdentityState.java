package io.github.nnicora.cipheron.internal.client;

import io.grpc.ConnectivityState;
import io.grpc.Context;
import io.grpc.ManagedChannel;

import java.net.SocketAddress;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * What ONE gRPC connection of a client (one channel of its pool) knows of its connection attempts: for each address it
 * connects to, whether the last attempt was refused because the party at the other end is not the profile's cipheron
 * — a socket served by another uid ({@link PeerCheck}), a server certificate that does not check
 * ({@link Tls.ServerTrust}) — deep revision 2026-12-10, CL-2, owner decision D4: a refusal is scoped to the attempt
 * that met it ({@code internal/client/identity.go}). gRPC retries a connection that fails, and a call that waits for a
 * ready connection (the default, so an application may start before cipheron) would wait until its deadline and fail
 * as a timeout. Instead:
 * <ul>
 *   <li>every connection attempt reports here, under the address it connected to (the socket's path, the TCP address
 *       gRPC connected to — each address the target resolves to): refused for identity ({@link #attempt} with the
 *       refusal), no server reached ({@link #unreachable}: nothing listening, a socket's listener that hung up before
 *       its credentials were read), or a server reached and not refused for identity ({@link #attempt} with null: a
 *       server that checked, a TLS policy refusal, a server that hung up during the handshake);
 *   <li>the connection is REFUSED while at least one address's last attempt was an identity refusal and no address's
 *       last attempt reached a server it did not refuse ({@link #refused}): one address refused while another
 *       connects or serves is not; an address nothing listens on neither refuses nor clears it ("localhost" resolves
 *       to ::1 and 127.0.0.1, and an impostor on one of them is refused as such, not waited for until the deadline);
 *   <li>a refused connection that gRPC reports as failed (TRANSIENT_FAILURE: no address of it connects) ends the
 *       calls waiting on it that have not reached a server, with the refusal as their cause; a call that reached a
 *       server (its request was serialized into a stream on a ready connection: {@link Call#connect}) is never ended or
 *       relabelled by a refusal — cipheron's answer, served or refused, is the call's answer;
 *   <li>while the connection is refused, a new call does not wait for a ready connection: it fails at once, as the
 *       identity refusal.
 * </ul>
 * The calls of the pool's other connections are not touched: each has its own state. Nothing is remembered beyond each
 * address's last attempt: the next attempt to it that is not an identity refusal clears it. (The JSON API keeps none:
 * each of its calls makes its own connection attempt, and a refusal is that call's error, {@link HttpRpc}.)
 */
final class IdentityState {
    private final Object mu = new Object();
    private ManagedChannel channel; // its state, once watch is called
    /** An address's last attempt that reached no server ({@link #unreachable}): it says nothing of who listens. */
    private static final Throwable NO_SERVER = new IllegalStateException("cipheron: no server reached");

    // address → last attempt's refusal; null: a server reached and not refused; NO_SERVER: none reached
    private final Map<SocketAddress, Throwable> addrs = new HashMap<>();
    private Throwable latest; // the latest identity refusal: the cause the calls are ended with
    private long seq;
    private final Map<Long, Call> waiting = new HashMap<>();

    /**
     * Follows {@code ch}'s state until it shuts down: each time the connection fails (TRANSIENT_FAILURE) while refused,
     * the waiting calls that have not connected are ended.
     */
    void watch(ManagedChannel ch) {
        synchronized (mu) {
            channel = ch;
        }
        follow(ch, ch.getState(false));
    }

    private void follow(ManagedChannel ch, ConnectivityState st) {
        if (st == ConnectivityState.SHUTDOWN) {
            return;
        }
        if (st == ConnectivityState.TRANSIENT_FAILURE) {
            synchronized (mu) {
                endLocked();
            }
        }
        ch.notifyWhenStateChanged(st, () -> follow(ch, ch.getState(false)));
    }

    /**
     * Records the outcome of a connection attempt to {@code addr}: {@code refusal} is its identity refusal, null when
     * it was not one. A refusal that leaves the connection refused while gRPC already reports it as failed ends the
     * waiting calls now; one that leaves it refused while it is still connecting waits for gRPC's failure
     * ({@link #watch}) — another address of it may still connect.
     */
    void attempt(SocketAddress addr, Throwable refusal) {
        synchronized (mu) {
            addrs.put(addr, refusal);
            if (refusal == null) {
                return;
            }
            latest = refusal;
            if (channel != null && channel.getState(false) == ConnectivityState.TRANSIENT_FAILURE) {
                endLocked();
            }
        }
    }

    /**
     * Records a connection attempt to {@code addr} that reached no server: nothing listens on it (yet), or the
     * listener closed the connection before its credentials were read. It clears {@code addr}'s refusal, and it is not
     * a server that checked: the connection stays refused while another address's last attempt was a refusal.
     */
    void unreachable(SocketAddress addr) {
        synchronized (mu) {
            addrs.put(addr, NO_SERVER);
            if (channel != null && channel.getState(false) == ConnectivityState.TRANSIENT_FAILURE) {
                endLocked();
            }
        }
    }

    /** The latest identity refusal when the connection is refused ({@link #refusedLocked}), or null. */
    Throwable refused() {
        synchronized (mu) {
            return refusedLocked() ? latest : null;
        }
    }

    /** Whether some address's last attempt was an identity refusal, and none reached a server it did not refuse. */
    private boolean refusedLocked() {
        boolean refused = false;
        for (Throwable t : addrs.values()) {
            if (t == null) {
                return false;
            }
            refused |= t != NO_SERVER;
        }
        return refused;
    }

    /** Ends, when the connection is refused, the registered calls that have not connected. */
    private void endLocked() {
        if (!refusedLocked()) {
            return;
        }
        for (Iterator<Call> it = waiting.values().iterator(); it.hasNext();) {
            Call c = it.next();
            if (!c.connected) {
                c.ended = true;
                c.context.cancel(new IdentityFailure(latest));
                it.remove();
            }
        }
    }

    /**
     * Registers a call: its context is cancelled by an identity refusal that ends it before it connects; it does not
     * wait for a ready connection while the connection is refused ({@link Call#refused}).
     */
    Call begin() {
        Context.CancellableContext ctx = Context.current().withCancellation();
        synchronized (mu) {
            Call c = new Call(this, ++seq, ctx, refusedLocked());
            waiting.put(c.id, c);
            return c;
        }
    }

    /** One gRPC call registered with its connection's state ({@link #begin}). */
    static final class Call {
        private final IdentityState s;
        private final long id;
        private final Context.CancellableContext context;
        private final boolean refused;
        private boolean connected; // its request was serialized into a stream on a verified connection (connect)
        private boolean ended; // a refusal ended it before it connected

        private Call(IdentityState s, long id, Context.CancellableContext context, boolean refused) {
            this.s = s;
            this.id = id;
            this.context = context;
            this.refused = refused;
        }

        /** The context the call runs in. */
        Context.CancellableContext context() {
            return context;
        }

        /** Whether the connection was refused when the call began: it does not wait for a ready connection. */
        boolean refused() {
            return refused;
        }

        /**
         * Marks the call as having reached a server: gRPC serializes its request once the call has a stream on a ready
         * — verified — connection. From then on no identity refusal ends or relabels it. A call a refusal ended first
         * is not sent: its cause is thrown.
         */
        void connect() {
            synchronized (s.mu) {
                if (ended) {
                    throw new IdentityFailure(s.latest);
                }
                connected = true;
            }
        }

        /**
         * The identity refusal a call that failed without reaching a server answers: the connection's latest refusal
         * while it is refused and the call never connected; null otherwise.
         */
        Throwable refusal() {
            synchronized (s.mu) {
                return connected || !s.refusedLocked() ? null : s.latest;
            }
        }

        /** Unregisters the call (it ended). */
        void done() {
            synchronized (s.mu) {
                s.waiting.remove(id);
            }
            context.cancel(null);
        }
    }

    /** The cause a call is cancelled with when the server's identity is refused. */
    static final class IdentityFailure extends RuntimeException {
        private static final long serialVersionUID = 1L;

        IdentityFailure(Throwable cause) {
            super(cause.getMessage(), cause);
        }
    }
}
