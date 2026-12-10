package io.github.nnicora.cipheron.internal.client;

import cipheron.v1.Cipheron;
import com.google.protobuf.ByteString;
import com.google.protobuf.Descriptors;
import com.google.protobuf.Message;

/**
 * What a request is signed with when it is SENT, not when it is built (deep revision 2026-12-10, CL-1, owner decision
 * D1; {@code internal/client/sendauth.go}).
 *
 * <p><b>Why.</b> A request's signature carries the time it was made, and cipheron refuses one older than its
 * {@code maxSkew} (30 s by default) as PERMISSION_DENIED — before its start barrier, which would have answered the
 * retryable CIPHERON_STARTING. A gRPC call waits for a ready connection, and a JSON call for a free connection of its
 * pool: a request signed when the call began and sent after such a wait longer than {@code maxSkew} was refused as a
 * misconfiguration, never retried. Signed when it leaves, its timestamp measures the transit, not the queueing.
 *
 * <p><b>How.</b> A call builds its request without a nonce or an auth and hands the transport the request with
 * placeholders ({@link #placeholders}: a nonce of zeroes and, with a request key, auths of the longest timestamp and a
 * zero signature — the request's size is then at least what it will be, which the size gRPC declares relies on) and
 * this. The transport calls {@link #sign} as the request leaves: gRPC as its message is serialized into the call's
 * stream, once the stream exists on a ready connection ({@link GrpcRpc}: the call's request marshaller), and anew for
 * every attempt gRPC itself makes of the call (its retriable stream serializes the message again for each); the JSON
 * API as its body is written, once the call has its connection ({@link HttpRpc}). The answer is verified against what
 * was sent last ({@link #nonce}, {@link #auth}).
 *
 * <p>A sign refused because the client is closed is the call's error ({@link #failure}), whatever the transport made of
 * it. The SDK's own retries (afterStart, the retry policy) make a new SendAuth for every attempt.
 */
final class SendAuth {
    /** A placeholder auth: the longest timestamp and a zero signature, the most an auth weighs. */
    private static final Cipheron.RequestAuth PLACEHOLDER = Cipheron.RequestAuth.newBuilder()
            .setTimestampMs(Long.MAX_VALUE).setSignature(ByteString.copyFrom(new byte[64])).build();
    private static final ByteString ZERO_NONCE = ByteString.copyFrom(new byte[16]);

    private final Core core;
    private final byte[] digest;
    private final String op;
    private final String[] profiles; // one auth per profile: auth, and to_auth for a cross-profile ReEncrypt

    private byte[] nonce;
    private Cipheron.RequestAuth[] auths;
    private RuntimeException failure;

    SendAuth(Core core, byte[] digest, String op, String... profiles) {
        if (profiles.length < 1 || profiles.length > 2) {
            throw new IllegalArgumentException("a request carries one auth, or two");
        }
        this.core = core;
        this.digest = digest.clone();
        this.op = op;
        this.profiles = profiles.clone();
    }

    /** {@code request} with the placeholders where the nonce and the auths go. */
    <Q extends Message> Q placeholders(Q request) {
        Cipheron.RequestAuth[] p = new Cipheron.RequestAuth[profiles.length];
        if (core.plan().requestKey() != null) {
            java.util.Arrays.fill(p, PLACEHOLDER);
        }
        return put(request, ZERO_NONCE, p);
    }

    /**
     * {@code request} signed now: a fresh nonce and every auth signed at this moment, recorded as what was sent. Called
     * by the transport as the request leaves, once per attempt it makes.
     */
    synchronized <Q extends Message> Q sign(Q request) {
        byte[] n = Core.newNonce();
        Cipheron.RequestAuth[] a = new Cipheron.RequestAuth[profiles.length];
        try {
            for (int i = 0; i < profiles.length; i++) {
                a[i] = core.auth(profiles[i], op, n, digest);
            }
        } catch (RuntimeException e) {
            failure = e;
            throw e;
        }
        nonce = n;
        auths = a;
        return put(request, ByteString.copyFrom(n), a);
    }

    /** The sign's failure (the client closed), or null. */
    synchronized RuntimeException failure() {
        return failure;
    }

    /** The nonce the request was last sent with. */
    synchronized byte[] nonce() {
        if (nonce == null) {
            throw new IllegalStateException("cipheron: an answer came back for a request that was never sent");
        }
        return nonce.clone();
    }

    /** The (first) auth the request was last sent with; null without a request key. */
    synchronized Cipheron.RequestAuth auth() {
        nonce();
        return auths[0];
    }

    @SuppressWarnings("unchecked")
    private static <Q extends Message> Q put(Q request, ByteString nonce, Cipheron.RequestAuth[] auths) {
        Message.Builder b = request.toBuilder();
        Descriptors.Descriptor d = b.getDescriptorForType();
        b.setField(d.findFieldByName("request_nonce"), nonce);
        String[] names = {"auth", "to_auth"};
        for (int i = 0; i < auths.length; i++) {
            Descriptors.FieldDescriptor f = d.findFieldByName(names[i]);
            if (auths[i] == null) {
                b.clearField(f);
            } else {
                b.setField(f, auths[i]);
            }
        }
        return (Q) b.build();
    }
}
