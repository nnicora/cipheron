package io.github.nnicora.cipheron.internal.client;

import com.google.protobuf.Message;

import java.time.Instant;

/**
 * One connection to cipheron, over either API: a call sends one request and answers its result, or an
 * {@link RpcFailure}: a refusal, or a failure of the path.
 */
interface Rpc extends AutoCloseable {
    /**
     * Calls {@code op} with {@code request}, under the call's {@code requestId}, before {@code deadline}. With
     * {@code auth} (null: PublicKey, which is not signed), {@code request} carries placeholders where its nonce and
     * auths go, and the transport signs it as it sends it ({@link SendAuth#sign}): once it has the connection the
     * request is written on, once for every attempt it makes.
     */
    <Q extends Message, R extends Message> R call(Op<Q, R> op, Q request, SendAuth auth, String requestId,
            Instant deadline) throws RpcFailure;

    /** Whether the connection is usable now (connected or idle), for the pool's choice. */
    boolean usable();

    @Override
    void close();
}
