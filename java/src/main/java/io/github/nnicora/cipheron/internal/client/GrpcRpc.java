package io.github.nnicora.cipheron.internal.client;

import com.google.protobuf.Any;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import com.google.rpc.ErrorInfo;
import com.google.rpc.RetryInfo;
import io.github.nnicora.cipheron.internal.wire.Refusals;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.ClientInterceptor;
import io.grpc.ConnectivityState;
import io.grpc.Context;
import io.grpc.ForwardingClientCall;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.NettyChannelBuilder;
import io.grpc.protobuf.StatusProto;
import io.grpc.stub.ClientCalls;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.MultiThreadIoEventLoopGroup;
import io.netty.channel.nio.NioIoHandler;
import io.netty.channel.socket.nio.NioDomainSocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http2.Http2SecurityUtil;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.JdkSslContext;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SupportedCipherSuiteFilter;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;

/**
 * One gRPC connection (a channel) to cipheron, over the unix socket (NIO on the JDK socket, with the server's uid checked
 * on the connection itself) or mutual TLS (TLS 1.3 with X25519MLKEM768 only, {@link TlsPolicy}; a call waiting for a
 * connection the policy refused names the last refusal when it ends). Every request declares its size
 * ({@code cipheron-request-bytes}) and carries its request id ({@code x-request-id}), and is signed as it is sent
 * ({@link SendAuth}, {@link Sending}); nothing is compressed; calls wait for a connection until their deadline,
 * unless every address of the channel refused the server's identity ({@link IdentityState}: the channel's own,
 * scoped to its attempts — a refusal never ends or relabels a call that reached a server, nor another channel's);
 * cipheron refusing this client's certificate ends the calls on the connection at once ({@link CertificateRefusals}).
 */
final class GrpcRpc implements Rpc {
    static final Metadata.Key<String> REQUEST_BYTES =
            Metadata.Key.of("cipheron-request-bytes", Metadata.ASCII_STRING_MARSHALLER);
    static final Metadata.Key<String> REQUEST_ID = Metadata.Key.of("x-request-id", Metadata.ASCII_STRING_MARSHALLER);
    private static final CallOptions.Key<String> REQUEST_ID_OPTION = CallOptions.Key.create("cipheron-request-id");
    private static final CallOptions.Key<Integer> REQUEST_SIZE_OPTION =
            CallOptions.Key.create("cipheron-request-size");

    private static final int STREAM_WINDOW = 1 << 20;
    private static final Duration KEEPALIVE_TIME = Duration.ofSeconds(30);
    private static final Duration KEEPALIVE_TIMEOUT = Duration.ofSeconds(15);

    private final ManagedChannel channel;
    private final EventLoopGroup group;
    private final IdentityState id;
    private final CertificateRefusals refusals;
    private final TlsPolicy policy;
    private final int maxMessage;

    private GrpcRpc(ManagedChannel channel, EventLoopGroup group, IdentityState id, CertificateRefusals refusals,
            TlsPolicy policy, int maxMessage) {
        id.watch(channel);
        this.channel = channel;
        this.group = group;
        this.id = id;
        this.refusals = refusals;
        this.policy = policy;
        this.maxMessage = maxMessage;
    }

    /**
     * A connection over the unix socket {@code path} (Netty's NIO channel on the JDK's socket: the same on Linux and
     * macOS); {@code serverUid} null checks no server (anyServer).
     */
    static GrpcRpc socket(String path, Long serverUid, int maxMessage) {
        IdentityState id = new IdentityState();
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        NettyChannelBuilder b = NettyChannelBuilder.forAddress(UnixDomainSocketAddress.of(path)).eventLoopGroup(group)
                .usePlaintext().maxInboundMessageSize(maxMessage).flowControlWindow(STREAM_WINDOW)
                .intercept(new Declare());
        b.channelFactory(() -> {
            SocketChannel socket;
            try {
                socket = SocketChannel.open(StandardProtocolFamily.UNIX);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            NioDomainSocketChannel ch = new NioDomainSocketChannel(socket);
            AttemptWatch w = new AttemptWatch(id);
            if (serverUid != null) {
                ch.pipeline().addFirst(new PeerCheck(path, serverUid, socket, w::report));
            }
            ch.pipeline().addFirst(w);
            return ch;
        });
        return new GrpcRpc(b.build(), group, id, null, null, maxMessage);
    }

    /**
     * A connection over mutual TLS to {@code authority}: every connection it makes reports its attempt to the
     * channel's identity state ({@link AttemptWatch}: the TCP connection, and the server check of its handshake).
     */
    static GrpcRpc network(String authority, Tls.FileKeyManager keys, Tls.ServerTrust trust, int maxMessage) {
        IdentityState id = new IdentityState();
        CertificateRefusals refusals = new CertificateRefusals();
        TlsPolicy policy = new TlsPolicy();
        SSLContext tls;
        try {
            tls = policy.context(keys, trust.reporting(AttemptWatch::handshake));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cipheron: TLS: " + e.getMessage(), e);
        }
        // TLS 1.3 with X25519MLKEM768 only (TlsPolicy), ALPN h2, HTTP/2's cipher suites: what GrpcSslContexts
        // configures for a JDK-API provider, on an SSLContext whose engines watch for cipheron's refusal of this
        // client's certificate.
        SslContext ssl = new JdkSslContext(CertificateRefusals.watching(tls, refusals), true, Http2SecurityUtil.CIPHERS,
                SupportedCipherSuiteFilter.INSTANCE,
                new ApplicationProtocolConfig(ApplicationProtocolConfig.Protocol.ALPN,
                        ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                        ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                        ApplicationProtocolNames.HTTP_2),
                ClientAuth.NONE, new String[] {TlsPolicy.PROTOCOL}, false);
        EventLoopGroup group = new MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory());
        ManagedChannel ch = NettyChannelBuilder.forTarget(authority).sslContext(ssl).maxInboundMessageSize(maxMessage)
                .flowControlWindow(STREAM_WINDOW).keepAliveTime(KEEPALIVE_TIME.toSeconds(), TimeUnit.SECONDS)
                .keepAliveTimeout(KEEPALIVE_TIMEOUT.toSeconds(), TimeUnit.SECONDS).keepAliveWithoutCalls(false)
                .eventLoopGroup(group).channelFactory(() -> {
                    NioSocketChannel c = new NioSocketChannel();
                    c.pipeline().addFirst(new AttemptWatch(id));
                    return c;
                }).intercept(new Declare()).build();
        return new GrpcRpc(ch, group, id, refusals, policy, maxMessage);
    }

    @Override
    public <Q extends Message, R extends Message> R call(Op<Q, R> op, Q request, SendAuth auth, String requestId,
            Instant deadline) throws RpcFailure {
        IdentityState.Call c = id.begin();
        MethodDescriptor<Q, R> method = op.method().toBuilder(new Sending<>(auth, c, op.method().getRequestMarshaller()),
                op.method().getResponseMarshaller()).build();
        CertificateRefusals.Call r = refusals == null ? null : refusals.begin(c.context());
        Context.CancellableContext ctx = r == null ? c.context() : r.context();
        if (r != null && r.refused()) {
            // The last attempt was refused: a fresh one now, not when the backoff the refusals grew ends.
            channel.resetConnectBackoff();
        }
        try {
            CallOptions opts = CallOptions.DEFAULT.withOption(REQUEST_ID_OPTION, requestId)
                    .withOption(REQUEST_SIZE_OPTION, request.getSerializedSize())
                    .withMaxOutboundMessageSize(maxMessage).withMaxInboundMessageSize(maxMessage);
            if (!c.refused()) {
                opts = opts.withWaitForReady();
            }
            long nanos = Duration.between(Instant.now(), deadline).toNanos();
            opts = opts.withDeadlineAfter(Math.max(nanos, 1), TimeUnit.NANOSECONDS);
            CallOptions o = opts;
            return ctx.call(() -> ClientCalls.blockingUnaryCall(channel, method, o, request));
        } catch (StatusRuntimeException e) {
            if (auth != null && auth.failure() != null) {
                // The sign was refused (the client closed): that is the call's error, not gRPC's framing failure.
                throw auth.failure();
            }
            Throwable cause = ctx.cancellationCause();
            if (cause instanceof IdentityState.IdentityFailure f) {
                throw identity(f.getCause(), requestId);
            }
            CertificateRefusals.Refusal refused = CertificateRefusals.find(cause != null ? cause : e);
            if (refused != null) {
                throw certificateRefused(refused, requestId);
            }
            Status.Code code = e.getStatus().getCode();
            if (code == Status.Code.CANCELLED || code == Status.Code.DEADLINE_EXCEEDED
                    || code == Status.Code.UNAVAILABLE) {
                // A call that failed without reaching a server, on a channel every address of which refused the
                // server's identity, is that refusal. An answer carrying an ErrorInfo is cipheron's (owner decision
                // D4): never relabelled.
                Throwable identity = errorInfoOf(e) ? null : c.refusal();
                if (identity != null) {
                    throw identity(identity, requestId);
                }
            }
            TlsPolicy.Refusal tls = policy == null ? null : policy.last();
            if (tls != null && (code == Status.Code.DEADLINE_EXCEEDED || code == Status.Code.UNAVAILABLE)) {
                // The call waited for a connection the TLS policy refused: its end names the last refusal.
                String msg = e.getStatus().getDescription() == null ? code.name() : e.getStatus().getDescription();
                throw new RpcFailure(code.value(), msg + "; the last connection attempt: " + tls.getMessage(), null,
                        null, null, false, false, requestId, tls);
            }
            throw failure(e, requestId);
        } catch (Exception e) {
            if (e instanceof RuntimeException re) {
                throw re;
            }
            throw new IllegalStateException(e);
        } finally {
            if (r != null) {
                r.done().run();
            }
            c.done();
        }
    }

    /** Whether the status carries an ErrorInfo, of any domain: an answer, never relabelled. */
    private static boolean errorInfoOf(StatusRuntimeException e) {
        com.google.rpc.Status sp = StatusProto.fromThrowable(e);
        if (sp == null) {
            return false;
        }
        for (Any a : sp.getDetailsList()) {
            if (a.is(ErrorInfo.class)) {
                return true;
            }
        }
        return false;
    }

    /** The failure a call answers when cipheron refused this client's certificate: PERMISSION_DENIED. */
    static RpcFailure certificateRefused(CertificateRefusals.Refusal r, String requestId) {
        return new RpcFailure(Refusals.PERMISSION_DENIED, r.getMessage(), null, null, null, false, false, requestId, r);
    }

    /** The failure a call answers when the server's identity was refused. */
    static RpcFailure identity(Throwable cause, String requestId) {
        return new RpcFailure(RpcFailure.UNKNOWN, cause.getMessage(), null, null, null, false, false, requestId,
                new ServerIdentityCause(cause));
    }

    /** Marks a failure as the server's identity's. */
    static final class ServerIdentityCause extends Exception {
        private static final long serialVersionUID = 1L;

        ServerIdentityCause(Throwable cause) {
            super(cause.getMessage(), cause);
        }
    }

    /** Reads a gRPC status as a failure: its code, its last ErrorInfo of any domain, its RetryInfo. */
    static RpcFailure failure(StatusRuntimeException e, String requestId) {
        Status s = e.getStatus();
        String domain = null;
        String reason = null;
        java.util.Map<String, String> metadata = java.util.Map.of();
        Duration delay = null;
        boolean retryInfo = false;
        int details = 0;
        com.google.rpc.Status sp = StatusProto.fromThrowable(e);
        if (sp != null) {
            details = sp.getDetailsCount();
            for (Any a : sp.getDetailsList()) {
                try {
                    if (a.is(ErrorInfo.class)) {
                        ErrorInfo ei = a.unpack(ErrorInfo.class);
                        domain = ei.getDomain();
                        reason = ei.getReason();
                        metadata = ei.getMetadataMap();
                    } else if (a.is(RetryInfo.class)) {
                        retryInfo = true;
                        RetryInfo ri = a.unpack(RetryInfo.class);
                        if (ri.hasRetryDelay() && ri.getRetryDelay().getSeconds() >= 0 && ri.getRetryDelay().getNanos() >= 0) {
                            delay = Duration.ofSeconds(ri.getRetryDelay().getSeconds(), ri.getRetryDelay().getNanos());
                        }
                    }
                } catch (InvalidProtocolBufferException ex) {
                    // A detail that does not parse names nothing.
                }
            }
        }
        String msg = s.getDescription() == null ? s.getCode().name() : s.getDescription();
        boolean size = s.getCode() == Status.Code.RESOURCE_EXHAUSTED && details == 0
                && (msg.contains("larger than max") || msg.contains("message too large")
                        || msg.contains("exceeds maximum size"));
        return new RpcFailure(s.getCode().value(), msg, domain, reason, delay, retryInfo, size, requestId, e)
                .withMetadata(metadata);
    }

    @Override
    public boolean usable() {
        ConnectivityState st = channel.getState(false);
        return st == ConnectivityState.READY || st == ConnectivityState.IDLE;
    }

    @Override
    public void close() {
        channel.shutdownNow();
        try {
            channel.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (group != null) {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS);
        }
    }

    /**
     * A call's request marshaller: the stream it answers serializes the request at its first read, which gRPC makes as
     * it frames the message into the call's stream — once that stream exists on a ready, verified connection (a call
     * waiting for one holds its message unread until then). That read marks the call as having reached a server
     * ({@link IdentityState.Call#connect}: no identity refusal ends or relabels it afterwards) and signs the request
     * ({@link SendAuth}; null: PublicKey, unsigned); gRPC asks for a stream anew for every attempt it makes, each
     * signed anew. It is not a known-length stream, so nothing reads its size before then; the size the call declares
     * is the placeholders' ({@link Declare}), at least the signed request's.
     */
    private record Sending<Q extends Message>(SendAuth auth, IdentityState.Call call,
            MethodDescriptor.Marshaller<Q> plain) implements MethodDescriptor.Marshaller<Q> {
        @Override
        public InputStream stream(Q value) {
            return new InputStream() {
                private ByteArrayInputStream signed;

                private ByteArrayInputStream signed() {
                    if (signed == null) {
                        call.connect();
                        signed = new ByteArrayInputStream((auth == null ? value : auth.sign(value)).toByteArray());
                    }
                    return signed;
                }

                @Override
                public int read() {
                    return signed().read();
                }

                @Override
                public int read(byte[] b, int off, int len) {
                    return signed().read(b, off, len);
                }
            };
        }

        @Override
        public Q parse(InputStream in) {
            return plain.parse(in);
        }
    }

    /** Declares each request's size and carries its request id: metadata the server reads before the body. */
    private static final class Declare implements ClientInterceptor {
        @Override
        public <Q, R> ClientCall<Q, R> interceptCall(MethodDescriptor<Q, R> method, CallOptions options, Channel next) {
            return new ForwardingClientCall.SimpleForwardingClientCall<>(next.newCall(method, options)) {
                @Override
                public void start(Listener<R> listener, Metadata h) {
                    String rid = options.getOption(REQUEST_ID_OPTION);
                    if (rid != null) {
                        h.put(REQUEST_ID, rid);
                    }
                    Integer n = options.getOption(REQUEST_SIZE_OPTION);
                    if (n != null) {
                        h.put(REQUEST_BYTES, Integer.toString(Math.max(1, n)));
                    }
                    super.start(listener, h);
                }
            };
        }
    }
}
