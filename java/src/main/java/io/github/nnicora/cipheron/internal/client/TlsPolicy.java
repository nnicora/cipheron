package io.github.nnicora.cipheron.internal.client;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;

import org.bouncycastle.jcajce.util.JcaJceHelper;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.BCSSLEngine;
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.NamedGroup;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsFatalAlertReceived;
import org.bouncycastle.tls.crypto.TlsDHConfig;
import org.bouncycastle.tls.crypto.TlsDHDomain;
import org.bouncycastle.tls.crypto.TlsECConfig;
import org.bouncycastle.tls.crypto.TlsECDomain;
import org.bouncycastle.tls.crypto.TlsKemConfig;
import org.bouncycastle.tls.crypto.TlsKemDomain;
import org.bouncycastle.tls.crypto.TlsSecret;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;

/**
 * The TLS policy of every network connection to cipheron ({@code internal/client/tlspolicy.go}): TLS 1.3 only, with
 * the post-quantum hybrid key exchange X25519MLKEM768 (ML-KEM-768, FIPS 203, combined with X25519) required.
 * cipheron's listener accepts nothing else, and a client that settled for less would protect its traffic with a key
 * exchange a recorded session could later be broken through ("harvest now, decrypt later").
 *
 * <p><b>The stack.</b> The JDK's JSSE offers no ML-KEM key exchange, so the network path runs on Bouncy Castle's JSSE
 * provider (bctls) over its JCA provider (bcprov), both taken as instances: neither is installed in the JVM's
 * provider list, which the application owns ({@code java.security}, {@code Security.insertProviderAt}), and nothing
 * else in the application sees them.
 *
 * <p><b>What holds it.</b> Every engine is held to TLS 1.3 alone and X25519MLKEM768 alone, offered alone — set again
 * after anything (gRPC, Netty, the JSON client) changes its parameters. After the handshake the connection is checked:
 * the version it negotiated, and that the key exchange it computed was that hybrid — the TLS crypto this context runs
 * on records, for the connection on whose behalf it ran, every key-exchange domain it made and every hybrid secret it
 * combined (BCJSSE exposes no negotiated group). A connection that negotiated anything else is refused by name; there
 * is no setting that lowers the policy and no fallback.
 *
 * <p><b>The refusals</b> carry the reasons of the Go SDK and of cipheron's listener: {@link #REASON_VERSION} (the
 * server offers no TLS 1.3, or the connection negotiated an older version) and {@link #REASON_KEY_EXCHANGE} (the
 * server offers no X25519MLKEM768, or the connection's key exchange was another). A server that speaks only TLS 1.2,
 * or only classical key exchanges, ends the handshake with an alert: the client names it by the alert, which is not
 * authenticated (anyone on the path could write it), so it is not a definitive refusal: a gRPC call waits for a
 * connection, as for a server that is not up, until its deadline, which then names the last refusal; a JSON call
 * fails UNAVAILABLE with it.
 */
final class TlsPolicy {
    /** The one TLS version a connection to cipheron speaks. */
    static final String PROTOCOL = "TLSv1.3";
    /** The one key exchange a connection to cipheron agrees on (IANA 0x11EC). */
    static final String GROUP = "X25519MLKEM768";
    /** The peer offered no TLS 1.3, or the connection negotiated an older version. */
    static final String REASON_VERSION = "tls_version_below_1_3";
    /** The peer offered no X25519MLKEM768 key exchange, or the connection's key exchange was another. */
    static final String REASON_KEY_EXCHANGE = "no_hybrid_key_exchange";

    /** The two halves of the hybrid: the key-exchange domains its key share is made of. */
    private static final Set<Integer> HYBRID_PARTS = Set.of(NamedGroup.x25519, NamedGroup.MLKEM768);

    /** The engine on whose behalf this thread runs Bouncy Castle's handshake now, or null. */
    private static final ThreadLocal<Engine> CURRENT = new ThreadLocal<>();

    /** The last refusal of this context's connections, until a connection holds the policy. */
    private final AtomicReference<Refusal> last = new AtomicReference<>();

    /** A refused handshake: its reason and what the connection offered or negotiated. */
    static final class Refusal extends SSLHandshakeException {
        private static final long serialVersionUID = 1L;
        private final String reason;

        Refusal(String reason, String what, Throwable cause) {
            super("TLS handshake refused (" + reason + "): " + what);
            this.reason = reason;
            if (cause != null) {
                initCause(cause);
            }
        }

        /** {@link #REASON_VERSION} or {@link #REASON_KEY_EXCHANGE}. */
        String reason() {
            return reason;
        }
    }

    /** The refusal in {@code t}'s causes, or null. */
    static Refusal find(Throwable t) {
        for (int depth = 0; t != null && depth < 32; depth++, t = t.getCause()) {
            if (t instanceof Refusal r) {
                return r;
            }
        }
        return null;
    }

    /** The last refusal of this context's connections, or null when none was refused since one held the policy. */
    Refusal last() {
        return last.get();
    }

    /**
     * A client context held to the policy, with this client's {@code keys} and its check of the server, {@code trust}.
     */
    SSLContext context(KeyManager keys, TrustManager trust) throws GeneralSecurityException {
        SSLContext real = SSLContext.getInstance(PROTOCOL, Providers.JSSE);
        real.init(new KeyManager[] {keys}, new TrustManager[] {trust}, null);
        return Engines.wrapping(real, Engine::new);
    }

    /** Bouncy Castle's providers, made once, as instances: never installed in the JVM's list. */
    private static final class Providers {
        static final Provider JCA = new BouncyCastleProvider();
        static final Provider JSSE = new BouncyCastleJsseProvider(false, new Crypto().setProvider(JCA));
    }

    /** The JSSE provider's TLS crypto: Bouncy Castle's, on bcprov, recording the key exchange of each connection. */
    private static final class Crypto extends JcaTlsCryptoProvider {
        @Override
        public JcaTlsCrypto create(SecureRandom keyRandom, SecureRandom nonceRandom) {
            return new Recording(getHelper(), getAltHelper(), keyRandom, nonceRandom);
        }
    }

    /** Records each key-exchange domain made, and each hybrid secret combined, for the connection running now. */
    private static final class Recording extends JcaTlsCrypto {
        Recording(JcaJceHelper helper, JcaJceHelper altHelper, SecureRandom keyRandom, SecureRandom nonceRandom) {
            super(helper, altHelper, keyRandom, nonceRandom);
        }

        @Override
        public TlsECDomain createECDomain(TlsECConfig config) {
            made(config.getNamedGroup());
            return super.createECDomain(config);
        }

        @Override
        public TlsKemDomain createKemDomain(TlsKemConfig config) {
            made(config.getNamedGroup());
            return super.createKemDomain(config);
        }

        @Override
        public TlsDHDomain createDHDomain(TlsDHConfig config) {
            made(config == null ? -1 : config.getNamedGroup());
            return super.createDHDomain(config);
        }

        @Override
        public TlsSecret createHybridSecret(TlsSecret s1, TlsSecret s2) {
            Engine e = CURRENT.get();
            if (e != null) {
                e.hybrid = true;
            }
            return super.createHybridSecret(s1, s2);
        }

        private static void made(int group) {
            Engine e = CURRENT.get();
            if (e != null && !HYBRID_PARTS.contains(group)) {
                synchronized (e.others) {
                    e.others.add(group < 0 ? "a finite-field group" : NamedGroup.getName(group));
                }
            }
        }
    }

    /**
     * Bouncy Castle's engine, held to the policy: TLS 1.3 and X25519MLKEM768 alone, set again after every change of
     * its parameters; its handshake run with this engine current (so the crypto records for it); checked when it
     * completes; its failures named when they are the policy's.
     */
    private final class Engine extends Engines.Forwarding {
        private final BCSSLEngine bc;
        private final Set<String> others = new TreeSet<>();
        private volatile boolean hybrid;
        private volatile boolean checked;

        Engine(SSLEngine e) {
            super(e);
            this.bc = (BCSSLEngine) e;
            hold();
        }

        /** TLS 1.3 alone, X25519MLKEM768 alone, whatever was asked before. */
        private void hold() {
            BCSSLParameters p = bc.getParameters();
            p.setProtocols(new String[] {PROTOCOL});
            p.setNamedGroups(new String[] {GROUP});
            bc.setParameters(p);
        }

        @Override
        public void setSSLParameters(SSLParameters params) {
            e.setSSLParameters(params);
            hold();
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
            e.setEnabledProtocols(protocols);
            hold();
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) throws SSLException {
            Engine prev = enter();
            try {
                return completed(e.wrap(srcs, offset, length, dst));
            } catch (SSLException x) {
                throw named(x);
            } finally {
                CURRENT.set(prev);
            }
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length)
                throws SSLException {
            Engine prev = enter();
            try {
                return completed(e.unwrap(src, dsts, offset, length));
            } catch (SSLException x) {
                throw named(x);
            } finally {
                CURRENT.set(prev);
            }
        }

        @Override
        public void beginHandshake() throws SSLException {
            Engine prev = enter();
            try {
                e.beginHandshake();
            } catch (SSLException x) {
                throw named(x);
            } finally {
                CURRENT.set(prev);
            }
        }

        @Override
        public Runnable getDelegatedTask() {
            Runnable task = e.getDelegatedTask();
            if (task == null) {
                return null;
            }
            return () -> {
                Engine prev = enter();
                try {
                    task.run();
                } finally {
                    CURRENT.set(prev);
                }
            };
        }

        private Engine enter() {
            Engine prev = CURRENT.get();
            CURRENT.set(this);
            return prev;
        }

        /**
         * {@code r}, once the handshake it completes holds the policy: the result that completes it (FINISHED), or
         * the first that finds it complete (NOT_HANDSHAKING on an established session), is checked once.
         */
        private SSLEngineResult completed(SSLEngineResult r) throws Refusal {
            SSLEngineResult.HandshakeStatus st = r.getHandshakeStatus();
            if (!checked && (st == SSLEngineResult.HandshakeStatus.FINISHED
                    || st == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING && established())) {
                checked = true;
                check();
            }
            return r;
        }

        private boolean established() {
            String p = e.getSession().getProtocol();
            return p != null && !p.isEmpty() && !"NONE".equals(p);
        }

        /** The completed handshake: TLS 1.3, and a key exchange that was X25519MLKEM768 and nothing else. */
        private void check() throws Refusal {
            String p = e.getSession().getProtocol();
            if (!PROTOCOL.equals(p)) {
                throw refused(REASON_VERSION, "the connection negotiated " + versionName(p) + "; cipheron is reached "
                        + "over TLS 1.3 only, with X25519MLKEM768", null);
            }
            String other;
            synchronized (others) {
                other = others.isEmpty() ? "" : String.join(", ", others);
            }
            if (!hybrid || !other.isEmpty()) {
                throw refused(REASON_KEY_EXCHANGE, "the connection's key exchange is "
                        + (other.isEmpty() ? "not X25519MLKEM768" : other) + "; cipheron is reached with the "
                        + "post-quantum hybrid X25519MLKEM768 only", null);
            }
            last.set(null);
        }

        /**
         * {@code x}, named when it ended the handshake for the policy's sake: the server answered (or the client
         * raised) protocol_version — it offers no TLS 1.3 — or answered handshake_failure or insufficient_security,
         * which a TLS 1.3 server with no key exchange in common with this client answers.
         */
        private SSLException named(SSLException x) {
            if (checked || find(x) != null) {
                return x;
            }
            short alert = -1;
            boolean received = false;
            Throwable t = x;
            for (int depth = 0; t != null && depth < 32; depth++, t = t.getCause()) {
                if (t instanceof TlsFatalAlertReceived r) {
                    alert = r.getAlertDescription();
                    received = true;
                    break;
                }
                if (t instanceof TlsFatalAlert f) {
                    alert = f.getAlertDescription();
                    break;
                }
            }
            if (alert == AlertDescription.protocol_version) {
                return refused(REASON_VERSION, "the server offers no TLS 1.3 (" + (received ? "it answered" : "the "
                        + "client raised") + " protocol_version); cipheron is reached over TLS 1.3 only, with "
                        + "X25519MLKEM768", x);
            }
            if (received && (alert == AlertDescription.handshake_failure
                    || alert == AlertDescription.insufficient_security)) {
                return refused(REASON_KEY_EXCHANGE, "the server offers no X25519MLKEM768 key exchange (it answered "
                        + AlertDescription.getName(alert) + "); cipheron is reached with the post-quantum hybrid "
                        + "X25519MLKEM768 only", x);
            }
            return x;
        }

        private Refusal refused(String reason, String what, Throwable cause) {
            Refusal r = new Refusal(reason, what, cause);
            last.set(r);
            return r;
        }
    }

    /** A JSSE protocol name as the Go SDK words a version: "TLS 1.2" for "TLSv1.2". */
    static String versionName(String protocol) {
        if (protocol == null || protocol.isEmpty() || "NONE".equals(protocol)) {
            return "no version";
        }
        return protocol.startsWith("TLSv") ? "TLS " + protocol.substring(4) : protocol;
    }
}
