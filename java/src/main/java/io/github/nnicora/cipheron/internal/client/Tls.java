package io.github.nnicora.cipheron.internal.client;

import java.net.Socket;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * The network path's mutual TLS: TLS 1.3 with the post-quantum hybrid X25519MLKEM768 only ({@link TlsPolicy}), this
 * client's certificate, and the server checked against the configured
 * CAs only — never the system's roots — by its host name, or by its SPIFFE id (exactly one URI SAN, equal to it).
 * A server that does not check is an identity failure: the waiting calls fail at once
 * ({@code internal/client/options.go}, {@code tlsfiles.go}).
 */
final class Tls {
    /** The most bytes a certificate chain or CA bundle file holds ({@code tlsfiles.go}: maxPEMFileBytes). */
    static final int MAX_PEM_FILE_BYTES = 1 << 20;
    /** The most bytes a private key file holds ({@code tlsfiles.go}: maxPrivateKeyFileBytes). */
    static final int MAX_PRIVATE_KEY_FILE_BYTES = 64 << 10;

    private Tls() {}

    /**
     * The CA bundle the server's certificate must verify against, read once through the checked reader as Go's
     * {@code TLSFromFiles} reads it: a public file ({@link PinsDir.SafeFiles#readPublic}). Whoever could replace it
     * could add a CA of their own and stand in for cipheron.
     */
    static List<X509Certificate> caFile(Path caFile) throws java.io.IOException, GeneralSecurityException {
        return Pem.certificates(PinsDir.SafeFiles.readPublic(caFile, "cipheron CA file", MAX_PEM_FILE_BYTES));
    }

    /**
     * The client's certificate and key, from PEM files re-read on every handshake (a rotated pair is picked up), each
     * read through the checked reader as Go's {@code keyPairFiles} reads it: the chain a public file, the key a private
     * one (owned by root or this user, readable by no one else: 0400, 0440, 0600, 0640), its bytes wiped once parsed.
     */
    static final class FileKeyManager extends X509ExtendedKeyManager {
        private static final String ALIAS = "cipheron";
        private final Path certFile;
        private final Path keyFile;
        private final Object mu = new Object();
        private X509Certificate[] chain;
        private PrivateKey key;

        FileKeyManager(Path certFile, Path keyFile) throws GeneralSecurityException {
            this.certFile = certFile;
            this.keyFile = keyFile;
            load();
        }

        private void load() throws GeneralSecurityException {
            try {
                List<X509Certificate> c = Pem.certificates(PinsDir.SafeFiles.readPublic(certFile,
                        "cipheron client certificate", MAX_PEM_FILE_BYTES));
                RsaFloor.checkOwn(certFile, c);
                byte[] pem = PinsDir.SafeFiles.readPrivate(keyFile, "cipheron client private key",
                        MAX_PRIVATE_KEY_FILE_BYTES);
                PrivateKey k;
                try {
                    k = Pem.privateKey(pem);
                } finally {
                    java.util.Arrays.fill(pem, (byte) 0);
                }
                synchronized (mu) {
                    chain = c.toArray(new X509Certificate[0]);
                    key = k;
                }
            } catch (java.io.IOException e) {
                throw new GeneralSecurityException(e.getMessage(), e);
            }
        }

        private void reload() {
            try {
                load();
            } catch (GeneralSecurityException e) {
                // A pair caught mid-rotation: the last good pair stays in use.
            }
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
            reload();
            return ALIAS;
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            reload();
            return ALIAS;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            synchronized (mu) {
                return chain.clone();
            }
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            synchronized (mu) {
                return key;
            }
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return new String[] {ALIAS};
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return new String[0];
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return null;
        }
    }

    /**
     * The server check: PKIX against the configured CAs only, then the host name (gRPC asks the engine for HTTPS
     * endpoint identification) or the SPIFFE id, then the RSA floor of the chain it verified ({@link RsaFloor}). A
     * failure is an identity refusal ({@link Refused}); every outcome goes to the check's reporter
     * ({@link #reporting}: a gRPC connection's {@link AttemptWatch}), none by default (the JSON API reads the refusal
     * from the call's own failure).
     */
    static final class ServerTrust extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager pkix;
        private final String spiffeId;
        private final java.util.function.Consumer<Throwable> report;
        private final Set<TrustAnchor> anchors; // the CA file's order

        ServerTrust(Collection<X509Certificate> cas, String spiffeId) throws GeneralSecurityException {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            try {
                ks.load(null, null);
            } catch (java.io.IOException e) {
                throw new GeneralSecurityException(e);
            }
            anchors = new LinkedHashSet<>();
            int i = 0;
            for (X509Certificate ca : cas) {
                ks.setCertificateEntry("ca" + i++, ca);
                anchors.add(new TrustAnchor(ca, null));
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
            tmf.init(ks);
            X509ExtendedTrustManager found = null;
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509ExtendedTrustManager x) {
                    found = x;
                }
            }
            if (found == null) {
                throw new GeneralSecurityException("no X.509 trust manager");
            }
            this.pkix = found;
            this.spiffeId = spiffeId;
            this.report = r -> { };
        }

        private ServerTrust(ServerTrust base, java.util.function.Consumer<Throwable> report) {
            this.pkix = base.pkix;
            this.spiffeId = base.spiffeId;
            this.anchors = base.anchors;
            this.report = report;
        }

        /** The same check, reporting every outcome to {@code report}: the refusal, or null when the server checked. */
        ServerTrust reporting(java.util.function.Consumer<Throwable> report) {
            return new ServerTrust(this, report);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            try {
                if (spiffeId == null) {
                    pkix.checkServerTrusted(chain, authType, engine);
                } else {
                    pkix.checkServerTrusted(chain, authType);
                    checkSpiffe(chain[0]);
                }
                RsaFloor.checkServer(chain, anchors);
            } catch (CertificateException e) {
                Refused r = new Refused(e);
                report.accept(r);
                throw r;
            }
            report.accept(null);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            checkServerTrusted(chain, authType, (SSLEngine) null);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            checkServerTrusted(chain, authType, (SSLEngine) null);
        }

        private void checkSpiffe(X509Certificate leaf) throws CertificateException {
            List<String> uris = new ArrayList<>();
            try {
                Collection<List<?>> sans = leaf.getSubjectAlternativeNames();
                if (sans != null) {
                    for (List<?> san : sans) {
                        if (Integer.valueOf(6).equals(san.get(0))) {
                            uris.add(String.valueOf(san.get(1)));
                        }
                    }
                }
            } catch (CertificateParsingException e) {
                throw new CertificateException("cipheron: the server certificate's names cannot be read", e);
            }
            if (uris.size() != 1 || !uris.get(0).equals(spiffeId)) {
                throw new CertificateException("cipheron: the server certificate names " + uris
                        + ", not exactly the SPIFFE id " + spiffeId);
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            throw new CertificateException("cipheron: a client checks no client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            throw new CertificateException("cipheron: a client checks no client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("cipheron: a client checks no client");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return pkix.getAcceptedIssuers();
        }
    }

    /** The server check's refusal: the server is not the profile's cipheron (an identity refusal). */
    static final class Refused extends CertificateException {
        private static final long serialVersionUID = 1L;

        Refused(CertificateException cause) {
            super(cause.getMessage(), cause);
        }

        /** The refusal in {@code t}'s cause chain, or null. */
        static Refused find(Throwable t) {
            for (int i = 0; t != null && i < 16; t = t.getCause(), i++) {
                if (t instanceof Refused r) {
                    return r;
                }
            }
            return null;
        }
    }
}
