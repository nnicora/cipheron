package io.github.nnicora.cipheron.internal.client;

import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAKey;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;

/**
 * The RSA floor of the network path's TLS (NIST SP 800-131A: RSA below 2048 bits is refused;
 * {@code internal/client/rsafloor.go}). It reaches every certificate a connection relies on besides the client's own
 * key ({@link Pem#privateKey}):
 *
 * <ul>
 *   <li>the client's OWN certificate chain — its leaf and every intermediate it presents — at load and at every
 *       re-read of its files ({@link #checkOwn}): a renewal to one below the floor is refused, the last good pair
 *       stays;
 *   <li>the CA bundle of {@code tlsFiles}, at load ({@link #checkCas});
 *   <li>the SERVER's chain, at every handshake, after the server checked by host name or SPIFFE id ({@link
 *       #checkServer}): a server whose verified chain — its leaf, an intermediate or the root it verified through —
 *       holds an RSA key below 2048 bits is refused, as a server whose certificate does not check is (an
 *       identity failure). With several chains that verify, one that passes is enough.
 * </ul>
 *
 * <p>The wording is the Go client's, and Crypton's ({@code strength.CheckRSAModulus}), so a refusal reads the same
 * wherever it is met; the handshake's refusal carries the reason {@link #REASON} as the TLS policy's do.
 */
final class RsaFloor {
    private RsaFloor() {}

    /** A certificate of the server's chain (its leaf, an intermediate or its root) is RSA below 2048 bits. */
    static final String REASON = "rsa_modulus_too_small";

    /** The floor's own words, which every refusal of it carries. */
    static final String TOO_SMALL = "RSA below 2048 bits is refused: NIST SP 800-131A disallows an RSA modulus under "
            + "2048 bits (less than 112 bits of security strength)";

    /**
     * {@code c}'s refusal, naming it ({@code role} and subject), when its key is RSA below {@link
     * Pem#MIN_RSA_MODULUS_BITS}; null for any other key.
     */
    static String refusal(String role, X509Certificate c) {
        if (c == null || !(c.getPublicKey() instanceof RSAKey k) || k.getModulus() == null) {
            return null;
        }
        int bits = k.getModulus().bitLength();
        if (bits >= Pem.MIN_RSA_MODULUS_BITS) {
            return null;
        }
        return role + " \"" + c.getSubjectX500Principal().getName() + "\": " + TOO_SMALL + ": this key has " + bits
                + " bits, the minimum is " + Pem.MIN_RSA_MODULUS_BITS;
    }

    /**
     * Refuses the client's own chain (from {@code certFile}, leaf first) when its leaf or an intermediate it presents
     * is RSA below 2048 bits ({@code checkOwnCertificate}).
     */
    static void checkOwn(Path certFile, List<X509Certificate> chain) throws GeneralSecurityException {
        for (int i = 0; i < chain.size(); i++) {
            String role = i == 0 ? "cipheron: the client certificate's leaf"
                    : "cipheron: the client certificate's chain: intermediate " + i;
            String r = refusal(role, chain.get(i));
            if (r != null) {
                throw new GeneralSecurityException("cipheron client certificate " + certFile + ": " + r);
            }
        }
    }

    /** Refuses a CA bundle holding an RSA CA below 2048 bits: every chain through it would be refused. */
    static void checkCas(Collection<X509Certificate> cas) throws CertificateException {
        for (X509Certificate ca : cas) {
            String r = refusal("the CA", ca);
            if (r != null) {
                throw new CertificateException(r);
            }
        }
    }

    /**
     * Refuses a server whose chain holds an RSA key below 2048 bits. The chains {@code presented} verifies into
     * are looked at through each of {@code anchors} in turn, in the CA file's order: through an anchor, the chain the
     * JDK builds (leaf, intermediates, root) and, when that one fails and the anchor itself passes, a chain through
     * certificates that pass only — one passing chain is enough. A refusal names the first chain found, through the
     * first anchor that verifies it (the JDK's own choice among anchors is not stable); should no chain be built (the
     * trust manager verified one, so this is not expected), what the server presented is judged.
     */
    static void checkServer(X509Certificate[] presented, Collection<TrustAnchor> anchors) throws CertificateException {
        String first = null;
        for (TrustAnchor a : anchors) {
            Set<TrustAnchor> one = Set.of(a);
            List<X509Certificate> chain = verified(presented, one, false);
            if (chain == null) {
                continue;
            }
            String r = chainRefusal(chain, true);
            if (r == null) {
                return;
            }
            if (first == null) {
                first = r;
            }
            if (refusal("the root", a.getTrustedCert()) == null) {
                List<X509Certificate> other = verified(presented, one, true);
                if (other != null && chainRefusal(other, true) == null) {
                    return;
                }
            }
        }
        if (first == null) {
            first = chainRefusal(List.of(presented), false);
            if (first == null) {
                return;
            }
        }
        throw new CertificateException("TLS handshake refused (" + REASON + "): cipheron: the server's certificate "
                + "chain: " + first);
    }

    /** The refusal of the first RSA certificate below 2048 bits in {@code chain} (leaf first), or null. */
    static String chainRefusal(List<X509Certificate> chain, boolean anchored) {
        for (int i = 0; i < chain.size(); i++) {
            String role = i == 0 ? "the leaf" : anchored && i == chain.size() - 1 ? "the root" : "intermediate " + i;
            String r = refusal(role, chain.get(i));
            if (r != null) {
                return r;
            }
        }
        return null;
    }

    /**
     * The chain (leaf to root) {@code presented} verifies into against {@code anchors}, or null; {@code floored}: only
     * through certificates above the floor.
     */
    static List<X509Certificate> verified(X509Certificate[] presented, Set<TrustAnchor> anchors,
            boolean floored) {
        try {
            X509CertSelector target = new X509CertSelector();
            target.setCertificate(presented[0]);
            PKIXBuilderParameters p = new PKIXBuilderParameters(anchors, target);
            p.setRevocationEnabled(false);
            p.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(List.of(presented))));
            if (floored) {
                p.addCertPathChecker(new Floored());
            }
            PKIXCertPathBuilderResult r = (PKIXCertPathBuilderResult) CertPathBuilder.getInstance("PKIX").build(p);
            List<X509Certificate> chain = new ArrayList<>();
            for (Certificate c : r.getCertPath().getCertificates()) {
                chain.add((X509Certificate) c);
            }
            if (r.getTrustAnchor().getTrustedCert() != null) {
                chain.add(r.getTrustAnchor().getTrustedCert());
            }
            return chain.isEmpty() ? null : chain;
        } catch (java.security.GeneralSecurityException | RuntimeException e) {
            return null;
        }
    }

    /** A path checker refusing a certificate below the floor: the builder then looks for another path. */
    private static final class Floored extends PKIXCertPathChecker {
        @Override
        public void init(boolean forward) throws CertPathValidatorException {}

        @Override
        public boolean isForwardCheckingSupported() {
            return true;
        }

        @Override
        public Set<String> getSupportedExtensions() {
            return null;
        }

        @Override
        public void check(Certificate cert, Collection<String> unresolved) throws CertPathValidatorException {
            if (cert instanceof X509Certificate x && refusal("a certificate", x) != null) {
                throw new CertPathValidatorException(TOO_SMALL);
            }
        }
    }
}
