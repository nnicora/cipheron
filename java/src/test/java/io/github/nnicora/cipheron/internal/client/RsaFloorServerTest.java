package io.github.nnicora.cipheron.internal.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.nnicora.cipheron.FakeServer;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateException;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The RSA floor where the public API does not reach it. A CA file holding an RSA-1024 root is refused at load ({@code
 * RsaFloorTest}), so the server check is given such roots here directly, as Go's tests give a configuration ({@code
 * WithTLS}) the load never saw: the chain the harness's {@code root1024} listener presents is refused naming the
 * root; the {@code cross} chain, whose intermediate an RSA-1024 root and an RSA-2048 root both signed, is accepted
 * through the path that passes (one passing chain is enough). And the client's own files: a renewal to an RSA-1024
 * chain is refused, the last good pair stays in use ({@code tlsfiles.go}).
 */
@Tag("fake")
class RsaFloorServerTest {
    private static FakeServer fake;

    @BeforeAll
    static void start() throws Exception {
        fake = FakeServer.start("ledger", "-rsa");
    }

    @AfterAll
    static void stop() throws Exception {
        if (fake != null) {
            fake.close();
        }
    }

    private static X509Certificate[] presented(String chain) throws Exception {
        return Pem.certificates(Files.readAllBytes(Path.of(fake.rsa(chain, "chainFile"))))
                .toArray(new X509Certificate[0]);
    }

    private static Tls.ServerTrust trust(String chain, String spiffeId) throws Exception {
        return new Tls.ServerTrust(Pem.certificates(Files.readAllBytes(Path.of(fake.rsa(chain, "caFile")))), spiffeId,
                new IdentityState());
    }

    @Test
    void anRsa1024RootIsRefusedByName() throws Exception {
        for (String spiffe : new String[] {fake.serverId(), null}) {
            CertificateException e = assertThrows(CertificateException.class,
                    () -> trust("root1024", spiffe).checkServerTrusted(presented("root1024"), "ECDHE_RSA"));
            assertTrue(e.getMessage().equals("TLS handshake refused (rsa_modulus_too_small): cipheron: the server's "
                    + "certificate chain: the root \"CN=rsa-1024 root\": RSA below 2048 bits is refused: NIST SP 800-131A "
                    + "disallows an RSA modulus under 2048 bits (less than 112 bits of security strength): this key "
                    + "has 1024 bits, the minimum is 2048"), e.getMessage());
        }
    }

    @Test
    void anRsa2048ChainPassesTheSameCheck() throws Exception {
        for (String spiffe : new String[] {fake.serverId(), null}) {
            trust("ok", spiffe).checkServerTrusted(presented("ok"), "ECDHE_RSA");
        }
    }

    @Test
    void aCrossSignedChainIsAcceptedThroughThePathThatPasses() throws Exception {
        List<X509Certificate> cas = Pem.certificates(Files.readAllBytes(Path.of(fake.rsa("cross", "caFile"))));
        // The CA file names the RSA-1024 root first: the first chain the check finds runs through it and fails, so
        // only the second chain, through the RSA-2048 root, lets the server pass.
        assertEquals("CN=rsa-1024 root", cas.get(0).getSubjectX500Principal().getName());
        List<X509Certificate> first = RsaFloor.verified(presented("cross"), Set.of(new TrustAnchor(cas.get(0), null)),
                false);
        assertNotNull(first, "the cross chain verifies through the RSA-1024 root");
        String r = RsaFloor.chainRefusal(first, true);
        assertTrue(r != null && r.startsWith("the root \"CN=rsa-1024 root\""), "the first chain: " + r);
        for (String spiffe : new String[] {fake.serverId(), null}) {
            trust("cross", spiffe).checkServerTrusted(presented("cross"), "ECDHE_RSA");
        }
    }

    @Test
    void aRenewalToAnRsa1024ChainKeepsTheLastGoodPair(@TempDir Path dir) throws Exception {
        Path cert = dir.resolve("client.pem");
        Path key = dir.resolve("client.key");
        Files.copy(Path.of(fake.rsa("client", "certFile")), cert);
        Files.copy(Path.of(fake.rsa("client", "keyFile")), key);
        Tls.FileKeyManager keys = new Tls.FileKeyManager(cert, key);
        for (String renewal : new String[] {"clientLeaf1024", "clientIntermediate1024"}) {
            Files.copy(Path.of(fake.rsa(renewal, "certFile")), cert, StandardCopyOption.REPLACE_EXISTING);
            Files.copy(Path.of(fake.rsa(renewal, "keyFile")), key, StandardCopyOption.REPLACE_EXISTING);
            GeneralSecurityException e = assertThrows(GeneralSecurityException.class,
                    () -> new Tls.FileKeyManager(cert, key), renewal);
            assertTrue(e.getMessage().startsWith("cipheron client certificate " + cert + ": cipheron: the client "
                    + "certificate's "), e.getMessage());
            keys.chooseEngineClientAlias(new String[] {"RSA"}, null, null);
            assertEquals("CN=rsa-2048 client", keys.getCertificateChain("cipheron")[0].getSubjectX500Principal()
                    .getName(), renewal + ": the last good pair stays");
        }
    }
}
