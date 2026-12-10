package io.github.nnicora.cipheron.internal.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Base64;

import org.junit.jupiter.api.Test;

/**
 * The client key's floor: an RSA key below 2048 bits is refused by name, as Crypton refuses one everywhere
 * (strength.MinRSAModulusBits, 2048: NIST SP 800-131A); an RSA key at the floor, and EC keys, are read.
 */
class PemTest {
    private static byte[] pem(PrivateKey k) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(k.getEncoded());
        return ("-----BEGIN PRIVATE KEY-----\n" + b64 + "\n-----END PRIVATE KEY-----\n")
                .getBytes(StandardCharsets.US_ASCII);
    }

    private static PrivateKey rsa(int bits) throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(new RSAKeyGenParameterSpec(bits, RSAKeyGenParameterSpec.F4));
        return g.generateKeyPair().getPrivate();
    }

    @Test
    void anRsaKeyBelow2048BitsIsRefusedByName() throws Exception {
        for (int bits : new int[] {2040, 1024}) {
            GeneralSecurityException e = assertThrows(GeneralSecurityException.class,
                    () -> Pem.privateKey(pem(rsa(bits))));
            assertTrue(e.getMessage().contains("RSA below 2048 bits is refused: NIST SP 800-131A disallows an RSA "
                    + "modulus under 2048 bits (less than 112 bits of security strength)"), e.getMessage());
            assertTrue(e.getMessage().contains("this key has " + bits + " bits, the minimum is 2048"), e.getMessage());
        }
    }

    @Test
    void anRsaKeyAtTheFloorAndAnEcKeyAreRead() throws Exception {
        assertEquals("RSA", Pem.privateKey(pem(rsa(2048))).getAlgorithm());
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        assertEquals("EC", Pem.privateKey(pem(g.generateKeyPair().getPrivate())).getAlgorithm());
    }
}
