package io.github.nnicora.cipheron.internal.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.nnicora.cipheron.ClosedException;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.NamedParameterSpec;
import java.time.Duration;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * The client's copy of its request key (deep revision 2026-12-10, CL-10): it signs as the JDK's Ed25519 does, and
 * closing the client wipes it.
 */
class RequestKeyTest {
    private static final byte[] SEED = new byte[RequestKey.SEED_LEN];

    static {
        for (int i = 0; i < SEED.length; i++) {
            SEED[i] = (byte) (i * 7 + 1);
        }
    }

    @Test
    void itSignsAsTheJdkDoes() throws Exception {
        byte[] msg = "a request transcript".getBytes(StandardCharsets.UTF_8);
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(KeyFactory.getInstance("Ed25519")
                .generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED25519, SEED.clone())));
        s.update(msg);
        assertArrayEquals(s.sign(), new RequestKey(SEED).sign(msg));
    }

    @Test
    void closingTheClientWipesIt() {
        RequestKey k = new RequestKey(SEED);
        Plan plan = new Plan(Endpoint.parse("/run/cipheron.sock"), false, 1000L, null, null, null, null, k,
                new byte[32], Map.of(), Map.of(), Map.of(), Map.of(), false, null, Plan.DEFAULT_MAX_MESSAGE, 1,
                Plan.DEFAULT_KEYS_MAX_AGE, null, null, Duration.ofSeconds(1));
        Core core = new Core(plan, new Rpc[0]);
        assertFalse(k.wiped());
        core.close();
        assertTrue(k.wiped(), "the request key outlived the client");
        assertThrows(ClosedException.class, () -> k.sign(new byte[1]));
    }
}
