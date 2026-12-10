package io.github.nnicora.cipheron.internal.client;

import io.github.nnicora.cipheron.ClosedException;

import java.util.Arrays;

/**
 * A client's own copy of its Ed25519 request key — the 32-byte seed — which closing the client wipes (deep revision
 * 2026-12-10, CL-10; Go's {@code Client.Close} zeroizes its copy the same way). It signs with Bouncy Castle's
 * RFC 8032 Ed25519 straight from the seed, so no key object of the JDK's holds another copy the client cannot wipe.
 */
public final class RequestKey {
    /** The length of an Ed25519 seed. */
    public static final int SEED_LEN = 32;

    private final byte[] seed;
    private boolean wiped; // guarded by this

    /** A copy of {@code seed}: the caller wipes its own. */
    public RequestKey(byte[] seed) {
        if (seed.length != SEED_LEN) {
            throw new IllegalArgumentException("an Ed25519 private key's seed is 32 bytes");
        }
        this.seed = seed.clone();
    }

    /** The Ed25519 signature of {@code message}; refused once the key is wiped (the client is closed). */
    synchronized byte[] sign(byte[] message) {
        if (wiped) {
            throw new ClosedException("cipheron: the client is closed");
        }
        byte[] sig = new byte[org.bouncycastle.math.ec.rfc8032.Ed25519.SIGNATURE_SIZE];
        org.bouncycastle.math.ec.rfc8032.Ed25519.sign(seed, 0, message, 0, message.length, sig, 0);
        return sig;
    }

    /** Overwrites the seed with zeros; nothing is signed with it again. */
    synchronized void wipe() {
        Arrays.fill(seed, (byte) 0);
        wiped = true;
    }

    /** Whether the seed is wiped: every byte zero. */
    synchronized boolean wiped() {
        for (byte b : seed) {
            if (b != 0) {
                return false;
            }
        }
        return wiped;
    }
}
