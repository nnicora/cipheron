package io.github.nnicora.cipheron.internal.client;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.UnixDomainSocketAddress;

import org.junit.jupiter.api.Test;

/**
 * A connection's identity state over the addresses it attempts ({@code internal/client/trust_test.go},
 * {@code TestIdentityStateAnAddressNothingListensOn}; deep revision 2026-12-10, CL-2): an address no server was reached
 * on neither refuses the connection nor clears another's refusal; one a server that checked was reached on does.
 */
class IdentityStateTest {
    @Test
    void anAddressNothingListensOnNeitherRefusesNorClears() {
        SocketAddress v6 = new InetSocketAddress("::1", 7000);
        SocketAddress v4 = new InetSocketAddress("127.0.0.1", 7000);
        Throwable refusal = new IllegalStateException("certificate signed by an unknown authority");
        IdentityState s = new IdentityState();
        s.unreachable(v6);
        assertNull(s.refused(), "nothing listening is an identity refusal");
        s.attempt(v4, refusal);
        assertSame(refusal, s.refused(), "an impostor beside an address nothing listens on");
        IdentityState.Call c = s.begin();
        assertTrue(c.refused(), "a call waits for a connection whose only server was refused");
        assertSame(refusal, c.refusal());
        c.done();
        s.unreachable(v4); // the impostor went away
        assertNull(s.refused(), "a refusal outlived the server it refused");
        s.attempt(v4, refusal);
        s.attempt(v6, null); // a server that checked
        assertNull(s.refused(), "one address refused while another serves");
        IdentityState sock = new IdentityState();
        sock.unreachable(UnixDomainSocketAddress.of("/run/cipheron.sock"));
        assertNull(sock.refused());
    }
}
