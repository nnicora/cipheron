package io.github.nnicora.cipheron;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/**
 * A byte relay in front of the fake, for the tests of what a client does across its connections: on a unix socket
 * (taken down — its socket gone, its connections closed — and brought up again at the same path: cipheron down) or on
 * TCP at 127.0.0.1 (each accepted connection relayed to the address {@code target} names for its number, counted from
 * 1: one replica of a pool an impostor).
 */
final class Relay implements AutoCloseable {
    private final SocketAddress listen;
    private final IntFunction<SocketAddress> target;
    private ServerSocketChannel server;
    private final List<SocketChannel> open = new ArrayList<>();
    private int accepted;

    private Relay(SocketAddress listen, IntFunction<SocketAddress> target) {
        this.listen = listen;
        this.target = target;
    }

    /** A relay on the unix socket {@code path} to the unix socket {@code to}; down until {@link #up}. */
    static Relay unix(Path path, Path to) {
        return new Relay(UnixDomainSocketAddress.of(path), n -> UnixDomainSocketAddress.of(to));
    }

    /** A relay on 127.0.0.1 (a free port) to {@code target}'s address for each connection, up. */
    static Relay tcp(IntFunction<SocketAddress> target) throws IOException {
        Relay r = new Relay(new InetSocketAddress("127.0.0.1", 0), target);
        r.up();
        return r;
    }

    /** {@code host:port} as an address. */
    static SocketAddress at(String hostPort) {
        int i = hostPort.lastIndexOf(':');
        return new InetSocketAddress(hostPort.substring(0, i), Integer.parseInt(hostPort.substring(i + 1)));
    }

    /** The relay's TCP port. */
    synchronized int port() throws IOException {
        return ((InetSocketAddress) server.getLocalAddress()).getPort();
    }

    synchronized void up() throws IOException {
        boolean unix = listen instanceof UnixDomainSocketAddress;
        ServerSocketChannel s = unix ? ServerSocketChannel.open(StandardProtocolFamily.UNIX) : ServerSocketChannel.open();
        s.bind(listen);
        server = s;
        Thread t = new Thread(() -> {
            try {
                for (;;) {
                    SocketChannel in = s.accept();
                    SocketChannel out;
                    synchronized (this) {
                        out = SocketChannel.open(target.apply(++accepted));
                        open.add(in);
                        open.add(out);
                    }
                    pipe(in, out);
                    pipe(out, in);
                }
            } catch (IOException e) {
                // The relay went down.
            }
        });
        t.setDaemon(true);
        t.start();
    }

    synchronized void down() throws IOException {
        if (server != null) {
            server.close();
            server = null;
        }
        if (listen instanceof UnixDomainSocketAddress u) {
            Files.deleteIfExists(u.getPath());
        }
        for (SocketChannel c : open) {
            c.close();
        }
        open.clear();
    }

    private static void pipe(SocketChannel from, SocketChannel to) {
        Thread t = new Thread(() -> {
            ByteBuffer b = ByteBuffer.allocate(64 << 10);
            try {
                while (from.read(b) >= 0) {
                    b.flip();
                    while (b.hasRemaining()) {
                        to.write(b);
                    }
                    b.clear();
                }
            } catch (IOException e) {
                // Either end closed.
            } finally {
                try {
                    from.close();
                    to.close();
                } catch (IOException e) {
                    // Closing.
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    @Override
    public void close() throws IOException {
        down();
    }
}
