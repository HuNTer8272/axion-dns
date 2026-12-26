package axion.server;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Listens on UDP and TCP on the same port. Every query runs on its own virtual thread (Java 21),
 * so a slow recursive lookup never holds up other clients and there is no thread pool to size.
 */
public final class DnsServer implements Closeable {
    private static final Logger LOG = Logger.getLogger(DnsServer.class.getName());
    private static final int TCP_IDLE_TIMEOUT_MILLIS = 10_000;
    private static final int MAX_TCP_CONNECTIONS = 512;

    private final QueryHandler handler;
    private final RateLimiter limiter;
    private final Stats stats;
    private final ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
    private final Semaphore tcpSlots = new Semaphore(MAX_TCP_CONNECTIONS);

    private DatagramSocket udp;
    private ServerSocket tcp;
    private volatile boolean running;

    public DnsServer(QueryHandler handler, RateLimiter limiter, Stats stats) {
        this.handler = handler;
        this.limiter = limiter;
        this.stats = stats;
    }

    /** Binds both sockets and starts serving. Port 0 picks a port free for both; see {@link #port()}. */
    public void start(InetAddress bind, int port) throws IOException {
        if (port != 0) {
            bindBoth(bind, port);
        } else {
            // Let TCP choose, then claim the same number for UDP; retry if UDP already has it.
            IOException last = null;
            for (int attempt = 0; attempt < 20 && tcp == null; attempt++) {
                try {
                    bindBoth(bind, 0);
                } catch (IOException e) {
                    last = e;
                }
            }
            if (tcp == null) throw last;
        }
        running = true;
        Thread.ofPlatform().name("dns-udp").start(this::serveUdp);
        Thread.ofPlatform().name("dns-tcp").start(this::serveTcp);
    }

    private void bindBoth(InetAddress bind, int port) throws IOException {
        ServerSocket t = new ServerSocket();
        try {
            t.bind(new InetSocketAddress(bind, port));
        } catch (IOException e) {
            t.close();
            throw bindError("TCP", bind, port, e);
        }
        try {
            udp = new DatagramSocket(new InetSocketAddress(bind, t.getLocalPort()));
        } catch (IOException e) {
            t.close();
            throw bindError("UDP", bind, t.getLocalPort(), e);
        }
        tcp = t;
    }

    private static IOException bindError(String protocol, InetAddress bind, int port, IOException cause) {
        return new IOException("cannot listen on " + protocol + " " + bind.getHostAddress() + ":" + port
                + " (" + cause.getMessage() + ")", cause);
    }

    public int port() {
        return udp.getLocalPort();
    }

    public InetSocketAddress address() {
        return new InetSocketAddress(udp.getLocalAddress(), udp.getLocalPort());
    }

    public Stats stats() {
        return stats;
    }

    private void serveUdp() {
        byte[] buf = new byte[65_535];
        while (running) {
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            try {
                udp.receive(packet);
            } catch (IOException e) {
                if (udp.isClosed()) return;
                LOG.log(Level.FINE, "UDP receive failed", e); // e.g. ICMP port unreachable on Windows
                continue;
            }
            byte[] request = Arrays.copyOf(packet.getData(), packet.getLength());
            InetSocketAddress client = (InetSocketAddress) packet.getSocketAddress();
            if (!limiter.tryAcquire(client.getAddress())) {
                stats.rateLimited();
                continue;
            }
            workers.execute(() -> {
                byte[] response = handler.handle(request, client.getAddress(), true);
                if (response == null) return;
                try {
                    udp.send(new DatagramPacket(response, response.length, client));
                } catch (IOException e) {
                    LOG.log(Level.FINE, "UDP send to " + client + " failed", e);
                }
            });
        }
    }

    private void serveTcp() {
        while (running) {
            Socket socket;
            try {
                socket = tcp.accept();
            } catch (IOException e) {
                if (tcp.isClosed()) return;
                LOG.log(Level.FINE, "TCP accept failed", e);
                continue;
            }
            if (!tcpSlots.tryAcquire()) {
                closeQuietly(socket);
                continue;
            }
            workers.execute(() -> {
                try {
                    serveConnection(socket);
                } finally {
                    tcpSlots.release();
                }
            });
        }
    }

    /** DNS over TCP: each message has a two-byte length prefix, and a connection may carry several (RFC 7766). */
    private void serveConnection(Socket socket) {
        try (socket) {
            socket.setSoTimeout(TCP_IDLE_TIMEOUT_MILLIS);
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            InetAddress client = socket.getInetAddress();
            while (running) {
                int length;
                try {
                    length = in.readUnsignedShort();
                } catch (EOFException | SocketTimeoutException e) {
                    return; // client finished or went idle
                }
                byte[] request = in.readNBytes(length);
                if (request.length < length) return;
                byte[] response = handler.handle(request, client, false);
                if (response == null) return;
                out.writeShort(response.length);
                out.write(response);
                out.flush();
            }
        } catch (IOException e) {
            LOG.log(Level.FINE, "TCP connection failed", e);
        }
    }

    @Override
    public void close() {
        running = false;
        if (udp != null) udp.close();
        if (tcp != null) closeQuietly(tcp);
        workers.shutdown();
        try {
            if (!workers.awaitTermination(2, TimeUnit.SECONDS)) workers.shutdownNow();
        } catch (InterruptedException e) {
            workers.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private static void closeQuietly(Closeable c) {
        try {
            c.close();
        } catch (IOException ignored) {
            // nothing useful to do
        }
    }
}
