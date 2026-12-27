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
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import axion.protocol.Message;
import axion.protocol.ResourceRecord;

/**
 * Listens on UDP and TCP on the same port, and optionally on DNS over TLS and DNS over HTTPS. Every query runs on its own virtual thread (Java 21),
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

    private static final String DOH_PATH = "/dns-query";
    private static final String DOH_MEDIA_TYPE = "application/dns-message";

    private DatagramSocket udp;
    private SSLServerSocket tls;
    private HttpsServer https;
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
            // Let one protocol choose a free port, then claim the same number for the other.
            // Alternate which goes first: the TCP and UDP ephemeral ranges fill up differently.
            IOException last = null;
            for (int attempt = 0; attempt < 40 && tcp == null; attempt++) {
                try {
                    if (attempt % 2 == 0) {
                        bindBoth(bind, 0);
                    } else {
                        bindUdpFirst(bind);
                    }
                } catch (IOException e) {
                    last = e;
                }
            }
            if (tcp == null) throw last;
        }
        running = true;
        Thread.ofPlatform().name("dns-udp").start(this::serveUdp);
        ServerSocket tcpListener = tcp;
        Thread.ofPlatform().name("dns-tcp").start(() -> acceptLoop(tcpListener, QueryHandler.Protocol.TCP));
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

    private void bindUdpFirst(InetAddress bind) throws IOException {
        DatagramSocket u;
        try {
            u = new DatagramSocket(new InetSocketAddress(bind, 0));
        } catch (IOException e) {
            throw bindError("UDP", bind, 0, e);
        }
        ServerSocket t = new ServerSocket();
        try {
            t.bind(new InetSocketAddress(bind, u.getLocalPort()));
        } catch (IOException e) {
            t.close();
            u.close();
            throw bindError("TCP", bind, u.getLocalPort(), e);
        }
        udp = u;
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

    /** Adds DNS over TLS (RFC 7858), usually on port 853. */
    public void startTls(SSLContext context, InetAddress bind, int port) throws IOException {
        SSLServerSocket socket = (SSLServerSocket) context.getServerSocketFactory().createServerSocket();
        socket.setReuseAddress(true);
        socket.bind(new InetSocketAddress(bind, port));
        tls = socket;
        Thread.ofPlatform().name("dns-tls").start(() -> acceptLoop(socket, QueryHandler.Protocol.TLS));
    }

    /** Adds DNS over HTTPS (RFC 8484) at {@code /dns-query}, usually on port 443. */
    public void startHttps(SSLContext context, InetAddress bind, int port) throws IOException {
        HttpsServer server = HttpsServer.create(new InetSocketAddress(bind, port), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext(DOH_PATH, this::serveDoh);
        server.setExecutor(workers);
        server.start();
        https = server;
    }

    public int tlsPort() {
        return tls == null ? -1 : tls.getLocalPort();
    }

    public int httpsPort() {
        return https == null ? -1 : https.getAddress().getPort();
    }

    private void acceptLoop(ServerSocket listener, QueryHandler.Protocol protocol) {
        while (running) {
            Socket socket;
            try {
                socket = listener.accept();
            } catch (IOException e) {
                if (listener.isClosed()) return;
                LOG.log(Level.FINE, protocol + " accept failed", e);
                continue;
            }
            if (!tcpSlots.tryAcquire()) {
                closeQuietly(socket);
                continue;
            }
            workers.execute(() -> {
                try {
                    serveConnection(socket, protocol);
                } finally {
                    tcpSlots.release();
                }
            });
        }
    }

    /**
     * DNS over TCP or TLS: each message has a two-byte length prefix, and a connection may carry
     * several (RFC 7766). A zone transfer answers one query with many messages.
     */
    private void serveConnection(Socket socket, QueryHandler.Protocol protocol) {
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
                List<byte[]> responses = handler.handleStream(request, client, protocol);
                if (responses.isEmpty()) return;
                for (byte[] response : responses) {
                    out.writeShort(response.length);
                    out.write(response);
                }
                out.flush();
            }
        } catch (IOException e) {
            LOG.log(Level.FINE, protocol + " connection failed", e);
        }
    }

    /** DoH: GET with {@code ?dns=<base64url>} or POST with an {@code application/dns-message} body. */
    private void serveDoh(HttpExchange exchange) throws IOException {
        try {
            InetAddress client = exchange.getRemoteAddress().getAddress();
            if (!limiter.tryAcquire(client)) {
                stats.rateLimited();
                reply(exchange, 429, null);
                return;
            }
            byte[] request;
            switch (exchange.getRequestMethod()) {
                case "GET" -> {
                    String dns = queryParameter(exchange.getRequestURI().getRawQuery(), "dns");
                    if (dns == null) {
                        reply(exchange, 400, null);
                        return;
                    }
                    try {
                        request = Base64.getUrlDecoder().decode(dns);
                    } catch (IllegalArgumentException e) {
                        reply(exchange, 400, null);
                        return;
                    }
                }
                case "POST" -> {
                    String type = exchange.getRequestHeaders().getFirst("Content-Type");
                    if (type == null || !type.startsWith(DOH_MEDIA_TYPE)) {
                        reply(exchange, 415, null);
                        return;
                    }
                    request = exchange.getRequestBody().readNBytes(65_536);
                }
                default -> {
                    exchange.getResponseHeaders().set("Allow", "GET, POST");
                    reply(exchange, 405, null);
                    return;
                }
            }
            byte[] response = handler.handle(request, client, QueryHandler.Protocol.HTTPS);
            if (response == null) {
                reply(exchange, 400, null);
                return;
            }
            exchange.getResponseHeaders().set("Content-Type", DOH_MEDIA_TYPE);
            exchange.getResponseHeaders().set("Cache-Control", "max-age=" + minTtl(response));
            reply(exchange, 200, response);
        } finally {
            exchange.close();
        }
    }

    private static void reply(HttpExchange exchange, int status, byte[] body) throws IOException {
        exchange.sendResponseHeaders(status, body == null ? -1 : body.length);
        if (body != null) exchange.getResponseBody().write(body);
    }

    private static String queryParameter(String rawQuery, String name) {
        if (rawQuery == null) return null;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(name)) return pair.substring(eq + 1);
        }
        return null;
    }

    /** RFC 8484 §5.1: HTTP caches may keep the answer no longer than its smallest TTL. */
    private static long minTtl(byte[] response) {
        Message m = Message.parse(response);
        return m.answers().stream().mapToLong(ResourceRecord::ttl).min()
                .orElse(m.authority().stream().mapToLong(ResourceRecord::ttl).min().orElse(0));
    }

    @Override
    public void close() {
        running = false;
        if (udp != null) udp.close();
        if (tcp != null) closeQuietly(tcp);
        if (tls != null) closeQuietly(tls);
        if (https != null) https.stop(0);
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
