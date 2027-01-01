package axion.web;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import axion.server.ZoneReloader;

/**
 * The operator's HTTP endpoint: a live dashboard, Prometheus metrics, a JSON API, a health check,
 * and zone reloads. It listens on loopback unless told otherwise, because the query log shows
 * client addresses and names.
 *
 * <pre>
 *   GET  /             dashboard
 *   GET  /metrics      Prometheus text format
 *   GET  /api/stats    everything the dashboard shows, as JSON
 *   GET  /healthz      "ok", for container health checks and load balancers
 *   POST /api/reload   reload zone files now (loopback clients only)
 * </pre>
 */
public final class AdminServer implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(AdminServer.class.getName());
    private static final String WEB = "/axion/web/";
    private static final Map<String, String> ASSETS = Map.of(
            "/", "dashboard.html",
            "/dashboard.css", "dashboard.css",
            "/dashboard.js", "dashboard.js",
            "/favicon.svg", "favicon.svg");

    private final Metrics metrics;
    private final ZoneReloader reloader;
    private final ExecutorService workers = Executors.newVirtualThreadPerTaskExecutor();
    private HttpServer server;
    private boolean loopbackOnly;

    /** @param reloader null if no zones are served */
    public AdminServer(Metrics metrics, ZoneReloader reloader) {
        this.metrics = metrics;
        this.reloader = reloader;
    }

    public void start(InetAddress bind, int port) throws IOException {
        loopbackOnly = bind.isLoopbackAddress();
        server = HttpServer.create(new InetSocketAddress(bind, port), 0);
        server.createContext("/", this::route);
        server.setExecutor(workers);
        server.start();
    }

    public int port() {
        return server.getAddress().getPort();
    }

    private void route(HttpExchange ex) throws IOException {
        try (ex) {
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            if (loopbackOnly && !trustedHost(ex.getRequestHeaders().getFirst("Host"))) {
                send(ex, 403, "text/plain; charset=utf-8", "unexpected Host header\n");
                return;
            }
            if (path.equals("/api/reload")) {
                reload(ex, method);
                return;
            }
            if (!method.equals("GET") && !method.equals("HEAD")) {
                send(ex, 405, "text/plain; charset=utf-8", "method not allowed\n");
                return;
            }
            switch (path) {
                case "/metrics" -> send(ex, 200, "text/plain; version=0.0.4; charset=utf-8", metrics.prometheus());
                case "/api/stats" -> send(ex, 200, "application/json", metrics.json());
                case "/healthz" -> send(ex, 200, "text/plain; charset=utf-8", "ok\n");
                default -> asset(ex, path);
            }
        } catch (IOException | RuntimeException e) {
            LOG.log(Level.FINE, "admin request failed", e);
        }
    }

    /**
     * DNS rebinding defence: a web page can point its own hostname at 127.0.0.1 and then read
     * this server as if it were same-origin. On loopback only "localhost" or an IP literal is a
     * name a person would really use, so any other Host header is refused.
     */
    static boolean trustedHost(String host) {
        if (host == null) return false;
        String h = host.strip().toLowerCase(java.util.Locale.ROOT);
        if (h.startsWith("[")) return h.indexOf(']') > 0; // [::1]:8080
        int colon = h.lastIndexOf(':');
        if (colon > 0) h = h.substring(0, colon);
        return h.equals("localhost") || h.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    }

    private void reload(HttpExchange ex, String method) throws IOException {
        if (!method.equals("POST")) {
            ex.getResponseHeaders().set("Allow", "POST");
            send(ex, 405, "text/plain; charset=utf-8", "use POST\n");
        } else if (!ex.getRemoteAddress().getAddress().isLoopbackAddress()) {
            send(ex, 403, "text/plain; charset=utf-8", "reloads are only accepted from this machine\n");
        } else if (!"same-origin".equals(ex.getRequestHeaders().getFirst("Sec-Fetch-Site"))
                && ex.getRequestHeaders().getFirst("Sec-Fetch-Site") != null) {
            // A page on another site can make the browser POST here; refuse what browsers mark cross-site.
            send(ex, 403, "text/plain; charset=utf-8", "cross-site request refused\n");
        } else if (reloader == null) {
            send(ex, 404, "text/plain; charset=utf-8", "no zone files are being served\n");
        } else {
            ZoneReloader.Outcome outcome = reloader.reload();
            Json j = new Json().begin().field("ok", outcome.ok()).field("message", outcome.message()).end();
            send(ex, outcome.ok() ? 200 : 422, "application/json", j.toString());
        }
    }

    private void asset(HttpExchange ex, String path) throws IOException {
        String name = ASSETS.get(path);
        if (name == null) {
            send(ex, 404, "text/plain; charset=utf-8", "not found\n");
            return;
        }
        byte[] body;
        try (InputStream in = AdminServer.class.getResourceAsStream(WEB + name)) {
            if (in == null) {
                send(ex, 500, "text/plain; charset=utf-8", "dashboard missing from the build\n");
                return;
            }
            body = in.readAllBytes();
        }
        String type = name.endsWith(".html") ? "text/html; charset=utf-8"
                : name.endsWith(".css") ? "text/css; charset=utf-8"
                : name.endsWith(".svg") ? "image/svg+xml" : "text/javascript; charset=utf-8";
        send(ex, 200, type, body);
    }

    private static void send(HttpExchange ex, int status, String type, String body) throws IOException {
        send(ex, status, type, body.getBytes(StandardCharsets.UTF_8));
    }

    private static void send(HttpExchange ex, int status, String type, byte[] body) throws IOException {
        var h = ex.getResponseHeaders();
        h.set("Content-Type", type);
        h.set("Cache-Control", "no-store");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
        h.set("Referrer-Policy", "no-referrer");
        boolean head = ex.getRequestMethod().equals("HEAD");
        ex.sendResponseHeaders(status, head ? -1 : body.length == 0 ? -1 : body.length);
        if (!head && body.length > 0) {
            try (OutputStream out = ex.getResponseBody()) {
                out.write(body);
            }
        }
    }

    @Override
    public void close() {
        if (server != null) server.stop(0);
        workers.shutdownNow();
    }
}
