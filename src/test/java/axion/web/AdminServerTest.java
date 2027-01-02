package axion.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import axion.protocol.Message;
import axion.protocol.RecordType;
import axion.server.QueryHandler;
import axion.server.Stats;
import axion.server.ZoneReloader;
import axion.zone.Zone;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

class AdminServerTest {
    @TempDir
    Path dir;
    private AdminServer admin;
    private HttpClient http;
    private Stats stats;
    private String base;

    @BeforeEach
    void start() throws IOException, ZoneParseException {
        Path file = dir.resolve("z.zone");
        Files.writeString(file, """
                $ORIGIN example.test.
                $TTL 300
                @ SOA ns1 hostmaster 1 7200 3600 1209600 300
                @ NS ns1
                ns1 A 192.0.2.53
                """);
        Zone zone = ZoneParser.parse(file);
        stats = new Stats();
        java.util.logging.Logger.getLogger(QueryHandler.class.getName()).setLevel(java.util.logging.Level.WARNING);
        QueryHandler handler = new QueryHandler(List.of(zone), null, a -> false, stats);
        // A query whose name would break a careless page or JSON encoder.
        handler.handle(Message.query(1, "<img src=x onerror=alert(1)>\".example.test.", RecordType.A, false).encode(),
                InetAddress.getLoopbackAddress(), QueryHandler.Protocol.UDP);
        ZoneReloader reloader = new ZoneReloader(List.of(file), List.of(zone), handler);
        Metrics metrics = new Metrics(new Metrics.Sources(stats, null, null, null, null, reloader, "9.9.9", "test"));
        admin = new AdminServer(metrics, reloader);
        admin.start(InetAddress.getLoopbackAddress(), 0);
        base = "http://127.0.0.1:" + admin.port();
        http = HttpClient.newHttpClient();
    }

    @AfterEach
    void stop() {
        admin.close();
        http.close();
    }

    private HttpResponse<String> get(String path) throws IOException, InterruptedException {
        return http.send(HttpRequest.newBuilder(URI.create(base + path)).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String... headers) throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path)).POST(HttpRequest.BodyPublishers.noBody());
        if (headers.length > 0) b.headers(headers);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void healthCheck() throws Exception {
        HttpResponse<String> r = get("/healthz");
        assertEquals(200, r.statusCode());
        assertEquals("ok\n", r.body());
    }

    @Test
    void metricsInPrometheusFormat() throws Exception {
        HttpResponse<String> r = get("/metrics");
        assertEquals(200, r.statusCode());
        assertTrue(r.headers().firstValue("Content-Type").orElse("").startsWith("text/plain; version=0.0.4"));
        assertTrue(r.body().contains("axion_queries_total{protocol=\"udp\"} 1"), r.body());
        assertTrue(r.body().contains("axion_zone_records{zone=\"example.test.\",source=\"file\"} 3"), r.body());
    }

    @Test
    void statsAreValidJsonEvenWithHostileNames() throws Exception {
        HttpResponse<String> r = get("/api/stats");
        assertEquals(200, r.statusCode());
        assertFalse(r.body().contains("<img"), "markup is escaped in the JSON itself");
        @SuppressWarnings("unchecked")
        Map<String, Object> json = (Map<String, Object>) MiniJson.parse(r.body());
        @SuppressWarnings("unchecked")
        Map<String, Object> first = (Map<String, Object>) ((List<?>) json.get("recent")).getFirst();
        // Names are kept in DNS presentation format, where a space is written \032.
        assertEquals("<img\\032src=x\\032onerror=alert(1)>\".example.test.", first.get("name"));
        assertEquals("9.9.9", json.get("version"));
    }

    @Test
    void dashboardIsServedWithAStrictContentSecurityPolicy() throws Exception {
        for (String path : List.of("/", "/dashboard.js", "/dashboard.css")) {
            HttpResponse<String> r = get(path);
            assertEquals(200, r.statusCode(), path);
            assertEquals("default-src 'self'; frame-ancestors 'none'", r.headers().firstValue("Content-Security-Policy").orElse(""));
            assertEquals("nosniff", r.headers().firstValue("X-Content-Type-Options").orElse(""));
        }
        assertTrue(get("/").body().contains("<title>Axion dashboard</title>"));
        assertFalse(get("/dashboard.js").body().contains("innerHTML"), "untrusted names only ever go in via textContent");
        assertEquals(404, get("/nope").statusCode());
    }

    @Test
    void reloadIsPostOnlyAndRefusesCrossSiteRequests() throws Exception {
        assertEquals(405, get("/api/reload").statusCode());
        assertEquals(200, post("/api/reload").statusCode());
        assertEquals(200, post("/api/reload", "Sec-Fetch-Site", "same-origin").statusCode());
        assertEquals(403, post("/api/reload", "Sec-Fetch-Site", "cross-site").statusCode());
        assertEquals(403, post("/api/reload", "Sec-Fetch-Site", "same-site").statusCode());
    }

    @Test
    void foreignHostHeadersAreRefusedOnLoopback() throws Exception {
        // DNS rebinding: evil.example resolves to 127.0.0.1, so the browser sends Host: evil.example.
        assertEquals(403, rawStatus("evil.example:" + admin.port()));
        assertEquals(200, rawStatus("localhost:" + admin.port()));
        assertEquals(200, rawStatus("127.0.0.1:" + admin.port()));
    }

    private int rawStatus(String host) throws IOException {
        try (Socket s = new Socket(InetAddress.getLoopbackAddress(), admin.port())) {
            OutputStream out = s.getOutputStream();
            out.write(("GET /healthz HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = s.getInputStream();
            String status = new String(in.readNBytes(12), StandardCharsets.US_ASCII);
            return Integer.parseInt(status.substring(9, 12));
        }
    }

    @Test
    void trustedHostNames() {
        assertTrue(AdminServer.trustedHost("localhost"));
        assertTrue(AdminServer.trustedHost("localhost:8053"));
        assertTrue(AdminServer.trustedHost("127.0.0.1:8053"));
        assertTrue(AdminServer.trustedHost("[::1]:8053"));
        assertFalse(AdminServer.trustedHost("evil.example"));
        assertFalse(AdminServer.trustedHost("localhost.evil.example:8053"));
        assertFalse(AdminServer.trustedHost(null));
    }
}
