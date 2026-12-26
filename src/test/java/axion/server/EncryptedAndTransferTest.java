package axion.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.TrustManagerFactory;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import axion.protocol.Message;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.HttpsTransport;
import axion.resolver.NetworkTransport;
import axion.resolver.TlsTransport;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/** Zone transfers, DNS over TLS and DNS over HTTPS against a real server on loopback. */
class EncryptedAndTransferTest {
    private static final String ZONE = """
            $ORIGIN example.test.
            $TTL 3600
            @     SOA  ns1 hostmaster 7 7200 3600 1209600 300
            @     NS   ns1
            ns1   A    192.0.2.53
            www   A    192.0.2.80
            mail  A    192.0.2.25
            """;
    private static final char[] PASSWORD = "changeit".toCharArray();

    @TempDir
    static Path dir;

    private static DnsServer server;
    private static DnsServer locked;
    private static InetAddress loopback;
    private static SSLContext clientTls;
    private static final NetworkTransport transport = new NetworkTransport(Duration.ofSeconds(3));

    @BeforeAll
    static void start() throws IOException, ZoneParseException, GeneralSecurityException, InterruptedException {
        loopback = InetAddress.getByName("127.0.0.1");
        StringBuilder big = new StringBuilder(ZONE);
        for (int i = 0; i < 250; i++) big.append("host").append(i).append(" A 198.51.100.").append(i % 250).append('\n');

        Path keystore = dir.resolve("server.p12");
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "axion", "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=localhost", "-ext", "SAN=ip:127.0.0.1,dns:localhost", "-validity", "2",
                "-storetype", "PKCS12", "-keystore", keystore.toString(),
                "-storepass", new String(PASSWORD), "-keypass", new String(PASSWORD))
                .redirectErrorStream(true).start();
        String output = new String(keytool.getInputStream().readAllBytes());
        assertTrue(keytool.waitFor(60, TimeUnit.SECONDS) && keytool.exitValue() == 0, "keytool failed: " + output);

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            ks.load(in, PASSWORD);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PASSWORD);
        SSLContext serverTls = SSLContext.getInstance("TLS");
        serverTls.init(kmf.getKeyManagers(), null, null);

        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("axion", ks.getCertificate("axion"));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        clientTls = SSLContext.getInstance("TLS");
        clientTls.init(null, tmf.getTrustManagers(), null);

        QueryHandler handler = new QueryHandler(List.of(ZoneParser.parse(big.toString(), null, "test")), null,
                a -> false, InetAddress::isLoopbackAddress, new Stats());
        server = new DnsServer(handler, RateLimiter.unlimited(), new Stats());
        server.start(loopback, 0);
        server.startTls(serverTls, loopback, 0);
        server.startHttps(serverTls, loopback, 0);

        QueryHandler noTransfers = new QueryHandler(List.of(ZoneParser.parse(ZONE, null, "test")), null,
                a -> false, a -> false, new Stats());
        locked = new DnsServer(noTransfers, RateLimiter.unlimited(), new Stats());
        locked.start(loopback, 0);
    }

    @AfterAll
    static void stop() {
        if (server != null) server.close();
        if (locked != null) locked.close();
    }

    private static InetSocketAddress tcp(DnsServer s) {
        return new InetSocketAddress(loopback, s.port());
    }

    @Test
    void axfrStreamsTheWholeZoneBetweenTwoSoas() throws IOException {
        List<ResourceRecord> records = transport.transfer(Message.query(7, "example.test.", RecordType.AXFR, false), tcp(server));
        assertEquals(RecordType.SOA, records.getFirst().type());
        assertEquals(RecordType.SOA, records.getLast().type());
        assertEquals(256, records.size()); // SOA, NS, 3 A, 250 hosts, SOA: needs several messages
        assertEquals(2, records.stream().filter(rr -> rr.type() == RecordType.SOA).count());
    }

    @Test
    void axfrIsRefusedToClientsOutsideTheAcl() {
        IOException e = assertThrows(IOException.class,
                () -> transport.transfer(Message.query(8, "example.test.", RecordType.AXFR, false), tcp(locked)));
        assertTrue(e.getMessage().contains("REFUSED"), e.getMessage());
    }

    @Test
    void axfrOverUdpIsRefused() throws IOException {
        Message response = transport.udp(Message.query(9, "example.test.", RecordType.AXFR, false), tcp(server));
        assertEquals(Rcode.REFUSED, response.rcode());
    }

    @Test
    void axfrOnlyForAZoneApex() {
        assertThrows(IOException.class,
                () -> transport.transfer(Message.query(10, "www.example.test.", RecordType.AXFR, false), tcp(server)));
    }

    @Test
    void ixfrIsNotImplemented() throws IOException {
        Message response = transport.tcp(Message.query(11, "example.test.", RecordType.IXFR, false), tcp(server));
        assertEquals(Rcode.NOTIMP, response.rcode());
    }

    @Test
    void answersOverTls() throws IOException {
        TlsTransport tls = new TlsTransport(clientTls, "127.0.0.1", Duration.ofSeconds(5));
        Message response = tls.exchange(Message.query(12, "www.example.test.", RecordType.A, false),
                new InetSocketAddress(loopback, server.tlsPort()));
        assertEquals(12, response.id());
        assertEquals("192.0.2.80", response.answers().getFirst().data().toString());
    }

    @Test
    void transfersOverTls() throws IOException {
        // AXFR over TLS (XoT, RFC 9103) uses the same stream framing as TCP.
        TlsTransport tls = new TlsTransport(clientTls, "127.0.0.1", Duration.ofSeconds(5));
        Message first = tls.exchange(Message.query(13, "example.test.", RecordType.AXFR, false),
                new InetSocketAddress(loopback, server.tlsPort()));
        assertEquals(RecordType.SOA, first.answers().getFirst().type());
    }

    @Test
    void tlsRejectsAnUntrustedCertificate() throws GeneralSecurityException {
        SSLContext system = SSLContext.getDefault();
        TlsTransport tls = new TlsTransport(system, "127.0.0.1", Duration.ofSeconds(5));
        assertThrows(SSLHandshakeException.class, () -> tls.exchange(Message.query(14, "www.example.test.", RecordType.A, false),
                new InetSocketAddress(loopback, server.tlsPort())));
    }

    private URI dohUri() {
        return URI.create("https://127.0.0.1:" + server.httpsPort() + "/dns-query");
    }

    @Test
    void answersOverHttpsPost() throws IOException {
        HttpsTransport https = new HttpsTransport(dohUri(), clientTls, Duration.ofSeconds(5));
        Message response = https.exchange(Message.query(15, "mail.example.test.", RecordType.A, false));
        assertEquals(15, response.id()); // sent as ID 0 on the wire, restored for the caller
        assertEquals("192.0.2.25", response.answers().getFirst().data().toString());
    }

    @Test
    void answersOverHttpsGetWithCacheHeaders() throws IOException, InterruptedException {
        String dns = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Message.query(0, "www.example.test.", RecordType.A, false).encode());
        try (HttpClient client = HttpClient.newBuilder().sslContext(clientTls).build()) {
            HttpResponse<byte[]> response = client.send(
                    HttpRequest.newBuilder(URI.create(dohUri() + "?dns=" + dns))
                            .header("Accept", "application/dns-message").GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, response.statusCode());
            assertEquals("application/dns-message", response.headers().firstValue("Content-Type").orElse(""));
            assertEquals("max-age=3600", response.headers().firstValue("Cache-Control").orElse(""));
            assertEquals("192.0.2.80", Message.parse(response.body()).answers().getFirst().data().toString());
        }
    }

    @Test
    void httpsRejectsBadRequests() throws IOException, InterruptedException {
        try (HttpClient client = HttpClient.newBuilder().sslContext(clientTls).build()) {
            HttpResponse<Void> wrongType = client.send(HttpRequest.newBuilder(dohUri())
                            .header("Content-Type", "text/plain").POST(HttpRequest.BodyPublishers.ofString("hi")).build(),
                    HttpResponse.BodyHandlers.discarding());
            assertEquals(415, wrongType.statusCode());
            HttpResponse<Void> noQuery = client.send(HttpRequest.newBuilder(dohUri()).GET().build(),
                    HttpResponse.BodyHandlers.discarding());
            assertEquals(400, noQuery.statusCode());
            HttpResponse<Void> wrongMethod = client.send(HttpRequest.newBuilder(dohUri())
                            .method("DELETE", HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.discarding());
            assertEquals(405, wrongMethod.statusCode());
        }
    }
}
