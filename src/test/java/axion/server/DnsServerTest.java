package axion.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import axion.protocol.Message;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.NetworkTransport;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/** Starts a real server on a free local port and talks to it over real sockets. */
class DnsServerTest {
    private static final String ZONE = """
            $ORIGIN example.test.
            $TTL 3600
            @     SOA  ns1 hostmaster 1 7200 3600 1209600 300
            @     NS   ns1
            ns1   A    192.0.2.53
            www   A    192.0.2.80
            big   TXT  "%1$s"
            big   TXT  "%2$s"
            big   TXT  "%3$s"
            """.formatted("x".repeat(200), "y".repeat(200), "z".repeat(200));

    private DnsServer server;
    private InetSocketAddress address;
    private final NetworkTransport transport = new NetworkTransport(Duration.ofSeconds(3));

    @BeforeEach
    void start() throws IOException, ZoneParseException {
        QueryHandler handler = new QueryHandler(List.of(ZoneParser.parse(ZONE, null, "test")), null, a -> false, new Stats());
        server = new DnsServer(handler, RateLimiter.unlimited(), new Stats());
        server.start(InetAddress.getLoopbackAddress(), 0);
        address = new InetSocketAddress(InetAddress.getLoopbackAddress(), server.port());
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private byte[] rawUdp(byte[] payload) throws IOException {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(3000);
            socket.send(new DatagramPacket(payload, payload.length, address));
            byte[] buf = new byte[4096];
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            socket.receive(packet);
            return Arrays.copyOf(buf, packet.getLength());
        }
    }

    @Test
    void answersOverUdp() throws IOException {
        Message response = transport.exchange(Message.query(42, "www.example.test.", RecordType.A, false), address);
        assertEquals(42, response.id());
        assertTrue(response.header().authoritative());
        assertEquals("192.0.2.80", response.answers().getFirst().data().toString());
    }

    @Test
    void answersOverTcp() throws IOException {
        Message response = transport.tcp(Message.query(43, "www.example.test.", RecordType.A, false), address);
        assertEquals("192.0.2.80", response.answers().getFirst().data().toString());
    }

    @Test
    void truncatesLargeUdpAnswersAndTheClientRetriesOverTcp() throws IOException {
        Message query = Message.query(44, "big.example.test.", RecordType.TXT, false);

        Message udpOnly = Message.parse(rawUdp(query.encode()));
        assertTrue(udpOnly.header().truncated());
        assertTrue(udpOnly.answers().isEmpty());

        Message full = transport.exchange(query, address);
        assertFalse(full.header().truncated());
        assertEquals(3, full.answers().size());
    }

    @Test
    void ednsLetsLargeAnswersFitInUdp() throws IOException {
        Message query = Message.query(45, "big.example.test.", RecordType.TXT, false)
                .toBuilder().addAdditional(ResourceRecord.opt(4096)).build();
        Message response = Message.parse(rawUdp(query.encode()));
        assertFalse(response.header().truncated());
        assertEquals(3, response.answers().size());
        assertTrue(response.opt().isPresent());
    }

    @Test
    void refusesNamesOutsideItsZonesWhenRecursionIsOff() throws IOException {
        Message response = transport.exchange(Message.query(46, "example.com.", RecordType.A, true), address);
        assertEquals(Rcode.REFUSED, response.rcode());
        assertFalse(response.header().recursionAvailable());
    }

    @Test
    void answersGarbageWithFormerr() throws IOException {
        byte[] garbage = {0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63}; // claims a question, then stops
        Message response = Message.parse(rawUdp(garbage));
        assertEquals(0x1234, response.id());
        assertEquals(Rcode.FORMERR, response.rcode());
    }
}
