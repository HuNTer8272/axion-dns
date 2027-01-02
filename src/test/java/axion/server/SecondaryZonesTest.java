package axion.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import axion.protocol.Message;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.resolver.NetworkTransport;
import axion.web.Metrics;
import axion.zone.Zone;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/** A primary and a secondary AxionDNS on loopback: transfer, NOTIFY, and expiry. */
class SecondaryZonesTest {
    private static Zone zone(long serial, String www) throws ZoneParseException {
        return ZoneParser.parse("""
                $ORIGIN example.test.
                $TTL 300
                @    SOA ns1 hostmaster %d 60 30 600 60
                @    NS  ns1
                ns1  A   192.0.2.53
                www  A   %s
                """.formatted(serial, www), null, "test");
    }

    private final AtomicLong clock = new AtomicLong(1_000_000);
    private final NetworkTransport transport = new NetworkTransport(Duration.ofSeconds(1));
    private InetAddress loopback;
    private QueryHandler primaryHandler;
    private DnsServer primary;
    private QueryHandler secondaryHandler;
    private DnsServer secondaryServer;
    private SecondaryZones secondary;

    @BeforeEach
    void start() throws IOException, ZoneParseException {
        loopback = InetAddress.getByName("127.0.0.1");
        primaryHandler = new QueryHandler(List.of(zone(1, "192.0.2.80")), null, a -> false, InetAddress::isLoopbackAddress, new Stats());
        primary = new DnsServer(primaryHandler, RateLimiter.unlimited(), new Stats());
        primary.start(loopback, 0);

        secondaryHandler = new QueryHandler(List.of(), null, a -> false, InetAddress::isLoopbackAddress, new Stats());
        secondary = new SecondaryZones(
                List.of(new SecondaryZones.Config("example.test", new InetSocketAddress(loopback, primary.port()))),
                transport, secondaryHandler, clock::get, Duration.ZERO);
        secondaryHandler.setNotifyHandler(secondary);
        secondaryServer = new DnsServer(secondaryHandler, RateLimiter.unlimited(), new Stats());
        secondaryServer.start(loopback, 0);
    }

    @AfterEach
    void stop() {
        secondary.close();
        secondaryServer.close();
        primary.close();
    }

    private Message ask(String name) throws IOException {
        return transport.exchange(Message.query(77, name, RecordType.A, false), new InetSocketAddress(loopback, secondaryServer.port()));
    }

    private static String address(Message m) {
        return ((RData.A) m.answers().getFirst().data()).address().getHostAddress();
    }

    @Test
    void transfersTheZoneAndAnswersAuthoritatively() throws IOException {
        assertEquals(Rcode.SERVFAIL, ask("www.example.test").rcode(), "no copy yet: SERVFAIL, never a guess");
        secondary.tick();
        Message m = ask("www.example.test");
        assertEquals(Rcode.NOERROR, m.rcode());
        assertTrue(m.header().authoritative());
        assertEquals("192.0.2.80", address(m));
        assertEquals(Rcode.NXDOMAIN, ask("nope.example.test").rcode());
        assertEquals(1, secondary.transfers());
        SecondaryZones.Status status = secondary.statuses().getFirst();
        assertTrue(status.loaded());
        assertEquals(1, status.serial());
        assertEquals(4, status.records());

        // The secondary can itself be transferred from, for chains of secondaries.
        List<axion.protocol.ResourceRecord> chain = transport.transfer(
                Message.query(5, "example.test", RecordType.AXFR, false), new InetSocketAddress(loopback, secondaryServer.port()));
        assertEquals(5, chain.size(), "SOA, the three other records, SOA");
    }

    @Test
    void aNotifyFromThePrimaryTriggersARefresh() throws IOException, ZoneParseException {
        secondary.tick();
        Zone changed = zone(2, "192.0.2.81");
        primaryHandler.replaceZones(List.of(changed));
        secondary.tick();
        assertEquals("192.0.2.80", address(ask("www.example.test")), "before the refresh timer, nothing changes");

        Notifier notifier = new Notifier(List.of(new InetSocketAddress(loopback, secondaryServer.port())), Duration.ofSeconds(1), 2);
        assertTrue(notifier.send(changed, new InetSocketAddress(loopback, secondaryServer.port())));
        assertEquals(1, notifier.acknowledged());
        assertEquals(1, secondary.notifiesReceived());
        secondary.tick();
        assertEquals("192.0.2.81", address(ask("www.example.test")));
        assertEquals(2, secondary.statuses().getFirst().serial());
    }

    @Test
    void theRefreshTimerPicksUpChangesWithoutNotify() throws IOException, ZoneParseException {
        secondary.tick();
        primaryHandler.replaceZones(List.of(zone(3, "192.0.2.82")));
        clock.addAndGet(59_000);
        secondary.tick();
        assertEquals("192.0.2.80", address(ask("www.example.test")));
        clock.addAndGet(1_000); // SOA refresh is 60 s
        secondary.tick();
        assertEquals("192.0.2.82", address(ask("www.example.test")));
    }

    @Test
    void aLowerSerialIsNotTransferred() throws IOException, ZoneParseException {
        primaryHandler.replaceZones(List.of(zone(10, "192.0.2.80")));
        secondary.tick();
        primaryHandler.replaceZones(List.of(zone(9, "192.0.2.99")));
        clock.addAndGet(60_000);
        secondary.tick();
        assertEquals("192.0.2.80", address(ask("www.example.test")), "serials only move forward (RFC 1982)");
        assertEquals(1, secondary.transfers());
    }

    @Test
    void notifyIsAcceptedOnlyFromThePrimaryAndOnlyForOurZones() throws IOException, ZoneParseException {
        assertEquals(Rcode.REFUSED, secondary.notified("example.test.", InetAddress.getByName("192.0.2.200")));
        assertEquals(Rcode.NOTAUTH, secondary.notified("other.test.", loopback));
        assertEquals(2, secondary.notifiesRefused());

        Notifier notifier = new Notifier(List.of(), Duration.ofMillis(500), 1);
        Zone other = ZoneParser.parse("""
                $ORIGIN other.test.
                $TTL 300
                @ SOA ns hostmaster 1 60 30 600 60
                @ NS ns
                ns A 192.0.2.1
                """, null, "test");
        assertFalse(notifier.send(other, new InetSocketAddress(loopback, secondaryServer.port())), "NOTAUTH is not an acknowledgement");
        assertEquals(1, notifier.failed());

        Message plain = new QueryHandler(List.of(), null, a -> false, new Stats()).answer(
                Message.builder().id(9).opcode(axion.protocol.Header.OPCODE_NOTIFY)
                        .question(new axion.protocol.Question("example.test", RecordType.SOA)).build(), loopback);
        assertEquals(Rcode.NOTIMP, plain.rcode(), "a server with no secondary zones does not take NOTIFY");
    }

    @Test
    void anExpiredZoneAnswersServfail() throws IOException {
        secondary.tick();
        clock.addAndGet(60_000);
        secondary.tick(); // a successful check extends the expiry
        primary.close();
        clock.addAndGet(300_000);
        secondary.tick(); // fails: retried, but the copy is still good
        assertEquals("192.0.2.80", address(ask("www.example.test")));
        assertTrue(secondary.statuses().getFirst().lastError() != null);
        clock.addAndGet(300_000); // 600 s since the last contact: SOA expire
        secondary.tick();
        assertEquals(Rcode.SERVFAIL, ask("www.example.test").rcode());
        assertFalse(secondary.statuses().getFirst().loaded());
    }

    @Test
    void metricsReportSecondaryZones() throws IOException {
        secondary.tick();
        Metrics metrics = new Metrics(new Metrics.Sources(new Stats(), null, null, null, null, null, null, secondary,
                new Notifier(List.of()), "t", "test"));
        String text = metrics.prometheus();
        assertTrue(text.contains("axion_secondary_zone_up{zone=\"example.test.\"} 1"), text);
        assertTrue(text.contains("axion_zone_serial{zone=\"example.test.\",source=\"secondary\"} 1"), text);
        assertTrue(text.contains("axion_zone_transfers_total 1"), text);
        String json = metrics.json();
        assertTrue(json.contains("\"source\":\"secondary\""), json);
    }

    @Test
    void parsesSecondarySpecs() {
        SecondaryZones.Config c = SecondaryZones.Config.parse("example.org@127.0.0.1:5300");
        assertEquals("example.org.", c.origin());
        assertEquals(5300, c.primary().getPort());
        assertEquals(53, SecondaryZones.Config.parse("example.org@127.0.0.1").primary().getPort());
        assertEquals(5353, SecondaryZones.Config.parse("example.org@[::1]:5353").primary().getPort());
        assertThrows(IllegalArgumentException.class, () -> SecondaryZones.Config.parse("example.org"));
        assertThrows(IllegalArgumentException.class, () -> SecondaryZones.Config.parse("example.org@127.0.0.1:99999"));
        assertEquals(5300, Notifier.parseTarget("127.0.0.1:5300").getPort());
        assertEquals(53, Notifier.parseTarget("[::1]").getPort());
    }

    @Test
    void serialArithmeticWraps() {
        assertTrue(Zone.serialNewer(1, 2));
        assertFalse(Zone.serialNewer(2, 1));
        assertFalse(Zone.serialNewer(5, 5));
        assertTrue(Zone.serialNewer(0xFFFFFFFFL, 0), "2^32 - 1 wraps around to 0");
        assertFalse(Zone.serialNewer(0, 0x80000000L), "exactly half way round is undefined: not newer");
    }

    @Test
    void zoneReloadsNotifyWhenTheSerialGoesUp(@TempDir Path dir) throws IOException, ZoneParseException {
        Path file = dir.resolve("example.test.zone");
        String text = """
                $ORIGIN example.test.
                $TTL 300
                @ SOA ns hostmaster %d 60 30 600 60
                @ NS ns
                ns A 192.0.2.1
                """;
        Files.writeString(file, text.formatted(1));
        ZoneReloader reloader = new ZoneReloader(List.of(file), List.of(ZoneParser.parse(file)), primaryHandler);
        List<Long> notified = new ArrayList<>();
        reloader.onNewSerial(z -> notified.add(z.serial()));
        reloader.reload();
        assertEquals(List.of(), notified, "same serial: no NOTIFY");
        Files.writeString(file, text.formatted(2));
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 5_000));
        reloader.reload();
        assertEquals(List.of(2L), notified);
    }
}
