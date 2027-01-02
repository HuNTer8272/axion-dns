package axion.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import axion.filter.BlockingFilter;
import axion.protocol.Message;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;
import axion.resolver.Resolver;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/** The blocklist in the query path: what blocked names answer, and what is never blocked. */
class BlockingTest {
    private static final String LIST = """
            0.0.0.0 ads.example.net
            ||tracker.example^
            """;
    private static final String ZONE = """
            $ORIGIN home.test.
            $TTL 300
            @    SOA ns hostmaster 1 3600 600 86400 60
            @    NS  ns
            ns   A   192.0.2.1
            ads  A   192.0.2.99
            """;

    private final List<String> resolved = new ArrayList<>();
    private final InetAddress client = address("127.0.0.1");
    private final InetAddress outsider = address("203.0.113.9");

    /** An upstream that answers 198.51.100.7 for everything, and a CNAME into the tracker for cloaked.example.org. */
    private final Resolver upstream = q -> {
        resolved.add(q.name());
        List<ResourceRecord> answers = new ArrayList<>();
        String name = q.name();
        if (name.equals("cloaked.example.org.")) {
            answers.add(ResourceRecord.of(name, 300, new RData.CNAME("edge.tracker.example.")));
            name = "edge.tracker.example.";
        }
        answers.add(ResourceRecord.of(name, 300, new RData.A((Inet4Address) address("198.51.100.7"))));
        return new LookupResult(Rcode.NOERROR, false, answers, List.of(), List.of());
    };

    private QueryHandler handler(BlockingFilter.Mode mode) throws ZoneParseException {
        QueryHandler h = new QueryHandler(List.of(ZoneParser.parse(ZONE, null, "test")), upstream,
                InetAddress::isLoopbackAddress, new Stats());
        h.setBlocking(BlockingFilter.of(LIST, mode));
        return h;
    }

    private static Message ask(QueryHandler h, InetAddress from, String name, int type, boolean edns) {
        Message q = Message.query(1234, name, type, true);
        if (edns) q = q.toBuilder().addAdditional(ResourceRecord.opt(1232)).build();
        return Message.parse(h.handle(q.encode(), from, QueryHandler.Protocol.UDP));
    }

    @Test
    void nullModeAnswersUnroutableAddresses() throws ZoneParseException {
        QueryHandler h = handler(BlockingFilter.Mode.NULL);
        Message a = ask(h, client, "ads.example.net", RecordType.A, false);
        assertEquals(Rcode.NOERROR, a.rcode());
        assertEquals("0.0.0.0", ((RData.A) a.answers().getFirst().data()).address().getHostAddress());
        assertEquals(60, a.answers().getFirst().ttl(), "short TTL, so unblocking takes effect quickly");

        Message aaaa = ask(h, client, "x.tracker.example", RecordType.AAAA, false);
        assertEquals("0:0:0:0:0:0:0:0", ((RData.AAAA) aaaa.answers().getFirst().data()).address().getHostAddress());

        Message mx = ask(h, client, "tracker.example", RecordType.MX, false);
        assertEquals(Rcode.NOERROR, mx.rcode());
        assertTrue(mx.answers().isEmpty(), "other types get no data");
        assertTrue(resolved.isEmpty(), "blocked names are never sent upstream");
    }

    @Test
    void nxdomainMode() throws ZoneParseException {
        Message m = ask(handler(BlockingFilter.Mode.NXDOMAIN), client, "ads.example.net", RecordType.A, false);
        assertEquals(Rcode.NXDOMAIN, m.rcode());
        assertTrue(m.answers().isEmpty());
    }

    @Test
    void edns0ClientsAreToldWhy() throws ZoneParseException {
        QueryHandler h = handler(BlockingFilter.Mode.NXDOMAIN);
        Message blocked = ask(h, client, "ads.example.net", RecordType.A, true);
        assertEquals(ResourceRecord.EDE_BLOCKED, blocked.opt().orElseThrow().extendedError(), "RFC 8914 Extended DNS Error 15");
        Message fine = ask(h, client, "www.example.net", RecordType.A, true);
        assertEquals(-1, fine.opt().orElseThrow().extendedError());
    }

    @Test
    void namesNotOnTheListResolveNormally() throws ZoneParseException {
        Message m = ask(handler(BlockingFilter.Mode.NULL), client, "example.net", RecordType.A, false);
        assertEquals("198.51.100.7", ((RData.A) m.answers().getFirst().data()).address().getHostAddress());
        assertEquals(List.of("example.net."), resolved);
    }

    @Test
    void aCnameIntoABlockedNameIsBlocked() throws ZoneParseException {
        Message m = ask(handler(BlockingFilter.Mode.NULL), client, "cloaked.example.org", RecordType.A, false);
        assertEquals(1, m.answers().size());
        assertEquals("0.0.0.0", ((RData.A) m.answers().getFirst().data()).address().getHostAddress());
    }

    @Test
    void localZonesAreNeverBlocked() throws ZoneParseException {
        QueryHandler h = new QueryHandler(List.of(ZoneParser.parse(ZONE, null, "test")), upstream,
                InetAddress::isLoopbackAddress, new Stats());
        h.setBlocking(BlockingFilter.of("||home.test^", BlockingFilter.Mode.NXDOMAIN));
        Message m = ask(h, client, "ads.home.test", RecordType.A, false);
        assertEquals(Rcode.NOERROR, m.rcode());
        assertTrue(m.header().authoritative());
        assertEquals("192.0.2.99", ((RData.A) m.answers().getFirst().data()).address().getHostAddress());
    }

    @Test
    void clientsWithoutRecursionAreStillRefused() throws ZoneParseException {
        Message m = ask(handler(BlockingFilter.Mode.NULL), outsider, "ads.example.net", RecordType.A, false);
        assertEquals(Rcode.REFUSED, m.rcode(), "the blocklist is no way around the recursion ACL");
    }

    @Test
    void blockedQueriesAreCounted() throws ZoneParseException {
        Stats stats = new Stats();
        QueryHandler h = new QueryHandler(List.of(), upstream, InetAddress::isLoopbackAddress, stats);
        h.setBlocking(BlockingFilter.of(LIST, BlockingFilter.Mode.NULL));
        ask(h, client, "ads.example.net", RecordType.A, false);
        ask(h, client, "ads.example.net", RecordType.AAAA, false);
        ask(h, client, "example.net", RecordType.A, false);
        assertEquals(2, stats.blockedCount());
        assertEquals("ads.example.net.", stats.topBlocked(5).getFirst().name());
        assertEquals(2, stats.topBlocked(5).getFirst().count());
        assertTrue(stats.recentQueries().getFirst().blocked() || stats.recentQueries().getLast().blocked());
        assertFalse(stats.topNames(5).isEmpty());
    }

    private static InetAddress address(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }
}
