package axion.resolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import axion.protocol.Message;
import axion.protocol.Question;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.server.QueryHandler;
import axion.server.Stats;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/**
 * Runs the resolver against a small fake Internet: a root server, a server for "test.", and two
 * servers below it, all real {@link QueryHandler}s behind an in-memory transport.
 */
class RecursiveResolverTest {
    private static final String ROOT = """
            $ORIGIN .
            $TTL 1d
            @                      SOA  a.root-servers.test. nstld.test. 1 1800 900 604800 86400
            @                      NS   a.root-servers.test.
            test.                  NS   ns.nic.test.
            ns.nic.test.           A    10.0.0.2
            """;
    private static final String TLD = """
            $ORIGIN test.
            $TTL 1d
            @                      SOA  ns.nic hostmaster 1 1800 900 604800 3600
            @                      NS   ns.nic
            ns.nic                 A    10.0.0.2
            example                NS   ns1.example
            ns1.example            A    10.0.0.3
            other                  NS   ns.example   ; no glue: that address lives in example.test only
            """;
    private static final String EXAMPLE = """
            $ORIGIN example.test.
            $TTL 1h
            @                      SOA  ns1 hostmaster 1 1800 900 604800 300
            @                      NS   ns1
            ns1                    A    10.0.0.3
            ns                     A    10.0.0.4
            www                    A    192.0.2.80
            shop                   CNAME store.other.test.
            """;
    private static final String OTHER = """
            $ORIGIN other.test.
            $TTL 1h
            @                      SOA  ns.example.test. hostmaster.example.test. 1 1800 900 604800 300
            @                      NS   ns.example.test.
            store                  A    192.0.2.44
            """;

    /** An in-memory network of authoritative servers keyed by address. */
    private static final class FakeNetwork implements Transport {
        final Map<InetAddress, QueryHandler> servers = new HashMap<>();
        final Map<InetAddress, UnaryOperator<Message>> tamper = new HashMap<>();
        final List<String> log = new ArrayList<>();

        void add(String ip, String zoneText) throws ZoneParseException {
            servers.put(ip(ip), new QueryHandler(List.of(ZoneParser.parse(zoneText, null, ip)), null, a -> false, new Stats()));
        }

        @Override
        public Message exchange(Message query, InetSocketAddress server) throws IOException {
            InetAddress address = server.getAddress();
            log.add(address.getHostAddress() + " " + query.question().name());
            QueryHandler handler = servers.get(address);
            if (handler == null) throw new SocketTimeoutException("nothing at " + address.getHostAddress());
            Message response = tamper.getOrDefault(address, UnaryOperator.identity()).apply(handler.answer(query, address));
            return Message.parse(response.encode()); // through the wire format, like the real thing
        }
    }

    private FakeNetwork network;
    private DnsCache cache;
    private RecursiveResolver resolver;

    private static InetAddress ip(String literal) {
        return RData.A.parse(literal).address();
    }

    @BeforeEach
    void setUp() throws ZoneParseException {
        network = new FakeNetwork();
        network.add("10.0.0.1", ROOT);
        network.add("10.0.0.2", TLD);
        network.add("10.0.0.3", EXAMPLE);
        network.add("10.0.0.4", OTHER);
        cache = new DnsCache(1000);
        resolver = new RecursiveResolver(network, cache, List.of(ip("10.0.0.1")), 53);
    }

    private static List<String> data(LookupResult r) {
        return r.answers().stream().map(rr -> rr.data().toString()).toList();
    }

    @Test
    void walksDownFromTheRoot() throws IOException {
        LookupResult r = resolver.resolve(new Question("www.example.test.", RecordType.A));
        assertEquals(Rcode.NOERROR, r.rcode());
        assertEquals(List.of("192.0.2.80"), data(r));
        assertEquals(List.of("10.0.0.1 www.example.test.", "10.0.0.2 www.example.test.", "10.0.0.3 www.example.test."),
                network.log);
    }

    @Test
    void secondLookupComesFromTheCache() throws IOException {
        resolver.resolve(new Question("www.example.test.", RecordType.A));
        int queries = network.log.size();
        LookupResult r = resolver.resolve(new Question("WWW.example.test.", RecordType.A));
        assertEquals(List.of("192.0.2.80"), data(r));
        assertEquals(queries, network.log.size());
    }

    @Test
    void cachedDelegationsSkipTheRoot() throws IOException {
        resolver.resolve(new Question("www.example.test.", RecordType.A));
        network.log.clear();
        resolver.resolve(new Question("ns1.example.test.", RecordType.AAAA));
        assertEquals(List.of("10.0.0.3 ns1.example.test."), network.log);
    }

    @Test
    void followsCnamesAcrossZonesAndResolvesNameserversWithoutGlue() throws IOException {
        LookupResult r = resolver.resolve(new Question("shop.example.test.", RecordType.A));
        assertEquals(Rcode.NOERROR, r.rcode());
        assertEquals(List.of("store.other.test.", "192.0.2.44"), data(r));
        assertTrue(network.log.contains("10.0.0.3 ns.example.test."), "looked up the glueless nameserver: " + network.log);
        assertTrue(network.log.contains("10.0.0.4 store.other.test."), network.log.toString());
    }

    @Test
    void nxdomainIsReturnedAndCachedForEveryType() throws IOException {
        LookupResult r = resolver.resolve(new Question("nope.example.test.", RecordType.A));
        assertEquals(Rcode.NXDOMAIN, r.rcode());
        assertEquals(RecordType.SOA, r.authority().getFirst().type());
        int queries = network.log.size();
        assertEquals(Rcode.NXDOMAIN, resolver.resolve(new Question("nope.example.test.", RecordType.MX)).rcode());
        assertEquals(queries, network.log.size());
    }

    @Test
    void nodataIsReturned() throws IOException {
        LookupResult r = resolver.resolve(new Question("www.example.test.", RecordType.MX));
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.answers().isEmpty());
    }

    @Test
    void ignoresUnrelatedRecordsSmuggledIntoAReferral() throws IOException {
        // The root slips in an address for www.example.test. Only glue for listed nameservers may be used.
        network.tamper.put(ip("10.0.0.1"), m -> m.toBuilder()
                .addAdditional(ResourceRecord.of("www.example.test.", 86400, RData.A.parse("6.6.6.6")))
                .build());
        LookupResult r = resolver.resolve(new Question("www.example.test.", RecordType.A));
        assertEquals(List.of("192.0.2.80"), data(r));
        assertTrue(cache.peek("www.example.test.", RecordType.A).orElseThrow().records().stream()
                .noneMatch(rr -> rr.data().toString().equals("6.6.6.6")));
    }

    @Test
    void ignoresGlueFromOutsideTheServersBailiwick() {
        // test.'s server claims example.test is served by ns.evil.invalid at 6.6.6.6. It has no
        // authority over invalid., so the glue is dropped and 6.6.6.6 is never contacted.
        network.tamper.put(ip("10.0.0.2"), m -> m.toBuilder()
                .authority(List.of(ResourceRecord.of("example.test.", 86400, new RData.NS("ns.evil.invalid."))))
                .additional(List.of(ResourceRecord.of("ns.evil.invalid.", 86400, RData.A.parse("6.6.6.6"))))
                .build());
        assertThrows(ResolutionException.class, () -> resolver.resolve(new Question("www.example.test.", RecordType.A)));
        assertTrue(network.log.stream().noneMatch(line -> line.startsWith("6.6.6.6")), network.log.toString());
    }

    @Test
    void ignoresReferralsThatDoNotMoveCloser() throws IOException {
        // A lame server that refers back up to the root must not send the resolver round in circles.
        network.tamper.put(ip("10.0.0.3"), m -> m.toBuilder()
                .answers(List.of()).authoritative(false)
                .authority(List.of(ResourceRecord.of(".", 86400, new RData.NS("a.root-servers.test."))))
                .build());
        LookupResult r = resolver.resolve(new Question("www.example.test.", RecordType.A));
        assertTrue(r.answers().isEmpty());
        assertTrue(network.log.size() <= 3, network.log.toString());
    }

    @Test
    void failsOverToAnotherServer() throws IOException {
        RecursiveResolver withDeadRoot = new RecursiveResolver(network, cache, List.of(ip("10.9.9.9"), ip("10.0.0.1")), 53);
        assertEquals(List.of("192.0.2.80"), data(withDeadRoot.resolve(new Question("www.example.test.", RecordType.A))));
    }

    private static final String V6_TLD = """
            $ORIGIN test.
            $TTL 1d
            @                      SOA  ns.nic hostmaster 1 1800 900 604800 3600
            @                      NS   ns.nic
            ns.nic                 A    10.0.0.2
            six                    NS   ns.six
            ns.six                 AAAA fd00::6   ; reachable over IPv6 only
            """;
    private static final String SIX = """
            $ORIGIN six.test.
            $TTL 1h
            @                      SOA  ns hostmaster 1 1800 900 604800 300
            @                      NS   ns
            ns                     AAAA fd00::6
            www                    A    192.0.2.66
            """;

    @Test
    void usesIpv6GlueWhenEnabled() throws IOException, ZoneParseException {
        network.add("10.0.0.2", V6_TLD);
        network.servers.put(RData.AAAA.parse("fd00::6").address(),
                new QueryHandler(List.of(ZoneParser.parse(SIX, null, "six")), null, a -> false, new Stats()));
        RecursiveResolver v6 = new RecursiveResolver(network, cache, List.of(ip("10.0.0.1")), 53, true);
        assertEquals(List.of("192.0.2.66"), data(v6.resolve(new Question("www.six.test.", RecordType.A))));
        assertTrue(network.log.contains("fd00:0:0:0:0:0:0:6 www.six.test."), network.log.toString());
    }

    @Test
    void ignoresIpv6GlueWhenDisabled() throws ZoneParseException {
        network.add("10.0.0.2", V6_TLD);
        network.servers.put(RData.AAAA.parse("fd00::6").address(),
                new QueryHandler(List.of(ZoneParser.parse(SIX, null, "six")), null, a -> false, new Stats()));
        assertThrows(ResolutionException.class, () -> resolver.resolve(new Question("www.six.test.", RecordType.A)));
        assertTrue(network.log.stream().noneMatch(line -> line.startsWith("fd00")), network.log.toString());
    }
}
