package axion.dnssec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import axion.protocol.Message;
import axion.protocol.Question;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.DnsCache;
import axion.resolver.LookupResult;
import axion.resolver.RecursiveResolver;
import axion.resolver.Transport;
import axion.server.QueryHandler;
import axion.server.Stats;
import axion.zone.Zone;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/**
 * Validates against a small signed hierarchy: a signed root, a signed "test." TLD, a signed
 * example.test (Ed25519), and an unsigned insecure.test, all served by real QueryHandlers.
 */
class DnssecTest {
    private static final String ROOT = """
            $ORIGIN .
            $TTL 1d
            @                SOA  a.root.test. nstld.test. 1 1800 900 604800 86400
            @                NS   a.root.test.
            test.            NS   ns.nic.test.
            ns.nic.test.     A    10.0.0.2
            """;
    private static final String TLD = """
            $ORIGIN test.
            $TTL 1d
            @                SOA  ns.nic hostmaster 1 1800 900 604800 3600
            @                NS   ns.nic
            ns.nic           A    10.0.0.2
            example          NS   ns1.example
            ns1.example      A    10.0.0.3
            insecure         NS   ns.insecure
            ns.insecure      A    10.0.0.4
            """;
    private static final String EXAMPLE = """
            $ORIGIN example.test.
            $TTL 1h
            @                SOA  ns1 hostmaster 1 1800 900 604800 300
            @                NS   ns1
            ns1              A    10.0.0.3
            www              A    192.0.2.80
            alias            CNAME www
            *.wild           A    192.0.2.7
            """;
    private static final String INSECURE = """
            $ORIGIN insecure.test.
            $TTL 1h
            @                SOA  ns hostmaster 1 1800 900 604800 300
            @                NS   ns
            ns               A    10.0.0.4
            www              A    192.0.2.99
            """;

    private static Zone root;
    private static Zone tld;
    private static Zone example;
    private static Zone insecure;
    private static ResourceRecord anchor;

    @BeforeAll
    static void signTheHierarchy() throws GeneralSecurityException, ZoneParseException {
        TestSigner rootKey = new TestSigner(".", Crypto.ECDSAP256SHA256);
        TestSigner tldKey = new TestSigner("test.", Crypto.ECDSAP256SHA256);
        TestSigner exampleKey = new TestSigner("example.test.", Crypto.ED25519);
        example = exampleKey.sign(ZoneParser.parse(EXAMPLE, null, "example"));
        tld = tldKey.sign(ZoneParser.parse(TLD, null, "tld"), exampleKey.ds());
        root = rootKey.sign(ZoneParser.parse(ROOT, null, "root"), tldKey.ds());
        insecure = ZoneParser.parse(INSECURE, null, "insecure");
        anchor = rootKey.ds();
    }

    private static final class FakeNetwork implements Transport {
        final Map<InetAddress, QueryHandler> servers = new HashMap<>();
        final Map<InetAddress, UnaryOperator<Message>> tamper = new HashMap<>();

        void add(String ip, Zone zone) {
            servers.put(ip(ip), new QueryHandler(List.of(zone), null, a -> false, new Stats()));
        }

        @Override
        public Message exchange(Message query, InetSocketAddress server) throws IOException {
            QueryHandler handler = servers.get(server.getAddress());
            if (handler == null) throw new SocketTimeoutException("nothing at " + server);
            Message response = handler.answer(query, server.getAddress());
            return tamper.getOrDefault(server.getAddress(), UnaryOperator.identity()).apply(Message.parse(response.encode()));
        }
    }

    private FakeNetwork network;
    private RecursiveResolver recursive;

    private static InetAddress ip(String literal) {
        return RData.A.parse(literal).address();
    }

    @BeforeEach
    void setUp() {
        network = new FakeNetwork();
        network.add("10.0.0.1", root);
        network.add("10.0.0.2", tld);
        network.add("10.0.0.3", example);
        network.add("10.0.0.4", insecure);
        recursive = new RecursiveResolver(network, new DnsCache(1000), List.of(ip("10.0.0.1")), 53);
    }

    private LookupResult resolve(String name, int type) throws IOException {
        return new ValidatingResolver(recursive, List.of(anchor)).resolve(new Question(name, type));
    }

    private static List<String> data(LookupResult r) {
        return r.answers().stream().filter(rr -> rr.type() != RecordType.RRSIG).map(rr -> rr.data().toString()).toList();
    }

    @Test
    void signedAnswerIsAuthenticated() throws IOException {
        LookupResult r = resolve("www.example.test.", RecordType.A);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertEquals(List.of("192.0.2.80"), data(r));
        assertTrue(r.authenticated());
    }

    @Test
    void signedCnameChainIsAuthenticated() throws IOException {
        LookupResult r = resolve("alias.example.test.", RecordType.A);
        assertEquals(List.of("www.example.test.", "192.0.2.80"), data(r));
        assertTrue(r.authenticated());
    }

    @Test
    void provenNxdomainIsAuthenticated() throws IOException {
        LookupResult r = resolve("nope.example.test.", RecordType.A);
        assertEquals(Rcode.NXDOMAIN, r.rcode());
        assertTrue(r.authenticated());
    }

    @Test
    void provenNodataIsAuthenticated() throws IOException {
        LookupResult r = resolve("www.example.test.", RecordType.TXT);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.answers().isEmpty());
        assertTrue(r.authenticated());
    }

    @Test
    void wildcardExpansionIsProvenAndAuthenticated() throws IOException {
        LookupResult r = resolve("anything.wild.example.test.", RecordType.A);
        assertEquals(List.of("192.0.2.7"), data(r));
        assertEquals("anything.wild.example.test.", r.answers().getFirst().name());
        assertTrue(r.authenticated());
    }

    @Test
    void unsignedDelegationIsInsecureNotBogus() throws IOException {
        LookupResult r = resolve("www.insecure.test.", RecordType.A);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertEquals(List.of("192.0.2.99"), data(r));
        assertFalse(r.authenticated());
    }

    @Test
    void forgedAnswerBecomesServfail() throws IOException {
        network.tamper.put(ip("10.0.0.3"), DnssecTest::forgeAddress);
        LookupResult r = resolve("www.example.test.", RecordType.A);
        assertEquals(Rcode.SERVFAIL, r.rcode());
    }

    @Test
    void checkingDisabledReturnsTheForgedAnswerUnvalidated() throws IOException {
        network.tamper.put(ip("10.0.0.3"), DnssecTest::forgeAddress);
        LookupResult r = new ValidatingResolver(recursive, List.of(anchor))
                .resolve(new Question("www.example.test.", RecordType.A), true);
        assertEquals(List.of("203.0.113.66"), data(r));
        assertFalse(r.authenticated());
    }

    @Test
    void strippedSignaturesAreBogusInASignedZone() throws IOException {
        network.tamper.put(ip("10.0.0.3"), m -> m.toBuilder()
                .answers(m.answers().stream().filter(rr -> rr.type() != RecordType.RRSIG).toList()).build());
        assertEquals(Rcode.SERVFAIL, resolve("www.example.test.", RecordType.A).rcode());
    }

    @Test
    void strippedDenialProofIsBogus() throws IOException {
        network.tamper.put(ip("10.0.0.3"), m -> m.toBuilder().authority(m.authority().stream()
                .filter(rr -> rr.type() == RecordType.SOA).toList()).build());
        assertEquals(Rcode.SERVFAIL, resolve("nope.example.test.", RecordType.A).rcode());
    }

    @Test
    void wrongTrustAnchorFailsEverything() throws IOException, GeneralSecurityException {
        ResourceRecord other = new TestSigner(".", Crypto.ECDSAP256SHA256).ds();
        LookupResult r = new ValidatingResolver(recursive, List.of(other)).resolve(new Question("www.example.test.", RecordType.A));
        assertEquals(Rcode.SERVFAIL, r.rcode());
    }

    @Test
    void signaturesSurviveTheWireFormat() throws IOException {
        // a signed zone loads back from its own presentation format
        StringBuilder text = new StringBuilder();
        for (ResourceRecord rr : example.transferRecords().subList(0, example.transferRecords().size() - 1)) {
            text.append(rr.toString().replaceAll(" ; key id = \\d+", "")).append('\n');
        }
        try {
            Zone reloaded = ZoneParser.parse(text.toString(), "example.test.", "reloaded");
            assertEquals(example.recordCount(), reloaded.recordCount());
            network.add("10.0.0.3", reloaded);
        } catch (ZoneParseException e) {
            throw new AssertionError(e.getMessage() + "\n" + text, e);
        }
        assertTrue(resolve("www.example.test.", RecordType.A).authenticated());
    }

    @Test
    void dsQueryForTheRootDoesNotCrash() throws IOException {
        // The root has no parent to hold its DS. Found by fuzzing a related code path.
        LookupResult r = resolve(".", RecordType.DS);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.answers().isEmpty());
    }

    @Test
    void nsec3OwnedByTheRootIsIgnored() {
        // Fuzzer finding: an NSEC3 record owned by "." made the proof code throw.
        ResourceRecord odd = ResourceRecord.of(".", 300,
                new RData.NSEC3(1, 0, 0, new byte[0], new byte[20], java.util.Set.of(RecordType.A)));
        Denial denial = new Denial(List.of(odd), ".");
        assertEquals(Denial.Outcome.FAILED, denial.nameError("www.example.test."));
    }

    @Test
    void verifiedSignaturesAreRememberedButForgeriesNeverAre() throws GeneralSecurityException {
        TestSigner signer = new TestSigner("example.test.", Crypto.ECDSAP256SHA256);
        List<ResourceRecord> rrset = List.of(ResourceRecord.of("www.example.test.", 300, RData.A.parse("192.0.2.80")));
        RData.RRSIG sig = (RData.RRSIG) signer.signature(rrset).data();
        VerificationCache cache = new VerificationCache(100);

        assertTrue(cache.verify(signer.key, sig, rrset));
        assertEquals(0, cache.hits());
        assertTrue(cache.verify(signer.key, sig, rrset));
        assertEquals(1, cache.hits());

        List<ResourceRecord> forged = List.of(ResourceRecord.of("www.example.test.", 300, RData.A.parse("203.0.113.66")));
        assertFalse(cache.verify(signer.key, sig, forged));
        assertFalse(cache.verify(signer.key, sig, forged));
        TestSigner other = new TestSigner("example.test.", Crypto.ECDSAP256SHA256);
        assertFalse(cache.verify(other.key, sig, rrset), "a cached success is tied to the key that produced it");
        assertEquals(1, cache.hits());
    }

    @Test
    void nsec3HashMatchesRfc5155AppendixA() {
        byte[] salt = HexFormat.of().parseHex("aabbccdd");
        assertEquals("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom", RData.Base32Hex.encode(Denial.nsec3Hash("example.", salt, 12)));
        assertEquals("35mthgpgcu1qg68fab165klnsnk3dpvl", RData.Base32Hex.encode(Denial.nsec3Hash("a.example.", salt, 12)));
    }

    private static Message forgeAddress(Message m) {
        return m.toBuilder().answers(m.answers().stream()
                .map(rr -> rr.type() == RecordType.A ? ResourceRecord.of(rr.name(), rr.ttl(), RData.A.parse("203.0.113.66")) : rr)
                .toList()).build();
    }
}
