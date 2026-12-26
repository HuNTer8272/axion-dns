package axion.zone;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;

/** Wildcard matching as RFC 4592 defines it, closest encloser and all. */
class WildcardTest {
    static final String ZONE = """
            $ORIGIN example.test.
            $TTL 1h
            @            SOA   ns1 hostmaster 1 2h 1h 2w 5m
            @            NS    ns1
            ns1          A     192.0.2.53
            *            A     192.0.2.1
            *            MX    10 mail
            mail         A     192.0.2.25
            *.apps       CNAME lb
            lb           A     192.0.2.80
            host.apps    A     192.0.2.81
            sub.*.odd    TXT   "below a wildcard"
            """;

    static Zone zone;

    @BeforeAll
    static void load() throws ZoneParseException {
        zone = ZoneParser.parse(ZONE, null, "wild.zone");
    }

    private static List<String> data(List<ResourceRecord> records) {
        return records.stream().map(rr -> rr.data().toString()).toList();
    }

    @Test
    void synthesisesUnderTheNameThatWasAsked() {
        LookupResult r = zone.lookup("anything.example.test.", RecordType.A);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertEquals(List.of("192.0.2.1"), data(r.answers()));
        assertEquals("anything.example.test.", r.answers().getFirst().name());
    }

    @Test
    void matchesSeveralLabelsDeep() {
        LookupResult r = zone.lookup("a.b.c.example.test.", RecordType.MX);
        assertEquals(List.of("10 mail.example.test."), data(r.answers()));
        assertEquals(List.of("192.0.2.25"), data(r.additional()));
    }

    @Test
    void existingNamesBeatTheWildcard() {
        assertEquals(List.of("192.0.2.25"), data(zone.lookup("mail.example.test.", RecordType.A).answers()));
    }

    @Test
    void existingNameWithoutTheTypeIsNodataNotWildcard() {
        LookupResult r = zone.lookup("mail.example.test.", RecordType.MX);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.answers().isEmpty());
    }

    @Test
    void wildcardWithoutTheTypeIsNodata() {
        LookupResult r = zone.lookup("nothing.example.test.", RecordType.TXT);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.answers().isEmpty());
        assertEquals(RecordType.SOA, r.authority().getFirst().type());
    }

    @Test
    void wildcardCnameIsFollowed() {
        LookupResult r = zone.lookup("shop.apps.example.test.", RecordType.A);
        assertEquals(List.of("lb.example.test.", "192.0.2.80"), data(r.answers()));
        assertEquals("shop.apps.example.test.", r.answers().getFirst().name());
    }

    @Test
    void closestEncloserBlocksTheWildcardAboveIt() {
        // host.apps exists, so *.apps does not apply below it and neither does *: NXDOMAIN.
        assertEquals(Rcode.NXDOMAIN, zone.lookup("x.host.apps.example.test.", RecordType.A).rcode());
    }

    @Test
    void emptyNonTerminalStopsTheWildcard() {
        // odd and *.odd exist only as ancestors of sub.*.odd, so they are empty non-terminals.
        LookupResult r = zone.lookup("odd.example.test.", RecordType.A);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.answers().isEmpty());
    }

    @Test
    void literalAsteriskMatchesItself() {
        assertEquals(List.of("192.0.2.1"), data(zone.lookup("*.example.test.", RecordType.A).answers()));
    }
}
