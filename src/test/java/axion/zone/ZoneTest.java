package axion.zone;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;

class ZoneTest {
    static final String ZONE = """
            $ORIGIN example.test.
            $TTL 1h
            @          IN SOA ns1 hostmaster (
                              2026122701 ; serial
                              2h 1h 2w 5m )
                       NS    ns1
                       MX    10 mail
            ns1        A     192.0.2.53
            mail       A     192.0.2.25
            www   300  IN A  192.0.2.80
                       AAAA  2001:db8::80
            alias      CNAME www
            loop1      CNAME loop2
            loop2      CNAME loop1
            outside    CNAME www.elsewhere.test.
            a.b.deep   TXT   "deep \\"quoted\\" name" "second"
            sub        NS    ns.sub
            ns.sub     A     192.0.2.99
            """;

    static Zone zone;

    @BeforeAll
    static void load() throws ZoneParseException {
        zone = ZoneParser.parse(ZONE, null, "test.zone");
    }

    private static List<String> data(List<ResourceRecord> records) {
        return records.stream().map(rr -> rr.data().toString()).toList();
    }

    @Test
    void parsesDirectivesParenthesesAndTtlUnits() {
        assertEquals("example.test.", zone.origin());
        RData.SOA soa = (RData.SOA) zone.soa().data();
        assertEquals(2026122701L, soa.serial());
        assertEquals(7200, soa.refresh());
        assertEquals(1209600, soa.expire());
        assertEquals(300, soa.minimum());
        assertEquals(3600, zone.soa().ttl());
    }

    @Test
    void answersAuthoritatively() {
        LookupResult r = zone.lookup("www.example.test.", RecordType.A);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.authoritative());
        assertEquals(List.of("192.0.2.80"), data(r.answers()));
        assertEquals(300, r.answers().getFirst().ttl());
    }

    @Test
    void blankOwnerInheritsThePreviousName() {
        LookupResult r = zone.lookup("www.example.test.", RecordType.AAAA);
        assertEquals(List.of("2001:db8:0:0:0:0:0:80"), data(r.answers()));
        assertEquals(3600, r.answers().getFirst().ttl());
    }

    @Test
    void lookupIgnoresCase() {
        assertEquals(1, zone.lookup("WWW.EXAMPLE.TEST.", RecordType.A).answers().size());
    }

    @Test
    void followsCnamesInsideTheZone() {
        LookupResult r = zone.lookup("alias.example.test.", RecordType.A);
        assertEquals(List.of("www.example.test.", "192.0.2.80"), data(r.answers()));
    }

    @Test
    void cnameQueryReturnsTheCnameItself() {
        LookupResult r = zone.lookup("alias.example.test.", RecordType.CNAME);
        assertEquals(List.of("www.example.test."), data(r.answers()));
    }

    @Test
    void stopsAtCnamesThatLeaveTheZone() {
        LookupResult r = zone.lookup("outside.example.test.", RecordType.A);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertEquals(List.of("www.elsewhere.test."), data(r.answers()));
    }

    @Test
    void detectsCnameLoops() {
        assertEquals(Rcode.SERVFAIL, zone.lookup("loop1.example.test.", RecordType.A).rcode());
    }

    @Test
    void missingNameIsNxdomainWithNegativeTtl() {
        LookupResult r = zone.lookup("nope.example.test.", RecordType.A);
        assertEquals(Rcode.NXDOMAIN, r.rcode());
        assertTrue(r.answers().isEmpty());
        assertEquals(RecordType.SOA, r.authority().getFirst().type());
        assertEquals(300, r.authority().getFirst().ttl()); // min(SOA TTL, SOA minimum)
    }

    @Test
    void missingTypeIsNodata() {
        LookupResult r = zone.lookup("www.example.test.", RecordType.MX);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertTrue(r.answers().isEmpty());
        assertEquals(RecordType.SOA, r.authority().getFirst().type());
    }

    @Test
    void emptyNonTerminalIsNotNxdomain() {
        assertEquals(Rcode.NOERROR, zone.lookup("b.deep.example.test.", RecordType.A).rcode());
        assertEquals(Rcode.NOERROR, zone.lookup("deep.example.test.", RecordType.A).rcode());
    }

    @Test
    void parsesQuotedTxtStrings() {
        LookupResult r = zone.lookup("a.b.deep.example.test.", RecordType.TXT);
        assertEquals(List.of("deep \"quoted\" name", "second"), ((RData.TXT) r.answers().getFirst().data()).strings());
    }

    @Test
    void delegationGivesAReferralWithGlue() {
        LookupResult r = zone.lookup("host.sub.example.test.", RecordType.A);
        assertEquals(Rcode.NOERROR, r.rcode());
        assertFalse(r.authoritative());
        assertTrue(r.answers().isEmpty());
        assertEquals(List.of("ns.sub.example.test."), data(r.authority()));
        assertEquals(List.of("192.0.2.99"), data(r.additional()));
    }

    @Test
    void mxAnswersCarryTheMailHostAddress() {
        LookupResult r = zone.lookup("example.test.", RecordType.MX);
        assertEquals(List.of("10 mail.example.test."), data(r.answers()));
        assertEquals(List.of("192.0.2.25"), data(r.additional()));
    }

    @Test
    void namesOutsideTheZoneAreNotContained() {
        assertTrue(zone.contains("deep.down.example.test."));
        assertFalse(zone.contains("example.com."));
        assertFalse(zone.contains("test."));
    }

    @Test
    void rejectsCnameNextToOtherData() {
        String text = "$ORIGIN x.test.\n$TTL 60\n@ SOA ns h 1 1 1 1 1\n@ NS ns\nns A 192.0.2.1\nns CNAME other\n";
        ZoneParseException e = assertThrows(ZoneParseException.class, () -> ZoneParser.parse(text, null, "bad.zone"));
        assertTrue(e.getMessage().contains("CNAME"), e.getMessage());
    }

    @Test
    void reportsTheLineOfABadAddress() {
        String text = "$ORIGIN x.test.\n$TTL 60\n@ SOA ns h 1 1 1 1 1\n@ NS ns\nns A 192.0.2.300\n";
        ZoneParseException e = assertThrows(ZoneParseException.class, () -> ZoneParser.parse(text, null, "bad.zone"));
        assertEquals(5, e.line());
    }

    @Test
    void requiresTheSoaFirst() {
        String text = "$ORIGIN x.test.\n$TTL 60\nns A 192.0.2.1\n";
        assertThrows(ZoneParseException.class, () -> ZoneParser.parse(text, null, "bad.zone"));
    }

    @Test
    void rejectsUnbalancedParentheses() {
        String text = "$ORIGIN x.test.\n$TTL 60\n@ SOA ns h ( 1 1 1 1 1\n";
        assertThrows(ZoneParseException.class, () -> ZoneParser.parse(text, null, "bad.zone"));
    }

    @Test
    void ttlUnitsAddUp() {
        assertEquals(5400, ZoneParser.parseTtl("1h30m"));
        assertEquals(1209600, ZoneParser.parseTtl("2w"));
        assertThrows(IllegalArgumentException.class, () -> ZoneParser.parseTtl("1y"));
    }
}
