package axion.zone;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;

/**
 * Fuzzes the zone file parser and then the lookup algorithm on whatever zone came out. Bad zone
 * files must be rejected with a {@link ZoneParseException}, never a crash, and lookups in a zone
 * that loaded must always return an answer.
 */
class ZoneParserFuzzTest {
    private static final String HEADER = """
            $ORIGIN example.test.
            $TTL 300
            @ SOA ns1 hostmaster 1 7200 3600 1209600 300
            @ NS ns1
            """;

    @FuzzTest(maxDuration = "2m")
    void parserRejectsOrLoadsAndLookupsAlwaysAnswer(FuzzedDataProvider data) {
        boolean withHeader = data.consumeBoolean();
        String qname = data.consumeString(80);
        int qtype = data.consumeInt(0, 65_535);
        String body = data.consumeRemainingAsString();
        Zone zone;
        try {
            zone = ZoneParser.parse(withHeader ? HEADER + body : body, null, "fuzz");
        } catch (ZoneParseException e) {
            return;
        }
        zone.transferRecords();
        zone.lookup(zone.origin(), qtype);
        String name = qname.isEmpty() || !qname.matches("[a-z0-9*.-]{1,80}") ? "x" : qname;
        try {
            name = axion.protocol.Names.resolve(name, zone.origin());
            axion.protocol.Names.toWireLabels(name);
        } catch (IllegalArgumentException e) {
            return; // not a valid name to ask about
        }
        if (zone.contains(name)) zone.lookup(name, qtype);
    }
}
