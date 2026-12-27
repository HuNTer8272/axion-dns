package axion.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.List;

import com.code_intelligence.jazzer.junit.FuzzTest;

import axion.protocol.Message;
import axion.protocol.MessageFormatException;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/**
 * Feeds raw packets to the full query path: parse, zone lookup (wildcards, CNAMEs, referrals),
 * EDNS, truncation and AXFR. It must never throw, every reply must be valid DNS with the
 * request's ID, and UDP replies must fit the size the client allowed.
 */
class QueryHandlerFuzzTest {
    private static final String ZONE = """
            $ORIGIN example.test.
            $TTL 3600
            @        SOA   ns1 hostmaster 1 7200 3600 1209600 300
            @        NS    ns1
            @        MX    10 mail
            ns1      A     192.0.2.53
            mail     A     192.0.2.25
            www      A     192.0.2.80
                     AAAA  2001:db8::80
            alias    CNAME www
            loop1    CNAME loop2
            loop2    CNAME loop1
            *.wild   A     192.0.2.7
            *.wild   TXT   "%s"
            sub      NS    ns.sub
            ns.sub   A     192.0.2.99
            """.formatted("x".repeat(250));

    private static final QueryHandler HANDLER;
    private static final InetAddress CLIENT = InetAddress.getLoopbackAddress();

    static {
        try {
            HANDLER = new QueryHandler(List.of(ZoneParser.parse(ZONE, null, "fuzz")), null,
                    a -> false, a -> true, new Stats());
        } catch (ZoneParseException e) {
            throw new ExceptionInInitializerError(e);
        }
        java.util.logging.Logger.getLogger(QueryHandler.class.getName()).setLevel(java.util.logging.Level.OFF);
    }

    @FuzzTest(maxDuration = "2m")
    void everyPacketGetsAValidReplyOrNone(byte[] packet) {
        for (QueryHandler.Protocol protocol : List.of(QueryHandler.Protocol.UDP, QueryHandler.Protocol.TCP)) {
            for (byte[] reply : HANDLER.handleStream(packet, CLIENT, protocol)) {
                Message response = Message.parse(reply); // throws if we produced invalid DNS
                assertTrue(response.header().response(), "replies have QR set");
                if (packet.length >= 2) {
                    assertEquals(((packet[0] & 0xFF) << 8) | (packet[1] & 0xFF), response.id(), "reply ID matches");
                }
                if (protocol == QueryHandler.Protocol.UDP) {
                    int limit = 512;
                    try {
                        limit = Math.max(512, Message.parse(packet).maxUdpPayload());
                    } catch (MessageFormatException e) {
                        // FORMERR replies are tiny anyway
                    }
                    assertTrue(reply.length <= limit, "UDP reply of " + reply.length + " bytes exceeds " + limit);
                }
            }
        }
    }
}
