package axion.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.junit.jupiter.api.Test;

import axion.protocol.Question;
import axion.protocol.RecordType;
import axion.server.DnsServer;
import axion.server.QueryHandler;
import axion.server.RateLimiter;
import axion.server.Stats;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

class LoadGeneratorTest {
    private static final String ZONE = """
            $ORIGIN example.test.
            $TTL 3600
            @     SOA  ns1 hostmaster 1 7200 3600 1209600 300
            @     NS   ns1
            ns1   A    192.0.2.53
            www   A    192.0.2.80
            """;

    @Test
    void measuresARealServer() throws IOException, ZoneParseException, InterruptedException {
        Logger.getLogger(QueryHandler.class.getName()).setLevel(Level.WARNING);
        QueryHandler handler = new QueryHandler(List.of(ZoneParser.parse(ZONE, null, "bench")), null, a -> false, new Stats());
        DnsServer server = new DnsServer(handler, RateLimiter.unlimited(), new Stats());
        server.start(InetAddress.getLoopbackAddress(), 0);
        try {
            LoadGenerator.Result result = LoadGenerator.run(new LoadGenerator.Config(server.address(),
                    List.of(new Question("www.example.test.", RecordType.A), new Question("nope.example.test.", RecordType.A)),
                    4, Duration.ofMillis(200), Duration.ofSeconds(1), Duration.ofSeconds(1), false));

            assertTrue(result.received() > 100, result.report());
            assertEquals(result.received(), result.latencies().length);
            assertEquals(0, result.timeouts());
            assertTrue(result.rcodes().containsKey("NOERROR") && result.rcodes().containsKey("NXDOMAIN"), result.report());
            assertTrue(result.percentile(50) <= result.percentile(99));
            assertTrue(result.percentile(99) <= result.percentile(100));
            assertTrue(result.qps() > 0);
        } finally {
            server.close();
        }
    }

    @Test
    void percentilesOfAKnownDistribution() {
        long[] latencies = new long[100];
        for (int i = 0; i < 100; i++) latencies[i] = (i + 1) * 1000L;
        LoadGenerator.Result r = new LoadGenerator.Result(100, 100, 0, Map.of(), Duration.ofSeconds(1), latencies);
        assertEquals(50_000, r.percentile(50));
        assertEquals(99_000, r.percentile(99));
        assertEquals(100_000, r.percentile(100));
        assertEquals(1_000, r.percentile(0));
        assertEquals(100.0, r.qps(), 1e-9);
    }
}
