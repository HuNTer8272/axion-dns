package axion.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import axion.filter.BlockingFilter;
import axion.protocol.Message;
import axion.protocol.RecordType;
import axion.server.QueryHandler;
import axion.server.Stats;

class MetricsTest {
    private static final Pattern SAMPLE = Pattern.compile(
            "^[a-zA-Z_:][a-zA-Z0-9_:]*(\\{([a-zA-Z_][a-zA-Z0-9_]*=\"([^\"\\\\\\n]|\\\\.)*\",?)*\\})? -?[0-9.]+(E-?[0-9]+)?$");

    @Test
    void percentileInterpolatesInsideTheBucket() {
        // 100 queries: 50 under 0.1 ms, 50 between 0.1 and 0.25 ms.
        long[] cumulative = new long[Stats.LATENCY_BUCKETS.length + 1];
        cumulative[0] = 50;
        for (int i = 1; i < cumulative.length; i++) cumulative[i] = 100;
        assertEquals(0.1, Metrics.percentileMillis(cumulative, 0.50), 1e-9);
        assertEquals(0.247, Metrics.percentileMillis(cumulative, 0.99), 1e-9);
        assertTrue(Double.isNaN(Metrics.percentileMillis(new long[cumulative.length], 0.5)));
    }

    @Test
    void prometheusOutputIsWellFormed() {
        Stats stats = new Stats();
        Metrics metrics = new Metrics(new Metrics.Sources(stats, null, null, null, null, null, "1.2.3", "test"));
        String text = metrics.prometheus();
        long previous = -1;
        for (String line : text.split("\n")) {
            if (line.startsWith("# HELP ") || line.startsWith("# TYPE ")) continue;
            assertTrue(SAMPLE.matcher(line).matches(), "not a Prometheus sample: " + line);
            if (line.startsWith("axion_query_duration_seconds_bucket")) {
                long v = Long.parseLong(line.substring(line.lastIndexOf(' ') + 1));
                assertTrue(v >= previous, "buckets must be cumulative");
                previous = v;
            }
        }
        assertTrue(text.contains("axion_build_info{version=\"1.2.3\"} 1"));
        assertTrue(text.contains("axion_query_duration_seconds_bucket{le=\"0.0001\"}"), "plain decimals, not 1.0E-4");
        assertTrue(text.contains("axion_query_duration_seconds_bucket{le=\"+Inf\"}"));
    }

    @Test
    void blockingIsReported() {
        Stats stats = new Stats();
        BlockingFilter filter = BlockingFilter.of("0.0.0.0 ads.example\n0.0.0.0 t.example\n", BlockingFilter.Mode.NULL);
        QueryHandler handler = new QueryHandler(List.of(), q -> { throw new AssertionError("resolved " + q); },
                a -> true, stats);
        handler.setBlocking(filter);
        handler.handle(Message.query(1, "ads.example", RecordType.A, true).encode(),
                InetAddress.getLoopbackAddress(), QueryHandler.Protocol.UDP);
        Metrics metrics = new Metrics(new Metrics.Sources(stats, null, null, null, null, null, filter, null, null, "1", "test"));
        String text = metrics.prometheus();
        for (String line : text.split("\n")) {
            if (!line.startsWith("#")) assertTrue(SAMPLE.matcher(line).matches(), "not a Prometheus sample: " + line);
        }
        assertTrue(text.contains("axion_blocked_queries_total 1"), text);
        assertTrue(text.contains("axion_blocklist_rules{kind=\"block\"} 2"), text);
        String json = metrics.json();
        assertTrue(json.contains("\"blocking\":{\"mode\":\"null\",\"blocked\":1,\"rules\":2"), json);
        assertTrue(json.contains("\"top\":[{\"name\":\"ads.example.\",\"count\":1}]"), json);
        assertTrue(json.contains("\"blocked\":true"), json);
    }

    @Test
    void labelValuesAreEscaped() {
        assertEquals("a\\\"b\\\\c\\nd", Metrics.label("a\"b\\c\nd"));
    }

    @Test
    void historyCollectsOneSampleASecond() {
        Metrics metrics = new Metrics(new Metrics.Sources(new Stats(), null, null, null, null, null, "dev", "test"));
        metrics.sample();
        assertEquals(0, metrics.history().size()); // the first call only sets the baseline
        metrics.sample();
        metrics.sample();
        assertEquals(2, metrics.history().size());
        @SuppressWarnings("unchecked")
        Map<String, Object> json = (Map<String, Object>) MiniJson.parse(metrics.json());
        assertEquals(2, ((List<?>) json.get("history")).size());
        assertEquals("dev", json.get("version"));
    }

    @Test
    void jsonEscapesEverythingAQueryNameCanHold() {
        String nasty = "<script>alert(\"x\")</script>\\\u0000\u001f\u2028end";
        Json j = new Json().begin().field("name", nasty).field("n", Double.NaN).end();
        String out = j.toString();
        assertTrue(!out.contains("<script>"), "angle brackets are escaped: " + out);
        @SuppressWarnings("unchecked")
        Map<String, Object> parsed = (Map<String, Object>) MiniJson.parse(out);
        assertEquals(nasty, parsed.get("name"));
        assertEquals(null, parsed.get("n"));
    }
}
