package axion.web;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import axion.dnssec.ValidatingResolver;
import axion.filter.BlockingFilter;
import axion.protocol.Rcode;
import axion.resolver.CoalescingResolver;
import axion.resolver.DnsCache;
import axion.resolver.NetworkTransport;
import axion.server.Notifier;
import axion.server.QueryHandler;
import axion.server.SecondaryZones;
import axion.server.Stats;
import axion.server.ZoneReloader;

/**
 * Everything the server counts, as Prometheus text and as JSON for the dashboard. Also samples
 * the counters once a second, keeping two minutes of history, so a freshly opened dashboard
 * shows recent traffic at once.
 */
public final class Metrics implements AutoCloseable {
    /** Seconds of history kept for the dashboard's charts. */
    public static final int HISTORY = 120;

    /** What there is to report on. Everything but {@code stats} may be null. */
    public record Sources(Stats stats, DnsCache cache, CoalescingResolver coalescing, ValidatingResolver validator,
                          NetworkTransport upstream, ZoneReloader zones, BlockingFilter blocking,
                          SecondaryZones secondaries, Notifier notifier, String version, String mode) {
        public Sources(Stats stats, DnsCache cache, CoalescingResolver coalescing, ValidatingResolver validator,
                       NetworkTransport upstream, ZoneReloader zones, String version, String mode) {
            this(stats, cache, coalescing, validator, upstream, zones, null, null, null, version, mode);
        }
    }

    /** One second of traffic: rate and latency percentiles estimated from the histogram. */
    public record Sample(long epochMillis, double qps, double p50Millis, double p99Millis) {}

    private final Sources s;
    private final ArrayDeque<Sample> history = new ArrayDeque<>();
    private ScheduledExecutorService sampler;
    private long lastQueries = -1;
    private long[] lastHistogram;
    private long lastNanos;

    public Metrics(Sources sources) {
        this.s = sources;
    }

    public synchronized void startSampling() {
        if (sampler != null) return;
        sampler = Executors.newSingleThreadScheduledExecutor(r -> Thread.ofPlatform().daemon().name("metrics").unstarted(r));
        sampler.scheduleAtFixedRate(this::sample, 0, 1, TimeUnit.SECONDS);
    }

    /** Takes one sample; public so tests can drive it without waiting. */
    public synchronized void sample() {
        long now = System.nanoTime();
        long queries = s.stats().queries();
        long[] histogram = s.stats().latencyHistogram();
        if (lastQueries >= 0) {
            double seconds = (now - lastNanos) / 1e9;
            long[] delta = new long[histogram.length];
            for (int i = 0; i < histogram.length; i++) delta[i] = histogram[i] - lastHistogram[i];
            history.addLast(new Sample(System.currentTimeMillis(), (queries - lastQueries) / seconds,
                    percentileMillis(delta, 0.50), percentileMillis(delta, 0.99)));
            while (history.size() > HISTORY) history.removeFirst();
        }
        lastQueries = queries;
        lastHistogram = histogram;
        lastNanos = now;
    }

    /**
     * A percentile from cumulative bucket counts, interpolating linearly inside the bucket it
     * falls in (as Prometheus's histogram_quantile does). NaN when there was no traffic.
     */
    static double percentileMillis(long[] cumulative, double q) {
        long total = cumulative[cumulative.length - 1];
        if (total == 0) return Double.NaN;
        double rank = q * total;
        double[] bounds = Stats.LATENCY_BUCKETS;
        for (int i = 0; i < cumulative.length; i++) {
            if (cumulative[i] >= rank) {
                if (i == bounds.length) return bounds[bounds.length - 1] * 1000; // in +Inf: report the last bound
                double lower = i == 0 ? 0 : bounds[i - 1];
                long below = i == 0 ? 0 : cumulative[i - 1];
                long inBucket = cumulative[i] - below;
                double fraction = inBucket == 0 ? 1 : (rank - below) / inBucket;
                return (lower + (bounds[i] - lower) * fraction) * 1000;
            }
        }
        return Double.NaN;
    }

    public synchronized List<Sample> history() {
        return new ArrayList<>(history);
    }

    // ---- Prometheus text exposition format 0.0.4 ----

    public String prometheus() {
        Stats st = s.stats();
        StringBuilder out = new StringBuilder(4096);
        help(out, "axion_build_info", "gauge", "Version of AxionDNS that is running.");
        out.append("axion_build_info{version=\"").append(label(s.version())).append("\"} 1\n");
        help(out, "axion_start_time_seconds", "gauge", "Start time of the server, in seconds since the epoch.");
        out.append("axion_start_time_seconds ").append(st.startedAt() / 1000).append('\n');

        help(out, "axion_queries_total", "counter", "Queries answered, by transport.");
        for (QueryHandler.Protocol p : QueryHandler.Protocol.values()) {
            out.append("axion_queries_total{protocol=\"").append(p.name().toLowerCase(Locale.ROOT)).append("\"} ")
                    .append(st.count(p)).append('\n');
        }
        help(out, "axion_responses_total", "counter", "Responses sent, by response code.");
        for (int rcode = 0; rcode < 16; rcode++) {
            long n = st.count(rcode);
            if (n > 0 || rcode <= Rcode.REFUSED) {
                out.append("axion_responses_total{rcode=\"").append(label(Rcode.toString(rcode))).append("\"} ").append(n).append('\n');
            }
        }
        help(out, "axion_query_duration_seconds", "histogram", "Time from receiving a query to having its response ready.");
        long[] histogram = st.latencyHistogram();
        for (int i = 0; i < Stats.LATENCY_BUCKETS.length; i++) {
            out.append("axion_query_duration_seconds_bucket{le=\"").append(number(Stats.LATENCY_BUCKETS[i])).append("\"} ")
                    .append(histogram[i]).append('\n');
        }
        out.append("axion_query_duration_seconds_bucket{le=\"+Inf\"} ").append(histogram[histogram.length - 1]).append('\n');
        out.append("axion_query_duration_seconds_sum ").append(number(st.totalSeconds())).append('\n');
        out.append("axion_query_duration_seconds_count ").append(histogram[histogram.length - 1]).append('\n');

        counter(out, "axion_authoritative_answers_total", "Answers given from a local zone (AA set).", st.authoritativeCount());
        counter(out, "axion_authenticated_answers_total", "Answers sent with AD set: DNSSEC-validated.", st.authenticatedCount());
        counter(out, "axion_malformed_queries_total", "Packets that could not be parsed.", st.malformedCount());
        counter(out, "axion_truncated_responses_total", "UDP responses truncated, telling the client to retry over TCP.", st.truncatedCount());
        counter(out, "axion_rate_limited_total", "UDP queries dropped by the per-client rate limit.", st.rateLimitedCount());

        if (s.blocking() != null) {
            counter(out, "axion_blocked_queries_total", "Queries answered from the blocklist instead of resolved.", st.blockedCount());
            help(out, "axion_blocklist_rules", "gauge", "Names blocked, and names allowed in spite of the blocklists.");
            out.append("axion_blocklist_rules{kind=\"block\"} ").append(s.blocking().size()).append('\n');
            out.append("axion_blocklist_rules{kind=\"allow\"} ").append(s.blocking().allowedSize()).append('\n');
            counter(out, "axion_blocklist_loads_total", "Blocklist files and URLs loaded successfully.", s.blocking().refreshes());
            counter(out, "axion_blocklist_load_failures_total", "Blocklist loads that failed (the last good copy stays in use).",
                    s.blocking().failures());
        }

        if (s.cache() != null) {
            help(out, "axion_cache_entries", "gauge", "RRsets in the cache.");
            out.append("axion_cache_entries ").append(s.cache().size()).append('\n');
            counter(out, "axion_cache_hits_total", "Cache lookups that found an answer.", s.cache().hits());
            counter(out, "axion_cache_misses_total", "Cache lookups that did not.", s.cache().misses());
        }
        if (s.coalescing() != null) {
            counter(out, "axion_coalesced_queries_total", "Lookups answered by joining an identical one already in flight.",
                    s.coalescing().coalescedCount());
        }
        if (s.validator() != null) {
            help(out, "axion_dnssec_validations_total", "counter", "DNSSEC validation outcomes.");
            out.append("axion_dnssec_validations_total{result=\"secure\"} ").append(s.validator().secureCount()).append('\n');
            out.append("axion_dnssec_validations_total{result=\"insecure\"} ").append(s.validator().insecureCount()).append('\n');
            out.append("axion_dnssec_validations_total{result=\"bogus\"} ").append(s.validator().bogusCount()).append('\n');
        }
        if (s.upstream() != null) {
            counter(out, "axion_upstream_queries_total", "Queries sent to other nameservers.", s.upstream().sentCount());
            counter(out, "axion_upstream_failures_total", "Upstream queries that timed out or failed.", s.upstream().failedCount());
            counter(out, "axion_upstream_tcp_retries_total", "Truncated upstream answers retried over TCP.", s.upstream().tcpRetryCount());
        }
        List<SecondaryZones.Status> secondaries = s.secondaries() == null ? List.of() : s.secondaries().statuses();
        if (s.zones() != null || !secondaries.isEmpty()) {
            help(out, "axion_zone_records", "gauge", "Records in each served zone.");
            if (s.zones() != null) {
                for (ZoneReloader.ZoneInfo z : s.zones().zones()) zoneLine(out, "axion_zone_records", z.origin(), "file", z.records());
            }
            for (SecondaryZones.Status z : secondaries) if (z.loaded()) zoneLine(out, "axion_zone_records", z.origin(), "secondary", z.records());
            help(out, "axion_zone_serial", "gauge", "SOA serial of each served zone.");
            if (s.zones() != null) {
                for (ZoneReloader.ZoneInfo z : s.zones().zones()) zoneLine(out, "axion_zone_serial", z.origin(), "file", z.serial());
            }
            for (SecondaryZones.Status z : secondaries) if (z.loaded()) zoneLine(out, "axion_zone_serial", z.origin(), "secondary", z.serial());
        }
        if (s.zones() != null) {
            counter(out, "axion_zone_reloads_total", "Successful zone reloads.", s.zones().reloads());
            counter(out, "axion_zone_reload_failures_total", "Zone reloads rejected because a file did not parse.", s.zones().failures());
        }
        if (s.secondaries() != null) {
            help(out, "axion_secondary_zone_up", "gauge", "1 if a copy of the secondary zone is being served, 0 if it is missing or expired.");
            for (SecondaryZones.Status z : secondaries) zoneLine(out, "axion_secondary_zone_up", z.origin(), null, z.loaded() ? 1 : 0);
            counter(out, "axion_zone_transfers_total", "Zone transfers (AXFR) received from primaries.", s.secondaries().transfers());
            counter(out, "axion_zone_transfer_failures_total", "Serial checks or transfers that failed.", s.secondaries().failures());
            counter(out, "axion_notify_received_total", "NOTIFY messages accepted from primaries.", s.secondaries().notifiesReceived());
            counter(out, "axion_notify_refused_total", "NOTIFY messages refused: an unknown zone or the wrong sender.",
                    s.secondaries().notifiesRefused());
        }
        if (s.notifier() != null) {
            counter(out, "axion_notify_sent_total", "NOTIFY messages sent to secondaries, retries included.", s.notifier().sent());
            counter(out, "axion_notify_acknowledged_total", "NOTIFY messages the secondary acknowledged.", s.notifier().acknowledged());
            counter(out, "axion_notify_failed_total", "NOTIFY messages given up on or refused.", s.notifier().failed());
        }
        Runtime rt = Runtime.getRuntime();
        help(out, "axion_memory_used_bytes", "gauge", "Heap memory in use.");
        out.append("axion_memory_used_bytes ").append(rt.totalMemory() - rt.freeMemory()).append('\n');
        return out.toString();
    }

    private static void zoneLine(StringBuilder out, String metric, String zone, String source, long value) {
        out.append(metric).append("{zone=\"").append(label(zone)).append('"');
        if (source != null) out.append(",source=\"").append(source).append('"');
        out.append("} ").append(value).append('\n');
    }

    private static void help(StringBuilder out, String name, String type, String help) {
        out.append("# HELP ").append(name).append(' ').append(help).append('\n');
        out.append("# TYPE ").append(name).append(' ').append(type).append('\n');
    }

    private static void counter(StringBuilder out, String name, String help, long value) {
        help(out, name, "counter", help);
        out.append(name).append(' ').append(value).append('\n');
    }

    /** Escapes a label value: backslash, double quote and newline (zone names may contain any byte). */
    static String label(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    private static String number(double v) {
        if (v == Math.rint(v) && Math.abs(v) < 1e15) return Long.toString((long) v);
        return java.math.BigDecimal.valueOf(v).stripTrailingZeros().toPlainString(); // 0.0001, not 1.0E-4
    }

    // ---- JSON for the dashboard ----

    public String json() {
        Stats st = s.stats();
        Json j = new Json();
        j.begin();
        j.field("version", s.version()).field("mode", s.mode())
                .field("startedAt", st.startedAt()).field("now", System.currentTimeMillis())
                .field("queries", st.queries()).field("authoritative", st.authoritativeCount())
                .field("authenticated", st.authenticatedCount()).field("malformed", st.malformedCount())
                .field("truncated", st.truncatedCount()).field("rateLimited", st.rateLimitedCount());

        j.key("protocols").begin();
        for (QueryHandler.Protocol p : QueryHandler.Protocol.values()) j.field(p.name().toLowerCase(Locale.ROOT), st.count(p));
        j.end();
        j.key("rcodes").begin();
        for (int rcode = 0; rcode < 16; rcode++) {
            if (st.count(rcode) > 0) j.field(Rcode.toString(rcode), st.count(rcode));
        }
        j.end();

        j.key("cache");
        if (s.cache() == null) j.nullValue();
        else j.begin().field("entries", s.cache().size()).field("hits", s.cache().hits()).field("misses", s.cache().misses()).end();
        j.key("coalesced");
        if (s.coalescing() == null) j.nullValue(); else j.value(s.coalescing().coalescedCount());
        j.key("dnssec");
        if (s.validator() == null) j.nullValue();
        else j.begin().field("secure", s.validator().secureCount()).field("insecure", s.validator().insecureCount())
                .field("bogus", s.validator().bogusCount()).end();
        j.key("upstream");
        if (s.upstream() == null) j.nullValue();
        else j.begin().field("sent", s.upstream().sentCount()).field("failed", s.upstream().failedCount())
                .field("tcpRetries", s.upstream().tcpRetryCount()).end();

        j.key("blocking");
        if (s.blocking() == null) j.nullValue();
        else {
            j.begin().field("mode", s.blocking().mode().name().toLowerCase(Locale.ROOT)).field("blocked", st.blockedCount())
                    .field("rules", s.blocking().size()).field("allowed", s.blocking().allowedSize())
                    .field("failures", s.blocking().failures());
            j.key("sources").beginArray();
            for (BlockingFilter.SourceStatus src : s.blocking().sources()) {
                j.begin().field("source", src.source()).field("allowlist", src.allowlist()).field("rules", src.rules())
                        .field("loadedAt", src.loadedAt()).field("error", src.error()).end();
            }
            j.endArray();
            j.key("top").beginArray();
            for (Stats.NameCount n : st.topBlocked(10)) j.begin().field("name", n.name()).field("count", n.count()).end();
            j.endArray();
            j.end();
        }

        j.key("zones").beginArray();
        if (s.zones() != null) {
            for (ZoneReloader.ZoneInfo z : s.zones().zones()) {
                j.begin().field("origin", z.origin()).field("serial", z.serial()).field("records", z.records())
                        .field("source", "file").field("file", z.file()).end();
            }
        }
        if (s.secondaries() != null) {
            for (SecondaryZones.Status z : s.secondaries().statuses()) {
                j.begin().field("origin", z.origin()).field("serial", z.serial()).field("records", z.records())
                        .field("source", "secondary").field("primary", z.primary()).field("loaded", z.loaded())
                        .field("lastTransfer", z.lastTransferMillis()).field("lastCheck", z.lastCheckMillis())
                        .field("expiresAt", z.expiresAtMillis()).field("error", z.lastError())
                        .field("transfers", z.transfers()).field("failures", z.failures()).end();
            }
        }
        j.endArray();
        j.key("notify");
        if (s.secondaries() == null && s.notifier() == null) j.nullValue();
        else {
            j.begin();
            if (s.secondaries() != null) {
                j.field("received", s.secondaries().notifiesReceived()).field("refused", s.secondaries().notifiesRefused());
            }
            if (s.notifier() != null) {
                j.field("targets", s.notifier().targets()).field("sent", s.notifier().sent())
                        .field("acknowledged", s.notifier().acknowledged()).field("failed", s.notifier().failed());
            }
            j.end();
        }
        j.key("reload");
        if (s.zones() == null) j.nullValue();
        else j.begin().field("count", s.zones().reloads()).field("failures", s.zones().failures())
                .field("last", s.zones().lastReloadMillis()).field("error", s.zones().lastError()).end();

        j.key("history").beginArray();
        for (Sample h : history()) {
            j.begin().field("t", h.epochMillis()).field("qps", h.qps()).field("p50", h.p50Millis())
                    .field("p99", h.p99Millis()).end();
        }
        j.endArray();
        j.key("topNames").beginArray();
        for (Stats.NameCount n : st.topNames(10)) j.begin().field("name", n.name()).field("count", n.count()).end();
        j.endArray();
        j.key("recent").beginArray();
        for (Stats.QueryEntry q : st.recentQueries()) {
            j.begin().field("t", q.epochMillis()).field("client", q.client()).field("protocol", q.protocol())
                    .field("name", q.name()).field("type", q.type()).field("rcode", q.rcode())
                    .field("answers", q.answers()).field("aa", q.authoritative()).field("ad", q.authenticated())
                    .field("blocked", q.blocked()).field("ms", q.millis()).end();
        }
        j.endArray();
        j.end();
        return j.toString();
    }

    @Override
    public synchronized void close() {
        if (sampler != null) sampler.shutdownNow();
    }
}
