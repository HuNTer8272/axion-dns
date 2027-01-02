package axion.server;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;

import axion.protocol.Names;
import axion.protocol.Rcode;
import axion.protocol.RecordType;

/**
 * Counters for the server, cheap enough to bump on every packet: lock-free adders for the
 * totals and the latency histogram, plus a short synchronized append for the recent-query log
 * and the top-names table.
 */
public final class Stats {
    /** Upper bounds of the latency histogram buckets, in seconds (Prometheus convention). */
    public static final double[] LATENCY_BUCKETS = {
            0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5};
    private static final long[] BUCKET_NANOS = new long[LATENCY_BUCKETS.length];
    static {
        for (int i = 0; i < LATENCY_BUCKETS.length; i++) BUCKET_NANOS[i] = Math.round(LATENCY_BUCKETS[i] * 1e9);
    }

    /** Recent queries kept for the dashboard. */
    public static final int RECENT = 100;
    /** Names tracked for the top-names table; past this, counts are halved and the rare ones dropped. */
    private static final int MAX_TRACKED_NAMES = 2_000;

    /** One answered query, as shown in the dashboard's live log. */
    public record QueryEntry(long epochMillis, String client, String protocol, String name, String type,
                             String rcode, int answers, boolean authoritative, boolean authenticated, boolean blocked,
                             double millis) {}

    public record NameCount(String name, long count) {}

    private final long startedAt = System.currentTimeMillis();
    private final LongAdder queries = new LongAdder();
    private final LongAdder totalNanos = new LongAdder();
    private final LongAdder malformed = new LongAdder();
    private final LongAdder truncated = new LongAdder();
    private final LongAdder rateLimited = new LongAdder();
    private final LongAdder authoritative = new LongAdder();
    private final LongAdder authenticated = new LongAdder();
    private final LongAdder blocked = new LongAdder();
    private final AtomicLongArray byRcode = new AtomicLongArray(16);
    private final AtomicLongArray byProtocol = new AtomicLongArray(QueryHandler.Protocol.values().length);
    private final LongAdder[] latencyBuckets = new LongAdder[LATENCY_BUCKETS.length + 1]; // last one is +Inf

    /** Raw facts about a query; turned into strings only when someone looks (most never are). */
    private record Raw(long epochMillis, InetAddress client, QueryHandler.Protocol protocol, String name, int type,
                       int rcode, int answers, boolean aa, boolean ad, boolean blocked, long nanos) {}

    private final AtomicReferenceArray<Raw> recent = new AtomicReferenceArray<>(RECENT);
    private final AtomicLong recentCount = new AtomicLong();
    private final ConcurrentHashMap<String, LongAdder> names = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, LongAdder> blockedNames = new ConcurrentHashMap<>();

    public Stats() {
        for (int i = 0; i < latencyBuckets.length; i++) latencyBuckets[i] = new LongAdder();
    }

    /** Counts an answered query without detail (used for zone transfers). */
    void answered(int rcode, long nanos) {
        queries.increment();
        totalNanos.add(nanos);
        byRcode.incrementAndGet(rcode & 0xF);
        latencyBuckets[bucket(nanos)].increment();
    }

    void answered(QueryHandler.Protocol protocol, InetAddress client, String name, int type, int rcode, int answers,
                  boolean aa, boolean ad, long nanos) {
        answered(protocol, client, name, type, rcode, answers, aa, ad, false, nanos);
    }

    void answered(QueryHandler.Protocol protocol, InetAddress client, String name, int type, int rcode, int answers,
                  boolean aa, boolean ad, boolean wasBlocked, long nanos) {
        answered(rcode, nanos);
        byProtocol.incrementAndGet(protocol.ordinal());
        if (aa) authoritative.increment();
        if (ad) authenticated.increment();
        // Lock-free: a slot index from one atomic increment, and a concurrent map for the names.
        long slot = recentCount.getAndIncrement();
        recent.set((int) (slot % RECENT), new Raw(System.currentTimeMillis(), client, protocol, name, type, rcode,
                answers, aa, ad, wasBlocked, nanos));
        count(names, name);
        if (wasBlocked) {
            blocked.increment();
            count(blockedNames, name);
        }
    }

    private void count(ConcurrentHashMap<String, LongAdder> map, String name) {
        LongAdder count = map.get(name);
        if (count == null) {
            if (map.size() >= MAX_TRACKED_NAMES) decay(map);
            count = map.computeIfAbsent(Names.key(name), k -> new LongAdder());
        }
        count.increment();
    }

    /**
     * Keeps memory bounded under a random-name flood: halves every count and forgets the names
     * that reach zero. Rare, so a lock here costs nothing on the normal path.
     */
    private synchronized void decay(ConcurrentHashMap<String, LongAdder> map) {
        if (map.size() < MAX_TRACKED_NAMES) return; // another thread already did it
        map.forEach((k, c) -> {
            long half = c.sum() / 2;
            c.reset();
            c.add(half);
        });
        map.values().removeIf(c -> c.sum() == 0);
    }

    private static int bucket(long nanos) {
        for (int i = 0; i < BUCKET_NANOS.length; i++) {
            if (nanos <= BUCKET_NANOS[i]) return i;
        }
        return BUCKET_NANOS.length;
    }

    void malformed() {
        malformed.increment();
    }

    void truncated() {
        truncated.increment();
    }

    void rateLimited() {
        rateLimited.increment();
    }

    public long queries() {
        return queries.sum();
    }

    public long count(int rcode) {
        return byRcode.get(rcode & 0xF);
    }

    public long count(QueryHandler.Protocol protocol) {
        return byProtocol.get(protocol.ordinal());
    }

    public long rateLimitedCount() {
        return rateLimited.sum();
    }

    public long malformedCount() {
        return malformed.sum();
    }

    public long truncatedCount() {
        return truncated.sum();
    }

    public long authoritativeCount() {
        return authoritative.sum();
    }

    public long authenticatedCount() {
        return authenticated.sum();
    }

    /** Queries answered from the blocklist instead of being resolved. */
    public long blockedCount() {
        return blocked.sum();
    }

    public double totalSeconds() {
        return totalNanos.sum() / 1e9;
    }

    public long startedAt() {
        return startedAt;
    }

    /** Cumulative counts per latency bucket, ending with the +Inf bucket (equal to all queries counted). */
    public long[] latencyHistogram() {
        long[] out = new long[latencyBuckets.length];
        long running = 0;
        for (int i = 0; i < latencyBuckets.length; i++) {
            running += latencyBuckets[i].sum();
            out[i] = running;
        }
        return out;
    }

    /** The most recent queries, newest first. */
    public List<QueryEntry> recentQueries() {
        List<Raw> raw = new ArrayList<>();
        for (int i = 0; i < RECENT; i++) {
            Raw r = recent.get(i);
            if (r != null) raw.add(r);
        }
        raw.sort(Comparator.comparingLong(Raw::epochMillis).reversed());
        return raw.stream().map(r -> new QueryEntry(r.epochMillis(), r.client().getHostAddress(),
                r.protocol().name().toLowerCase(java.util.Locale.ROOT), r.name(), RecordType.toString(r.type()),
                Rcode.toString(r.rcode()), r.answers(), r.aa(), r.ad(), r.blocked(), r.nanos() / 1e6)).toList();
    }

    /** The most asked-for names. Approximate once more than a few thousand distinct names were seen. */
    public List<NameCount> topNames(int limit) {
        return top(names, limit);
    }

    /** The most often blocked names. */
    public List<NameCount> topBlocked(int limit) {
        return top(blockedNames, limit);
    }

    private static List<NameCount> top(ConcurrentHashMap<String, LongAdder> map, int limit) {
        return map.entrySet().stream()
                .map(e -> new NameCount(e.getKey(), e.getValue().sum()))
                .sorted(Comparator.comparingLong(NameCount::count).reversed().thenComparing(NameCount::name))
                .limit(limit)
                .toList();
    }

    public String summary() {
        long n = queries.sum();
        double avgMillis = n == 0 ? 0 : totalNanos.sum() / 1e6 / n;
        return String.format("queries=%d noerror=%d nxdomain=%d servfail=%d refused=%d malformed=%d truncated=%d "
                        + "rate-limited=%d blocked=%d avg=%.2fms",
                n, count(Rcode.NOERROR), count(Rcode.NXDOMAIN), count(Rcode.SERVFAIL), count(Rcode.REFUSED),
                malformed.sum(), truncated.sum(), rateLimited.sum(), blocked.sum(), avgMillis);
    }
}
