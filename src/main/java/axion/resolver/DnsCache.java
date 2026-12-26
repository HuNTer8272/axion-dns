package axion.resolver;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.ResourceRecord;

/**
 * A thread-safe, size-bounded LRU cache of RRsets and negative answers (RFC 2308).
 * TTLs count down: a hit returns records with the time already spent in the cache subtracted.
 */
public final class DnsCache {
    /** Answers returned by the cache. {@code records} is empty for a negative answer. */
    public record Hit(int rcode, List<ResourceRecord> records, List<ResourceRecord> authority) {}

    private record Entry(int rcode, List<ResourceRecord> records, List<ResourceRecord> authority,
                         long storedAt, long expiresAt) {}

    private static final long MAX_TTL_SECONDS = 86_400;
    private static final long MAX_NEGATIVE_TTL_SECONDS = 10_800;
    /** NXDOMAIN means no type exists at the name, so it is stored once under this pseudo-type. */
    private static final int ANY_TYPE = -1;

    private final LongSupplier nanoClock;
    private final Map<String, Entry> entries;
    private long hits;
    private long misses;

    public DnsCache(int maxEntries) {
        this(maxEntries, System::nanoTime);
    }

    DnsCache(int maxEntries, LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
        this.entries = new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Entry> eldest) {
                return size() > maxEntries;
            }
        };
    }

    /** Caches one RRset for the smallest TTL in it. Records with TTL 0 are not cached. */
    public void put(String name, int type, List<ResourceRecord> records) {
        put(name, type, records, List.of());
    }

    /** As above, with authority records that belong to the answer, such as a wildcard's NSEC proof. */
    public void put(String name, int type, List<ResourceRecord> records, List<ResourceRecord> authority) {
        if (records.isEmpty()) return;
        long ttl = Math.min(MAX_TTL_SECONDS, records.stream().mapToLong(ResourceRecord::ttl).min().orElse(0));
        store(key(name, type), Rcode.NOERROR, records, List.copyOf(authority), ttl);
    }

    /**
     * Caches NXDOMAIN or NODATA for as long as the SOA allows. Without an SOA nothing is cached,
     * as RFC 2308 §5 asks.
     */
    public void putNegative(String name, int type, int rcode, ResourceRecord soa) {
        putNegative(name, type, rcode, soa, List.of());
    }

    /** As above, also keeping the DNSSEC records (NSEC, NSEC3, RRSIG) that prove the denial. */
    public void putNegative(String name, int type, int rcode, ResourceRecord soa, List<ResourceRecord> proof) {
        if (soa == null || !(soa.data() instanceof RData.SOA data)) return;
        long ttl = Math.min(MAX_NEGATIVE_TTL_SECONDS, Math.min(soa.ttl(), data.minimum()));
        String key = rcode == Rcode.NXDOMAIN ? key(name, ANY_TYPE) : key(name, type);
        List<ResourceRecord> authority = new java.util.ArrayList<>();
        authority.add(soa.withTtl(ttl));
        authority.addAll(proof);
        store(key, rcode, List.of(), authority, ttl);
    }

    /** Looks up an answer and counts it as a hit or miss. */
    public Optional<Hit> get(String name, int type) {
        Optional<Hit> hit = peek(name, type);
        synchronized (this) {
            if (hit.isPresent()) hits++;
            else misses++;
        }
        return hit;
    }

    /** Looks up an answer without touching the statistics. */
    public synchronized Optional<Hit> peek(String name, int type) {
        long now = nanoClock.getAsLong();
        Entry e = live(key(name, type), now);
        if (e == null) e = live(key(name, ANY_TYPE), now);
        if (e == null) return Optional.empty();
        long elapsed = TimeUnit.NANOSECONDS.toSeconds(now - e.storedAt());
        return Optional.of(new Hit(e.rcode(), age(e.records(), elapsed), age(e.authority(), elapsed)));
    }

    public synchronized int size() {
        return entries.size();
    }

    public synchronized long hits() {
        return hits;
    }

    public synchronized long misses() {
        return misses;
    }

    private synchronized void store(String key, int rcode, List<ResourceRecord> records,
                                    List<ResourceRecord> authority, long ttlSeconds) {
        if (ttlSeconds <= 0) return;
        long now = nanoClock.getAsLong();
        entries.put(key, new Entry(rcode, List.copyOf(records), List.copyOf(authority),
                now, now + TimeUnit.SECONDS.toNanos(ttlSeconds)));
    }

    private Entry live(String key, long now) {
        Entry e = entries.get(key);
        if (e != null && now - e.expiresAt() >= 0) {
            entries.remove(key);
            return null;
        }
        return e;
    }

    private static List<ResourceRecord> age(List<ResourceRecord> records, long elapsedSeconds) {
        if (elapsedSeconds == 0) return records;
        return records.stream().map(rr -> rr.withTtl(Math.max(0, rr.ttl() - elapsedSeconds))).toList();
    }

    private static String key(String name, int type) {
        return Names.key(name) + "/" + type;
    }
}
