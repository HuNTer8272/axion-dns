package axion.resolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;

class DnsCacheTest {
    private final AtomicLong now = new AtomicLong();
    private final DnsCache cache = new DnsCache(100, now::get);

    private void advance(long seconds) {
        now.addAndGet(TimeUnit.SECONDS.toNanos(seconds));
    }

    private static ResourceRecord a(String name, long ttl) {
        return ResourceRecord.of(name, ttl, RData.A.parse("192.0.2.1"));
    }

    private static ResourceRecord soa(long ttl, long minimum) {
        return ResourceRecord.of("example.test.", ttl, new RData.SOA("ns.example.test.", "h.example.test.", 1, 1, 1, 1, minimum));
    }

    @Test
    void ttlCountsDownAndEntriesExpire() {
        cache.put("www.example.test.", RecordType.A, List.of(a("www.example.test.", 300)));
        advance(100);
        assertEquals(200, cache.get("www.example.test.", RecordType.A).orElseThrow().records().getFirst().ttl());
        advance(200);
        assertTrue(cache.get("www.example.test.", RecordType.A).isEmpty());
    }

    @Test
    void lookupsIgnoreCase() {
        cache.put("WWW.example.test.", RecordType.A, List.of(a("WWW.example.test.", 300)));
        assertTrue(cache.get("www.EXAMPLE.test", RecordType.A).isPresent());
    }

    @Test
    void anRrsetLivesAsLongAsItsShortestTtl() {
        cache.put("x.test.", RecordType.A, List.of(a("x.test.", 50), a("x.test.", 500)));
        advance(50);
        assertTrue(cache.get("x.test.", RecordType.A).isEmpty());
    }

    @Test
    void nxdomainCoversEveryType() {
        cache.putNegative("gone.example.test.", RecordType.A, Rcode.NXDOMAIN, soa(3600, 60));
        DnsCache.Hit hit = cache.get("gone.example.test.", RecordType.MX).orElseThrow();
        assertEquals(Rcode.NXDOMAIN, hit.rcode());
        assertEquals(60, hit.authority().getFirst().ttl()); // the SOA minimum wins
        advance(60);
        assertTrue(cache.get("gone.example.test.", RecordType.MX).isEmpty());
    }

    @Test
    void nodataCoversOnlyItsType() {
        cache.putNegative("www.example.test.", RecordType.MX, Rcode.NOERROR, soa(3600, 300));
        assertTrue(cache.get("www.example.test.", RecordType.MX).isPresent());
        assertTrue(cache.get("www.example.test.", RecordType.A).isEmpty());
    }

    @Test
    void negativeAnswersWithoutSoaAreNotCached() {
        cache.putNegative("x.test.", RecordType.A, Rcode.NXDOMAIN, null);
        assertTrue(cache.get("x.test.", RecordType.A).isEmpty());
    }

    @Test
    void zeroTtlIsNotCached() {
        cache.put("x.test.", RecordType.A, List.of(a("x.test.", 0)));
        assertEquals(0, cache.size());
    }

    @Test
    void leastRecentlyUsedEntryIsEvicted() {
        DnsCache small = new DnsCache(2, now::get);
        small.put("a.test.", RecordType.A, List.of(a("a.test.", 60)));
        small.put("b.test.", RecordType.A, List.of(a("b.test.", 60)));
        small.get("a.test.", RecordType.A);
        small.put("c.test.", RecordType.A, List.of(a("c.test.", 60)));
        assertTrue(small.peek("a.test.", RecordType.A).isPresent());
        assertTrue(small.peek("b.test.", RecordType.A).isEmpty());
        assertTrue(small.peek("c.test.", RecordType.A).isPresent());
    }

    @Test
    void countsHitsAndMisses() {
        cache.put("a.test.", RecordType.A, List.of(a("a.test.", 60)));
        cache.get("a.test.", RecordType.A);
        cache.get("b.test.", RecordType.A);
        cache.peek("a.test.", RecordType.A);
        assertEquals(1, cache.hits());
        assertEquals(1, cache.misses());
    }
}
