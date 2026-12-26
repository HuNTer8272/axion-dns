package axion.server;

import java.util.concurrent.atomic.AtomicLongArray;
import java.util.concurrent.atomic.LongAdder;

import axion.protocol.Rcode;

/** Lock-free counters for the server, cheap enough to bump on every packet. */
public final class Stats {
    private final LongAdder queries = new LongAdder();
    private final LongAdder totalNanos = new LongAdder();
    private final LongAdder malformed = new LongAdder();
    private final LongAdder truncated = new LongAdder();
    private final LongAdder rateLimited = new LongAdder();
    private final AtomicLongArray byRcode = new AtomicLongArray(16);

    void answered(int rcode, long nanos) {
        queries.increment();
        totalNanos.add(nanos);
        byRcode.incrementAndGet(rcode & 0xF);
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

    public long rateLimitedCount() {
        return rateLimited.sum();
    }

    public String summary() {
        long n = queries.sum();
        double avgMillis = n == 0 ? 0 : totalNanos.sum() / 1e6 / n;
        return String.format("queries=%d noerror=%d nxdomain=%d servfail=%d refused=%d malformed=%d truncated=%d "
                        + "rate-limited=%d avg=%.2fms",
                n, count(Rcode.NOERROR), count(Rcode.NXDOMAIN), count(Rcode.SERVFAIL), count(Rcode.REFUSED),
                malformed.sum(), truncated.sum(), rateLimited.sum(), avgMillis);
    }
}
