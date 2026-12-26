package axion.server;

import java.net.InetAddress;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * A token bucket per client address. UDP source addresses can be forged, so without a limit the
 * server could be used to flood a victim with responses (a reflection attack).
 */
public final class RateLimiter {
    private static final int MAX_TRACKED_CLIENTS = 100_000;
    private static final long IDLE_NANOS = TimeUnit.MINUTES.toNanos(1);

    private static final class Bucket {
        double tokens;
        volatile long lastRefill;

        Bucket(double tokens, long now) {
            this.tokens = tokens;
            this.lastRefill = now;
        }
    }

    private final double perSecond;
    private final double burst;
    private final LongSupplier nanoClock;
    private final ConcurrentHashMap<InetAddress, Bucket> buckets = new ConcurrentHashMap<>();

    /** @param perSecond queries allowed per client per second; zero or less turns limiting off */
    public RateLimiter(double perSecond, double burst) {
        this(perSecond, burst, System::nanoTime);
    }

    RateLimiter(double perSecond, double burst, LongSupplier nanoClock) {
        this.perSecond = perSecond;
        this.burst = Math.max(1, burst);
        this.nanoClock = nanoClock;
    }

    public static RateLimiter unlimited() {
        return new RateLimiter(0, 1);
    }

    public boolean tryAcquire(InetAddress client) {
        if (perSecond <= 0) return true;
        long now = nanoClock.getAsLong();
        if (buckets.size() > MAX_TRACKED_CLIENTS) {
            buckets.entrySet().removeIf(e -> now - e.getValue().lastRefill > IDLE_NANOS);
        }
        Bucket bucket = buckets.computeIfAbsent(client, c -> new Bucket(burst, now));
        synchronized (bucket) {
            double elapsedSeconds = (now - bucket.lastRefill) / 1e9;
            bucket.tokens = Math.min(burst, bucket.tokens + elapsedSeconds * perSecond);
            bucket.lastRefill = now;
            if (bucket.tokens < 1) return false;
            bucket.tokens -= 1;
            return true;
        }
    }
}
