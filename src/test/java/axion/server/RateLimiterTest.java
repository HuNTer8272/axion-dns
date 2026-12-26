package axion.server;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import axion.protocol.RData;

class RateLimiterTest {
    private final AtomicLong now = new AtomicLong();
    private final InetAddress alice = RData.A.parse("192.0.2.1").address();
    private final InetAddress bob = RData.A.parse("192.0.2.2").address();

    @Test
    void allowsABurstThenRefillsOverTime() {
        RateLimiter limiter = new RateLimiter(1, 2, now::get);
        assertTrue(limiter.tryAcquire(alice));
        assertTrue(limiter.tryAcquire(alice));
        assertFalse(limiter.tryAcquire(alice));
        now.addAndGet(TimeUnit.SECONDS.toNanos(1));
        assertTrue(limiter.tryAcquire(alice));
        assertFalse(limiter.tryAcquire(alice));
    }

    @Test
    void tracksClientsSeparately() {
        RateLimiter limiter = new RateLimiter(1, 1, now::get);
        assertTrue(limiter.tryAcquire(alice));
        assertFalse(limiter.tryAcquire(alice));
        assertTrue(limiter.tryAcquire(bob));
    }

    @Test
    void zeroRateMeansNoLimit() {
        RateLimiter limiter = RateLimiter.unlimited();
        for (int i = 0; i < 1000; i++) assertTrue(limiter.tryAcquire(alice));
    }
}
