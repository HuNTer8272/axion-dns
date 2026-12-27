package axion.dnssec;

import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.LongAdder;

import axion.protocol.Canonical;
import axion.protocol.RData;
import axion.protocol.ResourceRecord;

/**
 * Remembers signatures that have already verified, so answers served from the cache are not
 * re-checked with public-key crypto on every query. Profiling showed ECDSA verification taking
 * about 85% of CPU under a cache-hit load.
 *
 * <p>The cache key is the exact key, signed data and signature bytes, so a hit can only ever
 * repeat a verification that really succeeded. The signature's validity window is not part of
 * this: the caller still checks inception and expiration on every query. Failures are not cached.
 */
final class VerificationCache {
    private final Map<ByteBuffer, Boolean> verified;
    private final LongAdder hits = new LongAdder();

    VerificationCache(int maxEntries) {
        this.verified = new LinkedHashMap<>(1024, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<ByteBuffer, Boolean> eldest) {
                return size() > maxEntries;
            }
        };
    }

    boolean verify(RData.DNSKEY key, RData.RRSIG sig, List<ResourceRecord> rrset) {
        byte[] data;
        try {
            data = Crypto.signedData(sig, rrset);
        } catch (RuntimeException e) {
            return false;
        }
        byte[] keyData = Canonical.rdata(key);
        byte[] signature = sig.signature();
        ByteBuffer cacheKey = ByteBuffer.allocate(12 + keyData.length + data.length + signature.length)
                .putInt(keyData.length).put(keyData)
                .putInt(data.length).put(data)
                .putInt(signature.length).put(signature)
                .flip();
        synchronized (verified) {
            if (verified.get(cacheKey) != null) {
                hits.increment();
                return true;
            }
        }
        if (!Crypto.verify(key, sig, data)) return false;
        synchronized (verified) {
            verified.put(cacheKey, Boolean.TRUE);
        }
        return true;
    }

    long hits() {
        return hits.sum();
    }
}
