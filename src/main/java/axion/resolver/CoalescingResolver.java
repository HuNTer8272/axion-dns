package axion.resolver;

import java.io.IOException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.LongAdder;

import axion.protocol.Names;
import axion.protocol.Question;

/**
 * Collapses identical questions that arrive while one is already being resolved into a single
 * upstream lookup; everyone waiting gets the same answer. This stops a burst of clients asking
 * for the same uncached name from multiplying traffic to authoritative servers, and blunts
 * "birthday" spoofing attacks, which rely on many identical queries being in flight at once.
 */
public final class CoalescingResolver implements Resolver {
    private final Resolver delegate;
    private final ConcurrentHashMap<String, CompletableFuture<LookupResult>> inFlight = new ConcurrentHashMap<>();
    private final LongAdder coalesced = new LongAdder();

    public CoalescingResolver(Resolver delegate) {
        this.delegate = delegate;
    }

    @Override
    public LookupResult resolve(Question question) throws IOException {
        return resolve(question, false);
    }

    @Override
    public LookupResult resolve(Question q, boolean checkingDisabled) throws IOException {
        String key = Names.key(q.name()) + "/" + q.type() + "/" + q.dnsClass() + "/" + checkingDisabled;
        CompletableFuture<LookupResult> mine = new CompletableFuture<>();
        CompletableFuture<LookupResult> existing = inFlight.putIfAbsent(key, mine);
        if (existing != null) {
            coalesced.increment();
            return await(existing);
        }
        try {
            LookupResult result = delegate.resolve(q, checkingDisabled);
            mine.complete(result);
            return result;
        } catch (IOException | RuntimeException e) {
            mine.completeExceptionally(e);
            throw e;
        } finally {
            inFlight.remove(key, mine);
        }
    }

    /** How many lookups were answered by joining one already in flight. */
    public long coalescedCount() {
        return coalesced.sum();
    }

    private static LookupResult await(CompletableFuture<LookupResult> future) throws IOException {
        try {
            return future.get();
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException io) throw io;
            if (cause instanceof RuntimeException re) throw re;
            throw new IOException(cause);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while waiting for a shared lookup", e);
        }
    }
}
