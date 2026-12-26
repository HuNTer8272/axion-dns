package axion.resolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import axion.protocol.Question;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;

class CoalescingResolverTest {
    /** Blocks every lookup until released, and counts how many reached it. */
    private static final class SlowResolver implements Resolver {
        final AtomicInteger calls = new AtomicInteger();
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        volatile IOException failure;

        @Override
        public LookupResult resolve(Question q) throws IOException {
            calls.incrementAndGet();
            entered.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            if (failure != null) throw failure;
            return new LookupResult(Rcode.NOERROR, false,
                    List.of(ResourceRecord.of(q.name(), 60, RData.A.parse("192.0.2.1"))), List.of(), List.of());
        }
    }

    private static List<Future<LookupResult>> startMany(ExecutorService pool, Resolver resolver, int n, Question q) {
        List<Future<LookupResult>> futures = new ArrayList<>();
        for (int i = 0; i < n; i++) futures.add(pool.submit(() -> resolver.resolve(q)));
        return futures;
    }

    @Test
    void identicalConcurrentQueriesShareOneLookup() throws Exception {
        SlowResolver slow = new SlowResolver();
        CoalescingResolver resolver = new CoalescingResolver(slow);
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            Question q = new Question("www.example.test.", RecordType.A);
            List<Future<LookupResult>> futures = startMany(pool, resolver, 1, q);
            slow.entered.await(5, TimeUnit.SECONDS);
            futures.addAll(startMany(pool, resolver, 9, new Question("WWW.Example.TEST.", RecordType.A)));
            while (resolver.coalescedCount() < 9) Thread.sleep(5);
            slow.release.countDown();
            LookupResult first = futures.getFirst().get();
            for (Future<LookupResult> f : futures) assertSame(first, f.get());
        }
        assertEquals(1, slow.calls.get());
        assertEquals(9, resolver.coalescedCount());
    }

    @Test
    void differentQuestionsAreNotMerged() throws Exception {
        SlowResolver slow = new SlowResolver();
        slow.release.countDown();
        CoalescingResolver resolver = new CoalescingResolver(slow);
        resolver.resolve(new Question("a.example.test.", RecordType.A));
        resolver.resolve(new Question("a.example.test.", RecordType.AAAA));
        resolver.resolve(new Question("a.example.test.", RecordType.A), true);
        assertEquals(3, slow.calls.get());
        assertEquals(0, resolver.coalescedCount());
    }

    @Test
    void failuresReachEveryWaiterAndAreNotRemembered() throws Exception {
        SlowResolver slow = new SlowResolver();
        slow.failure = new IOException("upstream timed out");
        CoalescingResolver resolver = new CoalescingResolver(slow);
        Question q = new Question("down.example.test.", RecordType.A);
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<LookupResult>> futures = startMany(pool, resolver, 1, q);
            slow.entered.await(5, TimeUnit.SECONDS);
            futures.addAll(startMany(pool, resolver, 4, q));
            while (resolver.coalescedCount() < 4) Thread.sleep(5);
            slow.release.countDown();
            for (Future<LookupResult> f : futures) {
                ExecutionException e = assertThrows(ExecutionException.class, f::get);
                assertEquals(IOException.class, e.getCause().getClass());
            }
        }
        slow.failure = null;
        assertEquals(Rcode.NOERROR, resolver.resolve(q).rcode()); // the next lookup tries again
        assertEquals(2, slow.calls.get());
    }
}
