package axion.bench;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicBoolean;

import axion.protocol.Message;
import axion.protocol.Question;
import axion.protocol.Rcode;
import axion.protocol.ResourceRecord;

/**
 * A closed-loop UDP load generator, in the spirit of dnsperf. Each of {@code concurrency} clients
 * owns a socket and keeps exactly one query outstanding: send, wait for the matching reply (or a
 * timeout), record the latency, repeat. Throughput is therefore limited by the server, not by a
 * fixed send rate, and the latency figures are what a client actually waited.
 */
public final class LoadGenerator {
    /** What to send and for how long. */
    public record Config(InetSocketAddress server, List<Question> questions, int concurrency,
                         Duration warmup, Duration duration, Duration timeout, boolean recursionDesired) {
        public Config {
            if (questions.isEmpty()) throw new IllegalArgumentException("no questions to send");
            if (concurrency < 1) throw new IllegalArgumentException("concurrency must be at least 1");
            questions = List.copyOf(questions);
        }
    }

    /** The outcome of a run. Latencies are in nanoseconds, sorted. */
    public record Result(long sent, long received, long timeouts, Map<String, Long> rcodes,
                         Duration elapsed, long[] latencies) {
        public double qps() {
            return received / (elapsed.toNanos() / 1e9);
        }

        /** The latency at a percentile from 0 to 100, in nanoseconds. */
        public long percentile(double p) {
            if (latencies.length == 0) return 0;
            int index = (int) Math.ceil(p / 100.0 * latencies.length) - 1;
            return latencies[Math.clamp(index, 0, latencies.length - 1)];
        }

        public double meanNanos() {
            return latencies.length == 0 ? 0 : Arrays.stream(latencies).average().orElse(0);
        }

        public String report() {
            StringBuilder out = new StringBuilder();
            out.append(String.format("Queries sent:      %,d%n", sent));
            out.append(String.format("Queries completed: %,d (%.2f%%)%n", received, sent == 0 ? 0 : 100.0 * received / sent));
            out.append(String.format("Queries lost:      %,d%n", timeouts));
            out.append("Response codes:    ");
            rcodes.forEach((rcode, n) -> out.append(String.format("%s %,d (%.1f%%)  ", rcode, n, 100.0 * n / Math.max(1, received))));
            out.append(String.format("%nRun time:          %.2f s%n", elapsed.toNanos() / 1e9));
            out.append(String.format("Throughput:        %,.0f queries/s%n", qps()));
            out.append(String.format("Latency (ms):      mean %.3f  p50 %.3f  p90 %.3f  p99 %.3f  p99.9 %.3f  max %.3f%n",
                    meanNanos() / 1e6, percentile(50) / 1e6, percentile(90) / 1e6, percentile(99) / 1e6,
                    percentile(99.9) / 1e6, percentile(100) / 1e6));
            return out.toString();
        }
    }

    /** Samples kept per client; beyond this the run is still counted but latencies are not stored. */
    private static final int MAX_SAMPLES_PER_CLIENT = 4_000_000;

    private LoadGenerator() {}

    public static Result run(Config config) throws InterruptedException {
        AtomicBoolean measuring = new AtomicBoolean(false);
        AtomicBoolean stop = new AtomicBoolean(false);
        List<Client> clients = new ArrayList<>();
        List<Thread> threads = new ArrayList<>();
        for (int i = 0; i < config.concurrency(); i++) {
            Client client = new Client(config, i, measuring, stop);
            clients.add(client);
            threads.add(Thread.ofPlatform().daemon().name("bench-" + i).start(client));
        }
        Thread.sleep(config.warmup().toMillis());
        long start = System.nanoTime();
        measuring.set(true);
        Thread.sleep(config.duration().toMillis());
        measuring.set(false);
        long end = System.nanoTime();
        stop.set(true);
        for (Thread t : threads) t.join(config.timeout().toMillis() + 1000);

        long sent = 0;
        long received = 0;
        long timeouts = 0;
        int samples = 0;
        Map<String, Long> rcodes = new TreeMap<>();
        for (Client c : clients) {
            if (c.failure != null) throw new IllegalStateException("client failed: " + c.failure.getMessage(), c.failure);
            sent += c.sent;
            received += c.received;
            timeouts += c.timeouts;
            samples += c.count;
            for (int r = 0; r < c.rcodes.length; r++) {
                if (c.rcodes[r] > 0) rcodes.merge(Rcode.toString(r), c.rcodes[r], Long::sum);
            }
        }
        long[] latencies = new long[samples];
        int pos = 0;
        for (Client c : clients) {
            System.arraycopy(c.latencies, 0, latencies, pos, c.count);
            pos += c.count;
        }
        Arrays.sort(latencies);
        return new Result(sent, received, timeouts, rcodes, Duration.ofNanos(end - start), latencies);
    }

    private static final class Client implements Runnable {
        private final Config config;
        private final AtomicBoolean measuring;
        private final AtomicBoolean stop;
        private int next;
        private int id;
        long sent;
        long received;
        long timeouts;
        final long[] rcodes = new long[16];
        long[] latencies = new long[1024];
        int count;
        volatile Exception failure;

        Client(Config config, int index, AtomicBoolean measuring, AtomicBoolean stop) {
            this.config = config;
            this.measuring = measuring;
            this.stop = stop;
            this.next = index % config.questions().size(); // spread clients over the name list
            this.id = (index * 7919) & 0xFFFF;
        }

        @Override
        public void run() {
            byte[] buffer = new byte[65_535];
            DatagramPacket reply = new DatagramPacket(buffer, buffer.length);
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.connect(config.server());
                socket.setSoTimeout((int) config.timeout().toMillis());
                while (!stop.get()) {
                    Question q = config.questions().get(next);
                    next = (next + 1) % config.questions().size();
                    id = (id + 1) & 0xFFFF;
                    byte[] query = Message.query(id, q.name(), q.type(), config.recursionDesired()).toBuilder()
                            .addAdditional(ResourceRecord.opt(1232)).build().encode();
                    boolean counted = measuring.get();
                    long t0 = System.nanoTime();
                    socket.send(new DatagramPacket(query, query.length));
                    if (counted) sent++;
                    int rcode = await(socket, reply, buffer);
                    long elapsed = System.nanoTime() - t0;
                    if (!counted) continue;
                    if (rcode < 0) {
                        timeouts++;
                    } else {
                        received++;
                        rcodes[rcode & 0xF]++;
                        record(elapsed);
                    }
                }
            } catch (IOException e) {
                failure = e;
            }
        }

        /** Waits for the reply with our ID and returns its rcode, or -1 on timeout. */
        private int await(DatagramSocket socket, DatagramPacket reply, byte[] buffer) throws IOException {
            while (true) {
                try {
                    reply.setLength(buffer.length);
                    socket.receive(reply);
                } catch (SocketTimeoutException e) {
                    return -1;
                }
                if (reply.getLength() < 12) continue;
                int replyId = ((buffer[0] & 0xFF) << 8) | (buffer[1] & 0xFF);
                if (replyId != id || (buffer[2] & 0x80) == 0) continue; // late answer to a timed-out query
                // Only the header is read: a full parse would spend the CPU the server is measured on.
                return buffer[3] & 0x0F;
            }
        }

        private void record(long nanos) {
            if (count == latencies.length) {
                if (count >= MAX_SAMPLES_PER_CLIENT) return;
                latencies = Arrays.copyOf(latencies, Math.min(count * 2, MAX_SAMPLES_PER_CLIENT));
            }
            latencies[count++] = nanos;
        }
    }
}
