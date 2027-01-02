package axion.server;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;
import java.util.logging.Logger;

import axion.protocol.Message;
import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.NetworkTransport;
import axion.zone.Zone;

/**
 * Keeps copies of zones served by another server (the primary), as a secondary server does.
 *
 * <p>Each zone follows the timers in its SOA record (RFC 1034 section 4.3.5): every
 * <em>refresh</em> seconds the primary's SOA serial is checked, and when it went up the zone is
 * fetched again with a full transfer (AXFR). When a check fails it is tried again after
 * <em>retry</em> seconds, and when the primary has not been reached for <em>expire</em> seconds
 * the copy is dropped and the zone answers SERVFAIL, because stale data is worse than none. A
 * NOTIFY from the primary (RFC 1996) starts a check at once instead of waiting for the timer.
 *
 * <p>There is no TSIG: the primary is trusted by its IP address, so NOTIFY from any other
 * address is refused, and the transfer should be restricted to this server on the primary.
 */
public final class SecondaryZones implements QueryHandler.NotifyHandler, AutoCloseable {
    private static final Logger LOG = Logger.getLogger(SecondaryZones.class.getName());

    /** A transfer larger than this is refused, so a misbehaving primary cannot exhaust memory. */
    static final int MAX_RECORDS = 1_000_000;
    /** How long to wait before trying again when there is no copy of the zone yet. */
    private static final long FIRST_RETRY_SECONDS = 10;

    /** One zone to keep: its name and the server to copy it from. */
    public record Config(String origin, InetSocketAddress primary) {
        public Config {
            origin = Names.absolute(origin);
        }

        /** Parses {@code ZONE@HOST[:PORT]}; an IPv6 address goes in brackets, as in {@code example.org@[2001:db8::1]:53}. */
        public static Config parse(String spec) {
            int at = spec.indexOf('@');
            if (at <= 0 || at == spec.length() - 1) {
                throw new IllegalArgumentException("expected ZONE@HOST[:PORT], got " + spec);
            }
            String zone = spec.substring(0, at);
            String rest = spec.substring(at + 1);
            String host = rest;
            int port = 53;
            if (rest.startsWith("[")) {
                int close = rest.indexOf(']');
                if (close < 0) throw new IllegalArgumentException("unclosed [ in " + spec);
                host = rest.substring(1, close);
                String after = rest.substring(close + 1);
                if (after.startsWith(":")) port = parsePort(after.substring(1), spec);
                else if (!after.isEmpty()) throw new IllegalArgumentException("unexpected text after ] in " + spec);
            } else if (rest.indexOf(':') >= 0 && rest.indexOf(':') == rest.lastIndexOf(':')) {
                host = rest.substring(0, rest.indexOf(':'));
                port = parsePort(rest.substring(rest.indexOf(':') + 1), spec);
            }
            try {
                return new Config(zone, new InetSocketAddress(InetAddress.getByName(host), port));
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("unknown host " + host + " in " + spec);
            }
        }

        private static int parsePort(String text, String spec) {
            try {
                int port = Integer.parseInt(text);
                if (port < 1 || port > 65535) throw new NumberFormatException();
                return port;
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("bad port in " + spec);
            }
        }
    }

    /** What the dashboard and metrics show about one secondary zone. */
    public record Status(String origin, String primary, boolean loaded, long serial, int records,
                         long lastTransferMillis, long lastCheckMillis, long expiresAtMillis,
                         String lastError, long transfers, long failures) {}

    private static final class State {
        final Config config;
        Zone zone;
        long nextCheck;
        long expiresAt;
        long lastTransfer;
        long lastCheck;
        volatile boolean pendingNotify;
        volatile String lastError;
        long transfers;
        long failures;

        State(Config config) {
            this.config = config;
        }
    }

    private final List<State> states = new ArrayList<>();
    private final NetworkTransport transport;
    private final QueryHandler handler;
    private final LongSupplier clock;
    private final long minimumMillis;
    private final SecureRandom random = new SecureRandom();
    private final LongAdder transfers = new LongAdder();
    private final LongAdder failures = new LongAdder();
    private final LongAdder notifies = new LongAdder();
    private final LongAdder notifiesRefused = new LongAdder();
    private ScheduledExecutorService scheduler;

    public SecondaryZones(List<Config> configs, NetworkTransport transport, QueryHandler handler) {
        this(configs, transport, handler, System::currentTimeMillis, Duration.ofSeconds(5));
    }

    /**
     * @param minimum the shortest refresh, retry or expire interval allowed, whatever the SOA says,
     *                so a primary with tiny timers cannot make this server poll it constantly
     */
    SecondaryZones(List<Config> configs, NetworkTransport transport, QueryHandler handler,
                   LongSupplier clock, Duration minimum) {
        for (Config c : configs) {
            for (State s : states) {
                if (Names.equal(s.config.origin(), c.origin())) {
                    throw new IllegalArgumentException("secondary zone " + c.origin() + " given twice");
                }
            }
            states.add(new State(c));
        }
        this.transport = transport;
        this.handler = handler;
        this.clock = clock;
        this.minimumMillis = minimum.toMillis();
        publish();
    }

    /** Fetches every zone now, then keeps them fresh from a background thread. */
    public synchronized void start() {
        if (scheduler != null || states.isEmpty()) return;
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> Thread.ofPlatform().daemon().name("secondary").unstarted(r));
        scheduler.scheduleWithFixedDelay(this::tick, 0, 1, TimeUnit.SECONDS);
    }

    /** Checks every zone whose timer is due or that the primary sent a NOTIFY for. */
    synchronized void tick() {
        boolean changed = false;
        for (State s : states) {
            long now = clock.getAsLong();
            if (s.pendingNotify || now >= s.nextCheck) changed |= refresh(s);
            if (s.zone != null && clock.getAsLong() >= s.expiresAt) {
                LOG.warning("secondary zone " + s.config.origin() + " expired: the primary "
                        + s.config.primary() + " has not answered since the last successful check; answering SERVFAIL");
                s.zone = null;
                changed = true;
            }
        }
        if (changed) publish();
    }

    /** One SOA check, and a transfer if the primary's serial went up. Returns true if the zone changed. */
    private boolean refresh(State s) {
        s.pendingNotify = false;
        long now = clock.getAsLong();
        s.lastCheck = now;
        try {
            long serial = primarySerial(s.config);
            boolean changed = false;
            if (s.zone == null || Zone.serialNewer(s.zone.serial(), serial)) {
                Zone fresh = transfer(s.config);
                long before = s.zone == null ? -1 : s.zone.serial();
                s.zone = fresh;
                s.transfers++;
                transfers.increment();
                s.lastTransfer = clock.getAsLong();
                changed = true;
                LOG.info("secondary zone " + s.config.origin() + " transferred from " + s.config.primary()
                        + ": serial " + (before < 0 ? "" : before + " -> ") + fresh.serial() + ", " + fresh.recordCount() + " records");
            }
            RData.SOA soa = (RData.SOA) s.zone.soa().data();
            s.lastError = null;
            s.nextCheck = now + atLeastMinimum(soa.refresh());
            s.expiresAt = now + atLeastMinimum(soa.expire());
            return changed;
        } catch (IOException | RuntimeException e) {
            s.failures++;
            failures.increment();
            s.lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            long retry = s.zone == null ? FIRST_RETRY_SECONDS : ((RData.SOA) s.zone.soa().data()).retry();
            s.nextCheck = now + atLeastMinimum(retry);
            LOG.warning("secondary zone " + s.config.origin() + ": check against " + s.config.primary()
                    + " failed: " + s.lastError);
            return false;
        }
    }

    private long atLeastMinimum(long seconds) {
        return Math.max(seconds * 1000, minimumMillis);
    }

    private long primarySerial(Config c) throws IOException {
        Message query = Message.query(random.nextInt(0x10000), c.origin(), RecordType.SOA, false);
        Message response = transport.exchange(query, c.primary());
        if (response.rcode() != Rcode.NOERROR) {
            throw new IOException("primary answered " + Rcode.toString(response.rcode()) + " to the SOA query");
        }
        if (!response.header().authoritative()) throw new IOException("primary is not authoritative for the zone");
        for (ResourceRecord rr : response.answers()) {
            if (rr.data() instanceof RData.SOA soa && Names.equal(rr.name(), c.origin())) return soa.serial();
        }
        throw new IOException("primary's answer has no SOA record for the zone");
    }

    private Zone transfer(Config c) throws IOException {
        Message query = Message.query(random.nextInt(0x10000), c.origin(), RecordType.AXFR, false);
        List<ResourceRecord> records = new ArrayList<>(transport.transfer(query, c.primary(), MAX_RECORDS));
        if (records.size() < 2 || !(records.getFirst().data() instanceof RData.SOA)
                || !(records.getLast().data() instanceof RData.SOA)) {
            throw new IOException("transfer did not start and end with the SOA record");
        }
        records.removeLast(); // the closing copy of the SOA
        for (ResourceRecord rr : records) {
            if (!Names.isSubdomain(rr.name(), c.origin())) {
                throw new IOException("transfer holds a record outside the zone: " + rr.name());
            }
        }
        try {
            return new Zone(c.origin(), records);
        } catch (IllegalArgumentException e) {
            throw new IOException("transferred zone is not valid: " + e.getMessage());
        }
    }

    private void publish() {
        List<Zone> loaded = new ArrayList<>();
        List<String> unavailable = new ArrayList<>();
        for (State s : states) {
            if (s.zone != null) loaded.add(s.zone);
            else unavailable.add(s.config.origin());
        }
        handler.replaceSecondaryZones(loaded, unavailable);
    }

    /** A NOTIFY arrived: accept it only for one of our zones and only from that zone's primary. */
    @Override
    public int notified(String zone, InetAddress source) {
        for (State s : states) {
            if (!Names.equal(s.config.origin(), zone)) continue;
            if (!s.config.primary().getAddress().equals(source)) {
                notifiesRefused.increment();
                LOG.warning("NOTIFY for " + s.config.origin() + " from " + source.getHostAddress()
                        + " refused: the primary is " + s.config.primary().getAddress().getHostAddress());
                return Rcode.REFUSED;
            }
            notifies.increment();
            s.pendingNotify = true;
            ScheduledExecutorService running = scheduler;
            if (running != null) running.execute(this::tick);
            return Rcode.NOERROR;
        }
        notifiesRefused.increment();
        return Rcode.NOTAUTH;
    }

    /** True if {@code origin} is one of the zones copied from a primary. */
    public boolean has(String origin) {
        for (State s : states) if (Names.equal(s.config.origin(), origin)) return true;
        return false;
    }

    public synchronized List<Status> statuses() {
        List<Status> out = new ArrayList<>();
        for (State s : states) {
            InetSocketAddress p = s.config.primary();
            String primary = (p.getAddress().getHostAddress().contains(":") ? "[" + p.getAddress().getHostAddress() + "]"
                    : p.getAddress().getHostAddress()) + ":" + p.getPort();
            out.add(new Status(s.config.origin(), primary, s.zone != null,
                    s.zone == null ? 0 : s.zone.serial(), s.zone == null ? 0 : s.zone.recordCount(),
                    s.lastTransfer, s.lastCheck, s.zone == null ? 0 : s.expiresAt,
                    s.lastError, s.transfers, s.failures));
        }
        return out;
    }

    public int size() {
        return states.size();
    }

    public long transfers() {
        return transfers.sum();
    }

    public long failures() {
        return failures.sum();
    }

    public long notifiesReceived() {
        return notifies.sum();
    }

    public long notifiesRefused() {
        return notifiesRefused.sum();
    }

    @Override
    public synchronized void close() {
        if (scheduler != null) scheduler.shutdownNow();
    }
}
