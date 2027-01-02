package axion.server;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.logging.Logger;

import axion.protocol.Names;
import axion.protocol.ResourceRecord;
import axion.zone.Zone;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/**
 * Reloads zone files when they change, without a restart. Files are polled (modification time
 * and size) rather than watched, because file-change events are unreliable on network drives,
 * synced folders and container volumes.
 *
 * <p>A reload is all or nothing: every file is parsed first, and only if all of them parse are
 * the new zones swapped in. A typo in a zone file is logged and the server keeps answering from
 * the zones it already had.
 */
public final class ZoneReloader implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(ZoneReloader.class.getName());

    /** What the dashboard shows about a loaded zone. */
    public record ZoneInfo(String origin, long serial, int records, String file) {}

    /** The outcome of one reload attempt. */
    public record Outcome(boolean ok, String message) {}

    private record Fingerprint(long modified, long size) {}

    private final List<Path> files;
    private final QueryHandler handler;
    private final Map<Path, Fingerprint> seen = new HashMap<>();
    private ScheduledExecutorService poller;
    private volatile List<ZoneInfo> loaded;
    private List<Zone> current;
    private volatile long reloads;
    private volatile long failures;
    private volatile long lastReloadMillis;
    private volatile String lastError;
    private volatile Consumer<Zone> onNewSerial = z -> {};

    /**
     * @param files the zone files being served
     * @param zones the zones loaded from them, in the same order
     */
    public ZoneReloader(List<Path> files, List<Zone> zones, QueryHandler handler) {
        if (files.size() != zones.size()) throw new IllegalArgumentException("one zone per file");
        this.files = List.copyOf(files);
        this.handler = handler;
        for (Path f : files) seen.put(f, fingerprint(f));
        this.loaded = describe(zones);
        this.current = List.copyOf(zones);
        this.lastReloadMillis = System.currentTimeMillis();
    }

    /** Called after a reload for each zone that is new or whose serial went up: how NOTIFY gets sent. */
    public void onNewSerial(Consumer<Zone> listener) {
        this.onNewSerial = listener;
    }

    /** Starts polling the files every {@code interval}. */
    public synchronized void start(Duration interval) {
        if (poller != null || files.isEmpty()) return;
        poller = Executors.newSingleThreadScheduledExecutor(r -> Thread.ofPlatform().daemon().name("zone-reload").unstarted(r));
        poller.scheduleWithFixedDelay(this::checkForChanges, interval.toMillis(), interval.toMillis(), TimeUnit.MILLISECONDS);
    }

    /** Reloads if any file's size or modification time changed since the last look. */
    synchronized void checkForChanges() {
        boolean changed = false;
        for (Path f : files) {
            Fingerprint now = fingerprint(f);
            if (!now.equals(seen.get(f))) {
                seen.put(f, now);
                changed = true;
            }
        }
        if (changed) reload();
    }

    /** Parses every zone file and swaps them in if all of them load. */
    public synchronized Outcome reload() {
        List<Zone> zones = new ArrayList<>();
        for (Path f : files) {
            try {
                zones.add(ZoneParser.parse(f));
            } catch (ZoneParseException | IOException e) {
                failures++;
                // A parse error already names the file and line; an I/O error may not.
                lastError = e instanceof ZoneParseException ? e.getMessage() : f + ": " + e.getMessage();
                LOG.warning("zone reload failed, still serving the previous zones. " + lastError);
                return new Outcome(false, lastError);
            }
        }
        Map<String, Long> oldSerials = new HashMap<>();
        for (ZoneInfo z : loaded) oldSerials.put(Names.key(z.origin()), z.serial());
        Map<String, Set<ResourceRecord>> oldContent = new HashMap<>();
        for (Zone z : current) oldContent.put(Names.key(z.origin()), new HashSet<>(z.transferRecords()));
        handler.replaceZones(zones);
        current = zones;
        loaded = describe(zones);
        reloads++;
        lastError = null;
        lastReloadMillis = System.currentTimeMillis();
        StringBuilder summary = new StringBuilder();
        for (ZoneInfo z : loaded) {
            Long before = oldSerials.get(Names.key(z.origin()));
            String serial = before == null ? "new, serial " + z.serial()
                    : before == z.serial() ? "serial " + z.serial() + " unchanged" : "serial " + before + " -> " + z.serial();
            LOG.info("zone " + z.origin() + " reloaded (" + serial + ", " + z.records() + " records)");
            Set<ResourceRecord> previous = oldContent.get(Names.key(z.origin()));
            boolean contentChanged = previous == null || !previous.equals(new HashSet<>(zoneByOrigin(zones, z.origin()).transferRecords()));
            if (before != null && contentChanged && !Zone.serialNewer(before, z.serial())) {
                LOG.warning("zone " + z.origin() + " changed but its SOA serial did not increase; "
                        + "secondary servers will not notice the change");
            }
            if (before == null || Zone.serialNewer(before, z.serial())) onNewSerial.accept(zoneByOrigin(zones, z.origin()));
            if (!summary.isEmpty()) summary.append("; ");
            summary.append(z.origin()).append(' ').append(serial);
        }
        return new Outcome(true, summary.toString());
    }

    private static Zone zoneByOrigin(List<Zone> zones, String origin) {
        for (Zone z : zones) if (Names.equal(z.origin(), origin)) return z;
        throw new IllegalStateException("zone vanished: " + origin);
    }

    private List<ZoneInfo> describe(List<Zone> zones) {
        List<ZoneInfo> out = new ArrayList<>();
        for (int i = 0; i < zones.size(); i++) {
            Zone z = zones.get(i);
            out.add(new ZoneInfo(z.origin(), z.serial(), z.recordCount(), files.get(i).toString()));
        }
        return out;
    }

    private static Fingerprint fingerprint(Path f) {
        try {
            BasicFileAttributes a = Files.readAttributes(f, BasicFileAttributes.class);
            return new Fingerprint(a.lastModifiedTime().toMillis(), a.size());
        } catch (IOException e) {
            return new Fingerprint(-1, -1); // missing for now; a reload attempt will report it
        }
    }

    public List<ZoneInfo> zones() {
        return loaded;
    }

    public long reloads() {
        return reloads;
    }

    public long failures() {
        return failures;
    }

    public long lastReloadMillis() {
        return lastReloadMillis;
    }

    public String lastError() {
        return lastError;
    }

    @Override
    public synchronized void close() {
        if (poller != null) poller.shutdownNow();
    }
}
