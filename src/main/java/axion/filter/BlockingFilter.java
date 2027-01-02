package axion.filter;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

import axion.protocol.Names;

/**
 * Ad and tracker blocking for the recursive side of the server, like Pi-hole: blocklists from
 * files or URLs, an allowlist that wins over them, and refreshing in the background.
 *
 * <p>A source that fails to load keeps its last good copy, so a list server being down or a
 * half-written file never unblocks anything. Lists are combined into one {@link Blocklist} and
 * swapped in at once.
 */
public final class BlockingFilter implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(BlockingFilter.class.getName());
    /** Large public lists are a few MiB; this bounds memory if a URL serves something else. */
    private static final long MAX_LIST_BYTES = 64L << 20;

    /** How a blocked name is answered. */
    public enum Mode {
        /** 0.0.0.0 for A, :: for AAAA, no data for other types: clients give up at once (Pi-hole's default). */
        NULL,
        /** NXDOMAIN: the name does not exist. */
        NXDOMAIN
    }

    /** What the dashboard shows about one list. */
    public record SourceStatus(String source, boolean allowlist, int rules, long loadedAt, String error) {}

    private record Fingerprint(long modified, long size) {}

    private final class Source {
        final String location;
        final boolean allowlist;
        String text;           // last good contents
        int rules;
        long loadedAt;
        String error;
        Fingerprint fingerprint;

        Source(String location, boolean allowlist) {
            this.location = location;
            this.allowlist = allowlist;
        }

        boolean remote() {
            return location.startsWith("https://") || location.startsWith("http://");
        }
    }

    private final List<Source> sources = new ArrayList<>();
    private final List<String> allowedNames;
    private final Mode mode;
    private final HttpClient http;
    private volatile Blocklist current = Blocklist.EMPTY;
    private ScheduledExecutorService scheduler;
    private long refreshes;
    private long failures;

    /**
     * @param blocklists   files or http(s) URLs of lists to block
     * @param allowlists   files or URLs of lists of names never to block
     * @param allowedNames single names never to block, with everything under them
     */
    public BlockingFilter(List<String> blocklists, List<String> allowlists, List<String> allowedNames, Mode mode) {
        for (String s : blocklists) sources.add(new Source(s, false));
        for (String s : allowlists) sources.add(new Source(s, true));
        for (String n : allowedNames) {
            if (Blocklist.domain(n) == null) throw new IllegalArgumentException("not a domain name: " + n);
        }
        this.allowedNames = List.copyOf(allowedNames);
        this.mode = mode;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL).build();
    }

    /** Loads every source now. Returns the number of blocking rules in force. */
    public int loadAll() {
        for (Source s : sources) load(s);
        rebuild();
        return current.size();
    }

    /**
     * Checks local files for changes every {@code filePoll} and downloads URLs again every
     * {@code urlRefresh}. Either may be zero to turn it off.
     */
    public synchronized void start(Duration filePoll, Duration urlRefresh) {
        if (scheduler != null) return;
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> Thread.ofPlatform().daemon().name("blocklists").unstarted(r));
        if (!filePoll.isZero() && sources.stream().anyMatch(s -> !s.remote())) {
            scheduler.scheduleWithFixedDelay(this::checkFiles, filePoll.toMillis(), filePoll.toMillis(), TimeUnit.MILLISECONDS);
        }
        if (!urlRefresh.isZero() && sources.stream().anyMatch(Source::remote)) {
            scheduler.scheduleWithFixedDelay(this::refreshUrls, urlRefresh.toMillis(), urlRefresh.toMillis(), TimeUnit.MILLISECONDS);
        }
    }

    /** Reloads the local files whose size or modification time changed. */
    void checkFiles() {
        boolean changed = false;
        for (Source s : sources) {
            if (s.remote()) continue;
            if (!fingerprint(Path.of(s.location)).equals(s.fingerprint)) {
                load(s);
                changed = true;
            }
        }
        if (changed) rebuild();
    }

    /** Downloads every URL again. */
    public void refreshUrls() {
        boolean any = false;
        for (Source s : sources) {
            if (!s.remote()) continue;
            load(s);
            any = true;
        }
        if (any) rebuild();
    }

    /**
     * Reads or downloads one source, then records the result under the lock. The I/O happens
     * outside it, so a slow download never holds up the dashboard or metrics.
     */
    private void load(Source s) {
        String text = null;
        String error;
        int rules = 0;
        try {
            text = s.remote() ? download(s.location) : read(s);
            Blocklist.Builder b = Blocklist.builder();
            if (s.allowlist) b.addAllowList(text); else b.addList(text);
            Blocklist parsed = b.build();
            rules = s.allowlist ? parsed.allowedSize() : parsed.size();
            error = null;
        } catch (IOException | RuntimeException e) {
            text = null;
            error = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        synchronized (this) {
            if (error == null) {
                s.text = text;
                s.rules = rules;
                s.loadedAt = System.currentTimeMillis();
                s.error = null;
                refreshes++;
            } else {
                failures++;
                s.error = error;
                LOG.warning("blocklist " + s.location + " not loaded" + (s.text != null ? " (keeping the last good copy)" : "")
                        + ": " + error);
            }
        }
    }

    private String read(Source s) throws IOException {
        Path path = Path.of(s.location);
        s.fingerprint = fingerprint(path);
        if (Files.size(path) > MAX_LIST_BYTES) throw new IOException("larger than " + (MAX_LIST_BYTES >> 20) + " MiB");
        return Files.readString(path, StandardCharsets.UTF_8);
    }

    private String download(String url) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(60))
                .header("User-Agent", "AxionDNS").GET().build();
        HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream in = response.body()) {
            if (response.statusCode() != 200) throw new IOException("HTTP " + response.statusCode());
            byte[] body = in.readNBytes((int) MAX_LIST_BYTES + 1);
            if (body.length > MAX_LIST_BYTES) throw new IOException("larger than " + (MAX_LIST_BYTES >> 20) + " MiB");
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    private synchronized void rebuild() {
        Blocklist.Builder b = Blocklist.builder();
        for (Source s : sources) {
            if (s.text == null) continue;
            if (s.allowlist) b.addAllowList(s.text); else b.addList(s.text);
        }
        for (String n : allowedNames) b.allow(n);
        current = b.build();
    }

    private static Fingerprint fingerprint(Path f) {
        try {
            BasicFileAttributes a = Files.readAttributes(f, BasicFileAttributes.class);
            return new Fingerprint(a.lastModifiedTime().toMillis(), a.size());
        } catch (IOException e) {
            return new Fingerprint(-1, -1);
        }
    }

    /** True if queries for this name should be blocked. */
    public boolean blocks(String name) {
        return current.blocks(Names.key(name));
    }

    public Mode mode() {
        return mode;
    }

    /** Blocking rules in force. */
    public int size() {
        return current.size();
    }

    public int allowedSize() {
        return current.allowedSize();
    }

    public synchronized List<SourceStatus> sources() {
        List<SourceStatus> out = new ArrayList<>();
        for (Source s : sources) out.add(new SourceStatus(s.location, s.allowlist, s.rules, s.loadedAt, s.error));
        return out;
    }

    public synchronized long refreshes() {
        return refreshes;
    }

    public synchronized long failures() {
        return failures;
    }

    /** Counts of rules per source, for the startup banner. */
    public synchronized Map<String, Integer> summary() {
        Map<String, Integer> out = new LinkedHashMap<>();
        for (Source s : sources) out.put(s.location, s.rules);
        return out;
    }

    @Override
    public synchronized void close() {
        if (scheduler != null) scheduler.shutdownNow();
    }

    /** For tests: a filter over fixed text, with no files or network. */
    public static BlockingFilter of(String list, Mode mode) {
        BlockingFilter f = new BlockingFilter(List.of(), List.of(), List.of(), mode);
        f.current = Blocklist.builder().addList(list).build();
        return f;
    }
}
