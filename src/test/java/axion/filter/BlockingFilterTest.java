package axion.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

class BlockingFilterTest {
    @TempDir
    Path dir;

    @Test
    void filesAreReloadedWhenTheyChange() throws IOException {
        Path list = dir.resolve("hosts");
        Files.writeString(list, "0.0.0.0 ads.example.com\n");
        try (BlockingFilter f = new BlockingFilter(List.of(list.toString()), List.of(), List.of(), BlockingFilter.Mode.NULL)) {
            assertEquals(1, f.loadAll());
            assertTrue(f.blocks("ads.example.com."));
            assertFalse(f.blocks("new.example.com"));

            Files.writeString(list, "0.0.0.0 ads.example.com\n0.0.0.0 new.example.com\n");
            Files.setLastModifiedTime(list, FileTime.fromMillis(System.currentTimeMillis() + 5_000));
            f.checkFiles();
            assertTrue(f.blocks("new.example.com"));
            assertEquals(2, f.size());
        }
    }

    @Test
    void aBrokenSourceKeepsItsLastGoodCopy() throws IOException {
        Path list = dir.resolve("list.txt");
        Files.writeString(list, "tracker.example\n");
        try (BlockingFilter f = new BlockingFilter(List.of(list.toString(), dir.resolve("missing.txt").toString()),
                List.of(), List.of(), BlockingFilter.Mode.NULL)) {
            f.loadAll();
            assertTrue(f.blocks("tracker.example"));
            assertEquals(1, f.failures(), "the missing file fails, the other still loads");
            assertNotNull(f.sources().get(1).error());

            Files.delete(list);
            f.checkFiles();
            assertTrue(f.blocks("tracker.example"), "a list that vanishes keeps blocking what it blocked");
            assertNotNull(f.sources().getFirst().error());
        }
    }

    @Test
    void urlsAreDownloadedAndRefreshed() throws IOException {
        AtomicReference<String> body = new AtomicReference<>("||ads.example^\n");
        AtomicInteger status = new AtomicInteger(200);
        AtomicReference<String> agent = new AtomicReference<>();
        HttpServer http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        http.createContext("/list.txt", exchange -> {
            agent.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status.get(), bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        http.start();
        String url = "http://127.0.0.1:" + http.getAddress().getPort() + "/list.txt";
        try (BlockingFilter f = new BlockingFilter(List.of(url), List.of(), List.of("ok.ads.example"), BlockingFilter.Mode.NULL)) {
            f.loadAll();
            assertTrue(f.blocks("x.ads.example"));
            assertFalse(f.blocks("ok.ads.example"), "--allow wins");
            assertEquals("AxionDNS", agent.get());

            body.set("||ads.example^\n||more.example^\n");
            f.refreshUrls();
            assertTrue(f.blocks("more.example"));

            status.set(503);
            f.refreshUrls();
            assertTrue(f.blocks("more.example"), "a failed download keeps the last good copy");
            assertTrue(f.sources().getFirst().error().contains("503"));
            status.set(200);
            f.refreshUrls();
            assertNull(f.sources().getFirst().error());
        } finally {
            http.stop(0);
        }
    }

    @Test
    void badAllowedNamesAreRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> new BlockingFilter(List.of(), List.of(), List.of("not a name"), BlockingFilter.Mode.NULL));
    }
}
