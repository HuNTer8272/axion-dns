package axion.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import axion.protocol.Message;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

class ZoneReloaderTest {
    private static final String ZONE = """
            $ORIGIN example.test.
            $TTL 300
            @     SOA  ns1 hostmaster %d 7200 3600 1209600 300
            @     NS   ns1
            ns1   A    192.0.2.53
            %s
            """;

    @TempDir
    Path dir;
    private Path file;
    private QueryHandler handler;
    private ZoneReloader reloader;

    @BeforeEach
    void setUp() throws IOException, ZoneParseException {
        file = dir.resolve("example.test.zone");
        Files.writeString(file, ZONE.formatted(1, "www A 192.0.2.80"));
        var zone = ZoneParser.parse(file);
        handler = new QueryHandler(List.of(zone), null, a -> false, new Stats());
        reloader = new ZoneReloader(List.of(file), List.of(zone), handler);
    }

    private Message ask(String name) {
        return handler.answer(Message.query(1, name, RecordType.A, false), InetAddress.getLoopbackAddress());
    }

    private void write(String text) throws IOException {
        Files.writeString(file, text);
        // Make the change visible even on filesystems with coarse timestamps.
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 5_000 * (reloader.reloads() + reloader.failures() + 1)));
    }

    @Test
    void picksUpAChangedFile() throws IOException {
        assertEquals(Rcode.NXDOMAIN, ask("new.example.test.").rcode());
        write(ZONE.formatted(2, "www A 192.0.2.80\nnew A 192.0.2.99"));
        reloader.checkForChanges();
        assertEquals("192.0.2.99", ask("new.example.test.").answers().getFirst().data().toString());
        assertEquals(1, reloader.reloads());
        assertEquals(2, reloader.zones().getFirst().serial());
        assertNull(reloader.lastError());
    }

    @Test
    void doesNothingWhenNothingChanged() {
        reloader.checkForChanges();
        assertEquals(0, reloader.reloads());
    }

    @Test
    void aBrokenFileKeepsTheOldZoneServing() throws IOException {
        write(ZONE.formatted(2, "www A 999.1.1.1"));
        reloader.checkForChanges();
        assertEquals(0, reloader.reloads());
        assertEquals(1, reloader.failures());
        assertTrue(reloader.lastError().contains("999.1.1.1"), reloader.lastError());
        assertEquals("192.0.2.80", ask("www.example.test.").answers().getFirst().data().toString());

        write(ZONE.formatted(2, "www A 192.0.2.81")); // fixed: the next change loads
        reloader.checkForChanges();
        assertEquals("192.0.2.81", ask("www.example.test.").answers().getFirst().data().toString());
        assertNull(reloader.lastError());
    }

    @Test
    void aDeletedFileIsAFailureNotACrash() throws IOException {
        Files.delete(file);
        reloader.checkForChanges();
        assertEquals(1, reloader.failures());
        assertEquals("192.0.2.80", ask("www.example.test.").answers().getFirst().data().toString());
    }

    @Test
    void manualReloadReportsTheSerialChange() throws IOException {
        write(ZONE.formatted(7, "www A 192.0.2.80"));
        ZoneReloader.Outcome outcome = reloader.reload();
        assertTrue(outcome.ok());
        assertTrue(outcome.message().contains("1 -> 7"), outcome.message());
        reloader.close();
        assertFalse(reloader.zones().isEmpty());
    }
}
