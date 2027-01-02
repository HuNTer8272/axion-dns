package axion.filter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import axion.protocol.Names;

class BlocklistTest {
    private static boolean blocks(Blocklist list, String name) {
        return list.blocks(Names.key(name));
    }

    @Test
    void hostsFilesBlockExactNames() {
        Blocklist list = Blocklist.builder().addList("""
                # StevenBlack-style hosts file
                127.0.0.1 localhost
                ::1 localhost ip6-localhost
                0.0.0.0 0.0.0.0
                0.0.0.0 ads.example.com   # trailing comment
                0.0.0.0\ttracker.example.net telemetry.example.org
                """).build();
        assertTrue(blocks(list, "ads.example.com"));
        assertTrue(blocks(list, "ADS.Example.COM."), "case and the trailing dot do not matter");
        assertTrue(blocks(list, "tracker.example.net"));
        assertTrue(blocks(list, "telemetry.example.org"), "a hosts line may list several names");
        assertFalse(blocks(list, "sub.ads.example.com"), "a hosts entry is one exact name");
        assertFalse(blocks(list, "example.com"));
        assertFalse(blocks(list, "localhost"));
        assertEquals(3, list.size());
    }

    @Test
    void plainDomainListsAndWildcards() {
        Blocklist list = Blocklist.builder().addList("""
                doubleclick.example
                *.metrics.example
                """).build();
        assertTrue(blocks(list, "doubleclick.example"));
        assertFalse(blocks(list, "x.doubleclick.example"));
        assertTrue(blocks(list, "a.metrics.example"));
        assertTrue(blocks(list, "a.b.metrics.example"));
        assertFalse(blocks(list, "metrics.example"), "*.name covers what is under the name, not the name");
    }

    @Test
    void adblockRulesCoverTheNameAndEverythingUnderIt() {
        Blocklist list = Blocklist.builder().addList("""
                [Adblock Plus 2.0]
                ! Title: test list
                ||ads.example^
                ||cdn.tracker.example^$important
                ||page.example^$third-party
                @@||good.ads.example^
                /banner/*
                """).build();
        assertTrue(blocks(list, "ads.example"));
        assertTrue(blocks(list, "x.y.ads.example"));
        assertTrue(blocks(list, "cdn.tracker.example"), "$important still applies to DNS");
        assertFalse(blocks(list, "page.example"), "rules limited by page options cannot be applied to DNS");
        assertFalse(blocks(list, "good.ads.example"), "@@ allows a name in a blocklist");
        assertFalse(blocks(list, "x.good.ads.example"));
    }

    @Test
    void allowlistsWinOverBlocklists() {
        Blocklist list = Blocklist.builder()
                .addList("||example.com^\n0.0.0.0 ads.other.example\n")
                .addAllowList("api.example.com\n")
                .allow("cdn.example.com")
                .build();
        assertTrue(blocks(list, "www.example.com"));
        assertFalse(blocks(list, "api.example.com"));
        assertTrue(blocks(list, "v1.api.example.com"), "an allowlist line is exact, like a blocklist line");
        assertFalse(blocks(list, "cdn.example.com"));
        assertFalse(blocks(list, "img.cdn.example.com"), "--allow covers the name and everything under it");
        assertTrue(blocks(list, "ads.other.example"));
    }

    @Test
    void junkIsSkippedNotFatal() {
        Blocklist list = Blocklist.builder().addList("""
                0.0.0.0 not_a..name
                example.com##.banner
                example.org#@#.ad
                0.0.0.0 1.2.3.4
                0.0.0.0 com
                https://example.com/path
                ok.example
                """).build();
        assertEquals(1, list.size());
        assertTrue(blocks(list, "ok.example"));
        assertFalse(blocks(list, "example.com"), "a cosmetic rule hides page elements, it does not block the site");
        assertFalse(blocks(list, "example.org"));
        assertTrue(list.skipped() >= 6);
    }

    @Test
    void domainValidation() {
        assertEquals("a.example.", Blocklist.domain("A.Example."));
        assertEquals("_dmarc.example.", Blocklist.domain("_dmarc.example"));
        assertEquals("1.example.", Blocklist.domain("1.example"), "a label may start with a digit");
        assertNull(Blocklist.domain("example"), "a single label is not something to block");
        assertNull(Blocklist.domain("192.168.1.1"));
        assertNull(Blocklist.domain("a." + "b".repeat(64) + ".example"));
        assertNull(Blocklist.domain("exa mple.com"));
    }
}
