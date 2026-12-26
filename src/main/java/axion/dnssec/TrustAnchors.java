package axion.dnssec;

import java.util.HexFormat;
import java.util.List;

import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.ResourceRecord;

/**
 * The root zone's trust anchors, from https://data.iana.org/root-anchors/root-anchors.xml.
 * KSK-2017 (tag 20326) and KSK-2024 (tag 38696) are both listed so validation keeps working
 * across the 2024-2026 root key rollover.
 */
public final class TrustAnchors {
    public static final List<ResourceRecord> ROOT = List.of(
            ds(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
            ds(38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"));

    private TrustAnchors() {}

    private static ResourceRecord ds(int keyTag, String sha256) {
        return ResourceRecord.of(Names.ROOT, 172800,
                new RData.DS(keyTag, Crypto.RSASHA256, Crypto.DIGEST_SHA256, HexFormat.of().parseHex(sha256)));
    }
}
