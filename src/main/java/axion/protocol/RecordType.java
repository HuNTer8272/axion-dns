package axion.protocol;

import java.util.Locale;
import java.util.Map;

/** Record type codes (RFC 1035 §3.2.2 and later RFCs). Kept as ints so unknown types survive a round trip. */
public final class RecordType {
    public static final int A = 1;
    public static final int NS = 2;
    public static final int CNAME = 5;
    public static final int SOA = 6;
    public static final int PTR = 12;
    public static final int MX = 15;
    public static final int TXT = 16;
    public static final int AAAA = 28;
    public static final int OPT = 41;
    public static final int DS = 43;
    public static final int RRSIG = 46;
    public static final int NSEC = 47;
    public static final int DNSKEY = 48;
    public static final int NSEC3 = 50;
    public static final int NSEC3PARAM = 51;
    public static final int IXFR = 251;
    public static final int AXFR = 252;
    public static final int ANY = 255;

    private static final Map<Integer, String> NAMES = Map.ofEntries(
            Map.entry(A, "A"), Map.entry(NS, "NS"), Map.entry(CNAME, "CNAME"), Map.entry(SOA, "SOA"),
            Map.entry(PTR, "PTR"), Map.entry(MX, "MX"), Map.entry(TXT, "TXT"), Map.entry(AAAA, "AAAA"),
            Map.entry(OPT, "OPT"), Map.entry(DS, "DS"), Map.entry(RRSIG, "RRSIG"), Map.entry(NSEC, "NSEC"),
            Map.entry(DNSKEY, "DNSKEY"), Map.entry(NSEC3, "NSEC3"), Map.entry(NSEC3PARAM, "NSEC3PARAM"),
            Map.entry(IXFR, "IXFR"), Map.entry(AXFR, "AXFR"), Map.entry(ANY, "ANY"));

    private RecordType() {}

    public static String toString(int type) {
        String name = NAMES.get(type);
        return name != null ? name : "TYPE" + type;
    }

    /** Parses a mnemonic such as {@code AAAA}, or the generic {@code TYPE123} form from RFC 3597. */
    public static int parse(String text) {
        String upper = text.toUpperCase(Locale.ROOT);
        for (Map.Entry<Integer, String> e : NAMES.entrySet()) {
            if (e.getValue().equals(upper)) return e.getKey();
        }
        if (upper.startsWith("TYPE")) {
            try {
                int code = Integer.parseInt(upper.substring(4));
                if (code >= 0 && code <= 0xFFFF) return code;
            } catch (NumberFormatException ignored) {
                // fall through to the error below
            }
        }
        throw new IllegalArgumentException("unknown record type: " + text);
    }

    /** Types that only make sense to DNSSEC-aware clients, and are stripped for everyone else. */
    public static boolean isDnssec(int type) {
        return type == RRSIG || type == NSEC || type == NSEC3;
    }
}
