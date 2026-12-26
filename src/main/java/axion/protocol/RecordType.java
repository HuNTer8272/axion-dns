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
    public static final int ANY = 255;

    private static final Map<Integer, String> NAMES = Map.of(
            A, "A", NS, "NS", CNAME, "CNAME", SOA, "SOA", PTR, "PTR",
            MX, "MX", TXT, "TXT", AAAA, "AAAA", OPT, "OPT", ANY, "ANY");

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
}
