package axion.protocol;

/** Response codes (RFC 1035 §4.1.1). */
public final class Rcode {
    public static final int NOERROR = 0;
    public static final int FORMERR = 1;
    public static final int SERVFAIL = 2;
    public static final int NXDOMAIN = 3;
    public static final int NOTIMP = 4;
    public static final int REFUSED = 5;
    /** The server is not authoritative for the zone (RFC 2136); used to turn away a NOTIFY. */
    public static final int NOTAUTH = 9;

    private Rcode() {}

    public static String toString(int rcode) {
        return switch (rcode) {
            case NOERROR -> "NOERROR";
            case FORMERR -> "FORMERR";
            case SERVFAIL -> "SERVFAIL";
            case NXDOMAIN -> "NXDOMAIN";
            case NOTIMP -> "NOTIMP";
            case REFUSED -> "REFUSED";
            case NOTAUTH -> "NOTAUTH";
            default -> "RCODE" + rcode;
        };
    }
}
