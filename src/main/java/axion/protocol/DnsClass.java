package axion.protocol;

/** Record class codes. In practice everything is IN. */
public final class DnsClass {
    public static final int IN = 1;
    public static final int CH = 3;
    public static final int ANY = 255;

    private DnsClass() {}

    public static String toString(int dnsClass) {
        return switch (dnsClass) {
            case IN -> "IN";
            case CH -> "CH";
            case ANY -> "ANY";
            default -> "CLASS" + dnsClass;
        };
    }
}
