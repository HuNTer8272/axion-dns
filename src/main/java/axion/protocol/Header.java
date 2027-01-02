package axion.protocol;

/**
 * The fixed 12-byte message header (RFC 1035 §4.1.1), minus the section counts, including the
 * DNSSEC AD (authentic data) and CD (checking disabled) bits from RFC 4035 §3.2.
 */
public record Header(int id, boolean response, int opcode, boolean authoritative, boolean truncated,
                     boolean recursionDesired, boolean recursionAvailable, boolean authenticData,
                     boolean checkingDisabled, int rcode) {

    public static final int OPCODE_QUERY = 0;
    /** A primary telling its secondaries that a zone changed (RFC 1996). */
    public static final int OPCODE_NOTIFY = 4;

    public Header {
        if (id < 0 || id > 0xFFFF) throw new IllegalArgumentException("id out of range: " + id);
        if (opcode < 0 || opcode > 0xF) throw new IllegalArgumentException("opcode out of range: " + opcode);
        if (rcode < 0 || rcode > 0xF) throw new IllegalArgumentException("rcode out of range: " + rcode);
    }

    int flags() {
        int flags = (opcode << 11) | rcode;
        if (response) flags |= 0x8000;
        if (authoritative) flags |= 0x0400;
        if (truncated) flags |= 0x0200;
        if (recursionDesired) flags |= 0x0100;
        if (recursionAvailable) flags |= 0x0080;
        if (authenticData) flags |= 0x0020;
        if (checkingDisabled) flags |= 0x0010;
        return flags;
    }

    static Header fromFlags(int id, int flags) {
        return new Header(id,
                (flags & 0x8000) != 0,
                (flags >>> 11) & 0xF,
                (flags & 0x0400) != 0,
                (flags & 0x0200) != 0,
                (flags & 0x0100) != 0,
                (flags & 0x0080) != 0,
                (flags & 0x0020) != 0,
                (flags & 0x0010) != 0,
                flags & 0xF);
    }
}
