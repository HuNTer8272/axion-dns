package axion.protocol;

import java.util.Objects;

/** One resource record: owner name, type, class, TTL in seconds, and typed data. */
public record ResourceRecord(String name, int type, int dnsClass, long ttl, RData data) {

    public ResourceRecord {
        name = Names.absolute(Objects.requireNonNull(name, "name"));
        Objects.requireNonNull(data, "data");
        if (type < 0 || type > 0xFFFF) throw new IllegalArgumentException("type out of range: " + type);
        if (dnsClass < 0 || dnsClass > 0xFFFF) throw new IllegalArgumentException("class out of range: " + dnsClass);
        if (ttl < 0 || ttl > 0xFFFFFFFFL) throw new IllegalArgumentException("TTL out of range: " + ttl);
        if (!(data instanceof RData.Unknown) && typeOf(data) != type) {
            throw new IllegalArgumentException(RecordType.toString(type) + " record cannot hold " + data.getClass().getSimpleName());
        }
    }

    /** An IN-class record whose type follows from its data. */
    public static ResourceRecord of(String name, long ttl, RData data) {
        return new ResourceRecord(name, typeOf(data), DnsClass.IN, ttl, data);
    }

    /** The DO ("DNSSEC OK") flag inside an OPT record's TTL field (RFC 3225). */
    public static final long DO_BIT = 0x8000;

    /** The EDNS(0) OPT pseudo-record (RFC 6891): the class field carries the UDP payload size. */
    public static ResourceRecord opt(int udpPayloadSize) {
        return opt(udpPayloadSize, false);
    }

    public static ResourceRecord opt(int udpPayloadSize, boolean dnssecOk) {
        return new ResourceRecord(Names.ROOT, RecordType.OPT, udpPayloadSize, dnssecOk ? DO_BIT : 0,
                new RData.Unknown(new byte[0]));
    }

    /** Extended DNS Error info code for "Blocked": the server's own blocklist stopped the query (RFC 8914 §4.16). */
    public static final int EDE_BLOCKED = 15;
    private static final int EDNS_OPTION_EDE = 15;

    /** An OPT record carrying one Extended DNS Error option (RFC 8914): a code and short text. */
    public static ResourceRecord optWithError(int udpPayloadSize, boolean dnssecOk, int infoCode, String text) {
        byte[] extra = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int length = 2 + extra.length;
        byte[] option = new byte[4 + length];
        option[0] = (byte) (EDNS_OPTION_EDE >>> 8);
        option[1] = (byte) EDNS_OPTION_EDE;
        option[2] = (byte) (length >>> 8);
        option[3] = (byte) length;
        option[4] = (byte) (infoCode >>> 8);
        option[5] = (byte) infoCode;
        System.arraycopy(extra, 0, option, 6, extra.length);
        return new ResourceRecord(Names.ROOT, RecordType.OPT, udpPayloadSize, dnssecOk ? DO_BIT : 0, new RData.Unknown(option));
    }

    /** The Extended DNS Error info code in an OPT record, or -1 if it carries none. */
    public int extendedError() {
        if (type != RecordType.OPT || !(data instanceof RData.Unknown u)) return -1;
        byte[] b = u.data();
        for (int i = 0; i + 4 <= b.length; ) {
            int code = ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
            int len = ((b[i + 2] & 0xFF) << 8) | (b[i + 3] & 0xFF);
            if (code == EDNS_OPTION_EDE && len >= 2 && i + 6 <= b.length) return ((b[i + 4] & 0xFF) << 8) | (b[i + 5] & 0xFF);
            i += 4 + len;
        }
        return -1;
    }

    public ResourceRecord withName(String newName) {
        return new ResourceRecord(newName, type, dnsClass, ttl, data);
    }

    public ResourceRecord withTtl(long newTtl) {
        return new ResourceRecord(name, type, dnsClass, newTtl, data);
    }

    public static int typeOf(RData data) {
        return switch (data) {
            case RData.A a -> RecordType.A;
            case RData.AAAA a -> RecordType.AAAA;
            case RData.NS ns -> RecordType.NS;
            case RData.CNAME c -> RecordType.CNAME;
            case RData.PTR p -> RecordType.PTR;
            case RData.MX mx -> RecordType.MX;
            case RData.TXT txt -> RecordType.TXT;
            case RData.SOA soa -> RecordType.SOA;
            case RData.DNSKEY k -> RecordType.DNSKEY;
            case RData.DS ds -> RecordType.DS;
            case RData.RRSIG sig -> RecordType.RRSIG;
            case RData.NSEC nsec -> RecordType.NSEC;
            case RData.NSEC3 nsec3 -> RecordType.NSEC3;
            case RData.Unknown u -> throw new IllegalArgumentException("opaque data has no implied type");
        };
    }

    @Override
    public String toString() {
        if (type == RecordType.OPT) {
            int ede = extendedError();
            return "; EDNS: version 0, udp " + dnsClass + ((ttl & DO_BIT) != 0 ? ", flags: do" : "")
                    + (ede == EDE_BLOCKED ? "\n; EDE: 15 (Blocked)" : ede >= 0 ? "\n; EDE: " + ede : "");
        }
        return name + "\t" + ttl + "\t" + DnsClass.toString(dnsClass) + "\t" + RecordType.toString(type) + "\t" + data;
    }
}
