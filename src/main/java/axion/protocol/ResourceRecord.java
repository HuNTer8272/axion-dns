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
            return "; EDNS: version 0, udp " + dnsClass + ((ttl & DO_BIT) != 0 ? ", flags: do" : "");
        }
        return name + "\t" + ttl + "\t" + DnsClass.toString(dnsClass) + "\t" + RecordType.toString(type) + "\t" + data;
    }
}
