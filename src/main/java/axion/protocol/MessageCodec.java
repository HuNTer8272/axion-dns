package axion.protocol;

import static java.nio.charset.StandardCharsets.ISO_8859_1;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Converts between {@link Message} and the RFC 1035 wire format, including name compression. */
final class MessageCodec {

    private MessageCodec() {}

    static Message decode(byte[] wire) {
        try {
            Reader r = new Reader(wire);
            int id = r.u16();
            int flags = r.u16();
            int questionCount = r.u16();
            int answerCount = r.u16();
            int authorityCount = r.u16();
            int additionalCount = r.u16();
            List<Question> questions = new ArrayList<>(Math.min(questionCount, 4));
            for (int i = 0; i < questionCount; i++) {
                questions.add(new Question(r.name(), r.u16(), r.u16()));
            }
            List<ResourceRecord> answers = records(r, answerCount);
            List<ResourceRecord> authority = records(r, authorityCount);
            List<ResourceRecord> additional = records(r, additionalCount);
            return new Message(Header.fromFlags(id, flags), questions, answers, authority, additional);
        } catch (IllegalArgumentException e) {
            throw new MessageFormatException(e.getMessage());
        }
    }

    static byte[] encode(Message m) {
        Writer w = new Writer();
        Header h = m.header();
        w.u16(h.id());
        w.u16(h.flags());
        w.u16(m.questions().size());
        w.u16(m.answers().size());
        w.u16(m.authority().size());
        w.u16(m.additional().size());
        for (Question q : m.questions()) {
            w.name(q.name());
            w.u16(q.type());
            w.u16(q.dnsClass());
        }
        for (ResourceRecord rr : m.answers()) writeRecord(w, rr);
        for (ResourceRecord rr : m.authority()) writeRecord(w, rr);
        for (ResourceRecord rr : m.additional()) writeRecord(w, rr);
        return w.toByteArray();
    }

    private static List<ResourceRecord> records(Reader r, int count) {
        List<ResourceRecord> out = new ArrayList<>(Math.min(count, 32));
        for (int i = 0; i < count; i++) {
            String name = r.name();
            int type = r.u16();
            int dnsClass = r.u16();
            long ttl = r.u32();
            int length = r.u16();
            int end = r.position() + length;
            if (end > r.limit()) throw new MessageFormatException("record data runs past the end of the message");
            RData data = rdata(r, type, length, end);
            if (r.position() != end) {
                throw new MessageFormatException("bad data length for " + RecordType.toString(type) + " record");
            }
            // RFC 2181 §8: a TTL with the top bit set is treated as zero. OPT uses the field for flags instead.
            if (type != RecordType.OPT && ttl > Integer.MAX_VALUE) ttl = 0;
            out.add(new ResourceRecord(name, type, dnsClass, ttl, data));
        }
        return out;
    }

    private static RData rdata(Reader r, int type, int length, int end) {
        return switch (type) {
            case RecordType.A -> {
                requireLength(type, length, 4);
                yield new RData.A(RData.Addresses.ipv4(r.bytes(4)));
            }
            case RecordType.AAAA -> {
                requireLength(type, length, 16);
                yield new RData.AAAA(RData.Addresses.ipv6(r.bytes(16)));
            }
            case RecordType.NS -> new RData.NS(r.name());
            case RecordType.CNAME -> new RData.CNAME(r.name());
            case RecordType.PTR -> new RData.PTR(r.name());
            case RecordType.MX -> new RData.MX(r.u16(), r.name());
            case RecordType.TXT -> {
                List<String> strings = new ArrayList<>();
                while (r.position() < end) strings.add(new String(r.bytes(r.u8()), ISO_8859_1));
                yield new RData.TXT(strings);
            }
            case RecordType.SOA -> new RData.SOA(r.name(), r.name(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32());
            case RecordType.DNSKEY -> {
                if (length < 4) throw new MessageFormatException("DNSKEY data too short");
                yield new RData.DNSKEY(r.u16(), r.u8(), r.u8(), r.bytes(length - 4));
            }
            case RecordType.DS -> {
                if (length < 4) throw new MessageFormatException("DS data too short");
                yield new RData.DS(r.u16(), r.u8(), r.u8(), r.bytes(length - 4));
            }
            case RecordType.RRSIG -> {
                if (length < 18) throw new MessageFormatException("RRSIG data too short");
                int covered = r.u16();
                int algorithm = r.u8();
                int labels = r.u8();
                long originalTtl = r.u32();
                long expiration = r.u32();
                long inception = r.u32();
                int keyTag = r.u16();
                String signer = r.name();
                if (r.position() > end) throw new MessageFormatException("RRSIG signer runs past its data");
                yield new RData.RRSIG(covered, algorithm, labels, originalTtl, expiration, inception, keyTag,
                        signer, r.bytes(end - r.position()));
            }
            case RecordType.NSEC -> {
                String next = r.name();
                if (r.position() > end) throw new MessageFormatException("NSEC next name runs past its data");
                yield new RData.NSEC(next, RData.TypeBitmap.decode(r.bytes(end - r.position())));
            }
            case RecordType.NSEC3 -> {
                int hash = r.u8();
                int flags = r.u8();
                int iterations = r.u16();
                byte[] salt = r.bytes(r.u8());
                byte[] next = r.bytes(r.u8());
                if (r.position() > end) throw new MessageFormatException("NSEC3 runs past its data");
                yield new RData.NSEC3(hash, flags, iterations, salt, next, RData.TypeBitmap.decode(r.bytes(end - r.position())));
            }
            default -> new RData.Unknown(r.bytes(length));
        };
    }

    private static void requireLength(int type, int actual, int expected) {
        if (actual != expected) {
            throw new MessageFormatException(RecordType.toString(type) + " data must be " + expected + " bytes, was " + actual);
        }
    }

    private static void writeRecord(Writer w, ResourceRecord rr) {
        w.name(rr.name());
        w.u16(rr.type());
        w.u16(rr.dnsClass());
        w.u32(rr.ttl());
        int lengthAt = w.position();
        w.u16(0); // patched below once the data length is known
        writeRData(w, rr.data(), false);
        int length = w.position() - lengthAt - 2;
        if (length > 0xFFFF) throw new IllegalArgumentException("record data longer than 65535 bytes");
        w.patchU16(lengthAt, length);
    }

    /**
     * Writes record data. In canonical form (RFC 4034 §6.2) names are never compressed and are
     * lower-cased, except the NSEC next name, which RFC 6840 §5.1 says to leave alone.
     */
    private static void writeRData(Writer w, RData data, boolean canonical) {
        boolean compress = !canonical;
        switch (data) {
            case RData.A a -> w.bytes(a.address().getAddress());
            case RData.AAAA a -> w.bytes(a.address().getAddress());
            case RData.NS ns -> w.name(ns.host(), compress, canonical);
            case RData.CNAME c -> w.name(c.target(), compress, canonical);
            case RData.PTR p -> w.name(p.host(), compress, canonical);
            case RData.MX mx -> {
                w.u16(mx.preference());
                w.name(mx.exchange(), compress, canonical);
            }
            case RData.TXT txt -> {
                for (String s : txt.strings()) {
                    byte[] bytes = s.getBytes(ISO_8859_1);
                    w.u8(bytes.length);
                    w.bytes(bytes);
                }
            }
            case RData.SOA soa -> {
                w.name(soa.mname(), compress, canonical);
                w.name(soa.rname(), compress, canonical);
                w.u32(soa.serial());
                w.u32(soa.refresh());
                w.u32(soa.retry());
                w.u32(soa.expire());
                w.u32(soa.minimum());
            }
            case RData.DNSKEY k -> {
                w.u16(k.flags());
                w.u8(k.protocol());
                w.u8(k.algorithm());
                w.bytes(k.publicKey());
            }
            case RData.DS ds -> {
                w.u16(ds.keyTag());
                w.u8(ds.algorithm());
                w.u8(ds.digestType());
                w.bytes(ds.digest());
            }
            case RData.RRSIG sig -> {
                writeRrsigHeader(w, sig, canonical);
                w.bytes(sig.signature());
            }
            case RData.NSEC nsec -> {
                w.name(nsec.next(), false, false); // RFC 4034 §4.1.1: never compressed
                w.bytes(RData.TypeBitmap.encode(nsec.types()));
            }
            case RData.NSEC3 n -> {
                w.u8(n.hashAlgorithm());
                w.u8(n.flags());
                w.u16(n.iterations());
                w.u8(n.salt().length);
                w.bytes(n.salt());
                w.u8(n.nextHash().length);
                w.bytes(n.nextHash());
                w.bytes(RData.TypeBitmap.encode(n.types()));
            }
            case RData.Unknown u -> w.bytes(u.data());
        }
    }

    /** The RRSIG fields that precede the signature itself; this is also the start of the signed data. */
    private static void writeRrsigHeader(Writer w, RData.RRSIG sig, boolean canonical) {
        w.u16(sig.typeCovered());
        w.u8(sig.algorithm());
        w.u8(sig.labels());
        w.u32(sig.originalTtl());
        w.u32(sig.expiration());
        w.u32(sig.inception());
        w.u16(sig.keyTag());
        w.name(sig.signer(), false, canonical); // RFC 4034 §3.1.7: never compressed
    }

    /** Record data in canonical form, for signing, sorting RRsets and DS digests. */
    static byte[] canonicalRData(RData data) {
        Writer w = new Writer();
        writeRData(w, data, true);
        return w.toByteArray();
    }

    /** RRSIG data up to but excluding the signature, in canonical form (RFC 4034 §3.1.8.1). */
    static byte[] canonicalRrsigHeader(RData.RRSIG sig) {
        Writer w = new Writer();
        writeRrsigHeader(w, sig, true);
        return w.toByteArray();
    }

    /** A name as uncompressed, lower-cased wire bytes. */
    static byte[] canonicalName(String name) {
        Writer w = new Writer();
        w.name(name, false, true);
        return w.toByteArray();
    }

    /** Bounds-checked reads over a received message. */
    private static final class Reader {
        private final byte[] buf;
        private int pos;

        Reader(byte[] buf) {
            this.buf = buf;
        }

        int position() {
            return pos;
        }

        int limit() {
            return buf.length;
        }

        private void need(int n) {
            if (pos + n > buf.length) throw new MessageFormatException("message truncated at offset " + pos);
        }

        int u8() {
            need(1);
            return buf[pos++] & 0xFF;
        }

        int u16() {
            need(2);
            int v = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
            pos += 2;
            return v;
        }

        long u32() {
            need(4);
            long v = ((long) (buf[pos] & 0xFF) << 24) | ((buf[pos + 1] & 0xFF) << 16)
                    | ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
            pos += 4;
            return v;
        }

        byte[] bytes(int n) {
            need(n);
            byte[] out = Arrays.copyOfRange(buf, pos, pos + n);
            pos += n;
            return out;
        }

        /**
         * Reads a possibly compressed name (RFC 1035 §4.1.4). Pointers must point backwards and
         * the expanded name may not exceed 255 bytes; any pointer loop has to repeat a label, so
         * the length limit is what guarantees this terminates on hostile input.
         */
        String name() {
            StringBuilder sb = new StringBuilder();
            int p = pos;
            int wireLength = 1;
            boolean jumped = false;
            while (true) {
                if (p >= buf.length) throw new MessageFormatException("name runs past the end of the message");
                int len = buf[p] & 0xFF;
                if ((len & 0xC0) == 0xC0) {
                    if (p + 1 >= buf.length) throw new MessageFormatException("truncated compression pointer");
                    int target = ((len & 0x3F) << 8) | (buf[p + 1] & 0xFF);
                    if (target >= p) throw new MessageFormatException("compression pointer does not point backwards");
                    if (!jumped) {
                        pos = p + 2;
                        jumped = true;
                    }
                    p = target;
                } else if ((len & 0xC0) != 0) {
                    throw new MessageFormatException("unsupported label type");
                } else if (len == 0) {
                    if (!jumped) pos = p + 1;
                    return sb.isEmpty() ? Names.ROOT : sb.toString();
                } else {
                    if (p + 1 + len > buf.length) throw new MessageFormatException("label runs past the end of the message");
                    wireLength += len + 1;
                    if (wireLength > Names.MAX_NAME_LENGTH) throw new MessageFormatException("name longer than 255 bytes");
                    sb.append(Names.escapeLabel(buf, p + 1, len)).append('.');
                    p += 1 + len;
                }
            }
        }
    }

    /** A growable output buffer that remembers where each name suffix was written, for compression. */
    private static final class Writer {
        private static final int MAX_POINTER = 0x3FFF;

        private byte[] buf = new byte[512];
        private int pos;
        private final Map<String, Integer> suffixes = new HashMap<>();

        private void ensure(int n) {
            if (pos + n > buf.length) buf = Arrays.copyOf(buf, Math.max(buf.length * 2, pos + n));
        }

        void u8(int v) {
            ensure(1);
            buf[pos++] = (byte) v;
        }

        void u16(int v) {
            ensure(2);
            buf[pos++] = (byte) (v >>> 8);
            buf[pos++] = (byte) v;
        }

        void u32(long v) {
            ensure(4);
            buf[pos++] = (byte) (v >>> 24);
            buf[pos++] = (byte) (v >>> 16);
            buf[pos++] = (byte) (v >>> 8);
            buf[pos++] = (byte) v;
        }

        void bytes(byte[] b) {
            ensure(b.length);
            System.arraycopy(b, 0, buf, pos, b.length);
            pos += b.length;
        }

        int position() {
            return pos;
        }

        void patchU16(int at, int v) {
            buf[at] = (byte) (v >>> 8);
            buf[at + 1] = (byte) v;
        }

        /** Writes a name, replacing its longest already-written suffix with a pointer. */
        void name(String name) {
            name(name, true, false);
        }

        void name(String name, boolean compress, boolean lowercase) {
            List<byte[]> labels = Names.toWireLabels(name);
            for (int i = 0; i < labels.size(); i++) {
                String suffix = suffixKey(labels, i);
                Integer earlier = compress ? suffixes.get(suffix) : null;
                if (earlier != null) {
                    u16(0xC000 | earlier);
                    return;
                }
                if (compress && pos <= MAX_POINTER) suffixes.put(suffix, pos);
                byte[] label = labels.get(i);
                u8(label.length);
                if (lowercase) {
                    label = label.clone();
                    for (int j = 0; j < label.length; j++) {
                        if (label[j] >= 'A' && label[j] <= 'Z') label[j] += 32;
                    }
                }
                bytes(label);
            }
            u8(0);
        }

        /** A case-folded, length-prefixed key, so labels that contain dots cannot collide. */
        private static String suffixKey(List<byte[]> labels, int from) {
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < labels.size(); i++) {
                byte[] label = labels.get(i);
                sb.append((char) label.length);
                for (byte b : label) {
                    int c = b & 0xFF;
                    sb.append((char) (c >= 'A' && c <= 'Z' ? c + 32 : c));
                }
            }
            return sb.toString();
        }

        byte[] toByteArray() {
            return Arrays.copyOf(buf, pos);
        }
    }
}
