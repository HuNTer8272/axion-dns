package axion.protocol;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.StringJoiner;

/**
 * The typed data part of a resource record. The interface is sealed, so the codec's switch over
 * it is checked for exhaustiveness by the compiler. Types this server does not model are kept as
 * raw bytes in {@link Unknown} and passed through untouched (RFC 3597).
 */
public sealed interface RData {

    record A(Inet4Address address) implements RData {
        public A {
            Objects.requireNonNull(address);
        }

        /** Parses a dotted-quad literal. Never touches DNS. */
        public static A parse(String literal) {
            String[] parts = literal.split("\\.", -1);
            if (parts.length != 4) throw new IllegalArgumentException("not an IPv4 address: " + literal);
            byte[] bytes = new byte[4];
            for (int i = 0; i < 4; i++) {
                if (!parts[i].matches("\\d{1,3}")) throw new IllegalArgumentException("not an IPv4 address: " + literal);
                int value = Integer.parseInt(parts[i]);
                if (value > 255) throw new IllegalArgumentException("not an IPv4 address: " + literal);
                bytes[i] = (byte) value;
            }
            return new A(Addresses.ipv4(bytes));
        }

        @Override
        public String toString() {
            return address.getHostAddress();
        }
    }

    record AAAA(Inet6Address address) implements RData {
        public AAAA {
            Objects.requireNonNull(address);
        }

        /** Parses an IPv6 literal. The brackets make the JDK reject anything else instead of looking it up. */
        public static AAAA parse(String literal) {
            if (literal.indexOf(':') < 0 || !literal.matches("[0-9A-Fa-f:.]+")) {
                throw new IllegalArgumentException("not an IPv6 address: " + literal);
            }
            try {
                byte[] raw = InetAddress.getByName("[" + literal + "]").getAddress();
                if (raw.length == 4) { // the JDK collapses ::ffff:a.b.c.d to IPv4; map it back
                    byte[] mapped = new byte[16];
                    mapped[10] = (byte) 0xFF;
                    mapped[11] = (byte) 0xFF;
                    System.arraycopy(raw, 0, mapped, 12, 4);
                    raw = mapped;
                }
                return new AAAA(Addresses.ipv6(raw));
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("not an IPv6 address: " + literal);
            }
        }

        @Override
        public String toString() {
            return address.getHostAddress();
        }
    }

    record NS(String host) implements RData {
        public NS {
            host = Names.absolute(host);
        }

        @Override
        public String toString() {
            return host;
        }
    }

    record CNAME(String target) implements RData {
        public CNAME {
            target = Names.absolute(target);
        }

        @Override
        public String toString() {
            return target;
        }
    }

    record PTR(String host) implements RData {
        public PTR {
            host = Names.absolute(host);
        }

        @Override
        public String toString() {
            return host;
        }
    }

    record MX(int preference, String exchange) implements RData {
        public MX {
            if (preference < 0 || preference > 0xFFFF) throw new IllegalArgumentException("MX preference out of range");
            exchange = Names.absolute(exchange);
        }

        @Override
        public String toString() {
            return preference + " " + exchange;
        }
    }

    /** Character-strings are held one char per byte (ISO-8859-1), so arbitrary bytes round-trip exactly. */
    record TXT(List<String> strings) implements RData {
        public TXT {
            strings = List.copyOf(strings);
            if (strings.isEmpty()) throw new IllegalArgumentException("TXT needs at least one string");
            for (String s : strings) {
                if (s.length() > 255) throw new IllegalArgumentException("TXT string longer than 255 bytes");
                if (s.chars().anyMatch(c -> c > 0xFF)) throw new IllegalArgumentException("TXT string must hold bytes");
            }
        }

        @Override
        public String toString() {
            StringJoiner joiner = new StringJoiner(" ");
            for (String s : strings) {
                StringBuilder sb = new StringBuilder("\"");
                for (char c : s.toCharArray()) {
                    if (c == '"' || c == '\\') sb.append('\\').append(c);
                    else if (c < 0x20 || c > 0x7E) sb.append('\\').append(String.format("%03d", (int) c));
                    else sb.append(c);
                }
                joiner.add(sb.append('"'));
            }
            return joiner.toString();
        }
    }

    record SOA(String mname, String rname, long serial, long refresh, long retry, long expire, long minimum)
            implements RData {
        public SOA {
            mname = Names.absolute(mname);
            rname = Names.absolute(rname);
            for (long v : new long[] {serial, refresh, retry, expire, minimum}) {
                if (v < 0 || v > 0xFFFFFFFFL) throw new IllegalArgumentException("SOA field out of range: " + v);
            }
        }

        @Override
        public String toString() {
            return mname + " " + rname + " " + serial + " " + refresh + " " + retry + " " + expire + " " + minimum;
        }
    }

    /** Opaque data for a type this server does not interpret. */
    record Unknown(byte[] data) implements RData {
        public Unknown {
            data = data.clone();
        }

        @Override
        public byte[] data() {
            return data.clone();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Unknown other && Arrays.equals(data, other.data);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(data);
        }

        @Override
        public String toString() {
            return "\\# " + data.length + (data.length == 0 ? "" : " " + HexFormat.of().formatHex(data));
        }
    }

    /** A zone's public key (RFC 4034 §2). */
    record DNSKEY(int flags, int protocol, int algorithm, byte[] publicKey) implements RData {
        /** The Zone Key flag: only keys with it may sign zone data. */
        public static final int ZONE = 0x0100;
        /** The Secure Entry Point flag, set on key-signing keys. */
        public static final int SEP = 0x0001;

        public DNSKEY {
            publicKey = publicKey.clone();
        }

        @Override
        public byte[] publicKey() {
            return publicKey.clone();
        }

        /** The 16-bit tag that RRSIG and DS records use to point at this key (RFC 4034 Appendix B). */
        public int keyTag() {
            byte[] rdata = new byte[4 + publicKey.length];
            rdata[0] = (byte) (flags >>> 8);
            rdata[1] = (byte) flags;
            rdata[2] = (byte) protocol;
            rdata[3] = (byte) algorithm;
            System.arraycopy(publicKey, 0, rdata, 4, publicKey.length);
            long sum = 0;
            for (int i = 0; i < rdata.length; i++) {
                sum += (i & 1) == 0 ? (rdata[i] & 0xFF) << 8 : rdata[i] & 0xFF;
            }
            sum += (sum >>> 16) & 0xFFFF;
            return (int) (sum & 0xFFFF);
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof DNSKEY k && flags == k.flags && protocol == k.protocol
                    && algorithm == k.algorithm && Arrays.equals(publicKey, k.publicKey);
        }

        @Override
        public int hashCode() {
            return Objects.hash(flags, protocol, algorithm, Arrays.hashCode(publicKey));
        }

        @Override
        public String toString() {
            return flags + " " + protocol + " " + algorithm + " " + Base64.getEncoder().encodeToString(publicKey)
                    + " ; key id = " + keyTag();
        }
    }

    /** A digest of a child zone's key, published in the parent (RFC 4034 §5). */
    record DS(int keyTag, int algorithm, int digestType, byte[] digest) implements RData {
        public DS {
            digest = digest.clone();
        }

        @Override
        public byte[] digest() {
            return digest.clone();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof DS d && keyTag == d.keyTag && algorithm == d.algorithm
                    && digestType == d.digestType && Arrays.equals(digest, d.digest);
        }

        @Override
        public int hashCode() {
            return Objects.hash(keyTag, algorithm, digestType, Arrays.hashCode(digest));
        }

        @Override
        public String toString() {
            return keyTag + " " + algorithm + " " + digestType + " " + HexFormat.of().withUpperCase().formatHex(digest);
        }
    }

    /** A signature over one RRset (RFC 4034 §3). Times are seconds since 1970, as unsigned 32-bit values. */
    record RRSIG(int typeCovered, int algorithm, int labels, long originalTtl, long expiration, long inception,
                 int keyTag, String signer, byte[] signature) implements RData {
        public RRSIG {
            signer = Names.absolute(signer);
            signature = signature.clone();
        }

        @Override
        public byte[] signature() {
            return signature.clone();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof RRSIG s && typeCovered == s.typeCovered && algorithm == s.algorithm
                    && labels == s.labels && originalTtl == s.originalTtl && expiration == s.expiration
                    && inception == s.inception && keyTag == s.keyTag && Names.equal(signer, s.signer)
                    && Arrays.equals(signature, s.signature);
        }

        @Override
        public int hashCode() {
            return Objects.hash(typeCovered, algorithm, labels, keyTag, Names.key(signer), Arrays.hashCode(signature));
        }

        @Override
        public String toString() {
            return RecordType.toString(typeCovered) + " " + algorithm + " " + labels + " " + originalTtl + " "
                    + timestamp(expiration) + " " + timestamp(inception) + " " + keyTag + " " + signer + " "
                    + Base64.getEncoder().encodeToString(signature);
        }

        private static String timestamp(long seconds) {
            return java.time.format.DateTimeFormatter.ofPattern("yyyyMMddHHmmss")
                    .withZone(java.time.ZoneOffset.UTC)
                    .format(java.time.Instant.ofEpochSecond(seconds));
        }
    }

    /** Proves which names and types do not exist by naming the next name in the zone (RFC 4034 §4). */
    record NSEC(String next, Set<Integer> types) implements RData {
        public NSEC {
            next = Names.absolute(next);
            types = Set.copyOf(types);
        }

        @Override
        public String toString() {
            return next + " " + TypeBitmap.describe(types);
        }
    }

    /** Like NSEC, but over hashed names so the zone cannot be walked (RFC 5155). */
    record NSEC3(int hashAlgorithm, int flags, int iterations, byte[] salt, byte[] nextHash, Set<Integer> types)
            implements RData {
        /** Opt-out: unsigned delegations may lie between this record and the next. */
        public static final int OPT_OUT = 0x01;

        public NSEC3 {
            salt = salt.clone();
            nextHash = nextHash.clone();
            types = Set.copyOf(types);
        }

        @Override
        public byte[] salt() {
            return salt.clone();
        }

        @Override
        public byte[] nextHash() {
            return nextHash.clone();
        }

        public boolean optOut() {
            return (flags & OPT_OUT) != 0;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof NSEC3 n && hashAlgorithm == n.hashAlgorithm && flags == n.flags
                    && iterations == n.iterations && Arrays.equals(salt, n.salt)
                    && Arrays.equals(nextHash, n.nextHash) && types.equals(n.types);
        }

        @Override
        public int hashCode() {
            return Objects.hash(hashAlgorithm, flags, iterations, Arrays.hashCode(salt), Arrays.hashCode(nextHash), types);
        }

        @Override
        public String toString() {
            return hashAlgorithm + " " + flags + " " + iterations + " "
                    + (salt.length == 0 ? "-" : HexFormat.of().withUpperCase().formatHex(salt)) + " "
                    + Base32Hex.encode(nextHash) + " " + TypeBitmap.describe(types);
        }
    }

    /** The type bitmap shared by NSEC and NSEC3 (RFC 4034 §4.1.2). */
    final class TypeBitmap {
        private TypeBitmap() {}

        static String describe(Set<Integer> types) {
            return types.stream().sorted().map(RecordType::toString).collect(java.util.stream.Collectors.joining(" "));
        }

        static byte[] encode(Set<Integer> types) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            int[] sorted = types.stream().mapToInt(Integer::intValue).sorted().toArray();
            int i = 0;
            while (i < sorted.length) {
                int window = sorted[i] >>> 8;
                byte[] bits = new byte[32];
                int length = 0;
                while (i < sorted.length && sorted[i] >>> 8 == window) {
                    int low = sorted[i] & 0xFF;
                    bits[low / 8] |= (byte) (0x80 >>> (low % 8));
                    length = low / 8 + 1;
                    i++;
                }
                out.write(window);
                out.write(length);
                out.write(bits, 0, length);
            }
            return out.toByteArray();
        }

        static Set<Integer> decode(byte[] data) {
            Set<Integer> types = new java.util.TreeSet<>();
            int pos = 0;
            while (pos < data.length) {
                if (pos + 2 > data.length) throw new IllegalArgumentException("truncated type bitmap");
                int window = data[pos] & 0xFF;
                int length = data[pos + 1] & 0xFF;
                if (length < 1 || length > 32 || pos + 2 + length > data.length) {
                    throw new IllegalArgumentException("bad type bitmap window");
                }
                for (int b = 0; b < length; b++) {
                    int bits = data[pos + 2 + b] & 0xFF;
                    for (int bit = 0; bit < 8; bit++) {
                        if ((bits & (0x80 >>> bit)) != 0) types.add(window * 256 + b * 8 + bit);
                    }
                }
                pos += 2 + length;
            }
            return types;
        }
    }

    /** Base32 with the "extended hex" alphabet, used for NSEC3 owner names (RFC 4648 §7). */
    final class Base32Hex {
        private static final String ALPHABET = "0123456789abcdefghijklmnopqrstuv";

        private Base32Hex() {}

        public static String encode(byte[] data) {
            StringBuilder sb = new StringBuilder();
            int buffer = 0;
            int bits = 0;
            for (byte b : data) {
                buffer = (buffer << 8) | (b & 0xFF);
                bits += 8;
                while (bits >= 5) {
                    sb.append(ALPHABET.charAt((buffer >>> (bits - 5)) & 31));
                    bits -= 5;
                }
            }
            if (bits > 0) sb.append(ALPHABET.charAt((buffer << (5 - bits)) & 31));
            return sb.toString();
        }

        public static byte[] decode(String text) {
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            int buffer = 0;
            int bits = 0;
            for (char c : text.toLowerCase(java.util.Locale.ROOT).toCharArray()) {
                int v = ALPHABET.indexOf(c);
                if (v < 0) throw new IllegalArgumentException("not base32hex: " + text);
                buffer = (buffer << 5) | v;
                bits += 5;
                if (bits >= 8) {
                    out.write((buffer >>> (bits - 8)) & 0xFF);
                    bits -= 8;
                }
            }
            return out.toByteArray();
        }
    }

    /** Builds address objects from raw bytes without any lookups. */
    final class Addresses {
        private Addresses() {}

        static Inet4Address ipv4(byte[] bytes) {
            try {
                return (Inet4Address) InetAddress.getByAddress(bytes);
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("IPv4 address must be 4 bytes");
            }
        }

        static Inet6Address ipv6(byte[] bytes) {
            try {
                return Inet6Address.getByAddress(null, bytes, (NetworkInterface) null);
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("IPv6 address must be 16 bytes");
            }
        }
    }
}
