package axion.protocol;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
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
