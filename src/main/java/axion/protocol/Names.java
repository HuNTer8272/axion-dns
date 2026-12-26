package axion.protocol;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Domain names in presentation form, such as {@code "www.example.com."}.
 *
 * <p>Names keep the case they arrived in, because resolvers that use 0x20 case randomisation
 * expect the question echoed back exactly. Every comparison ignores ASCII case, as RFC 4343
 * requires. Bytes that are not printable ASCII are written as {@code \DDD} escapes, so a name
 * string is always ASCII.
 */
public final class Names {
    public static final String ROOT = ".";
    public static final int MAX_LABEL_LENGTH = 63;
    public static final int MAX_NAME_LENGTH = 255;

    private Names() {}

    /** Returns the name with its trailing dot. */
    public static String absolute(String name) {
        if (name.isEmpty() || name.equals(ROOT)) return ROOT;
        return endsWithUnescapedDot(name) ? name : name + ".";
    }

    /** Case-folded absolute form, for use as a map key. */
    public static String key(String name) {
        return asciiLower(absolute(name));
    }

    public static boolean equal(String a, String b) {
        return key(a).equals(key(b));
    }

    /** True if {@code name} is {@code zone} itself or anywhere below it. */
    public static boolean isSubdomain(String name, String zone) {
        List<String> n = splitLabels(key(name));
        List<String> z = splitLabels(key(zone));
        return z.size() <= n.size() && n.subList(n.size() - z.size(), n.size()).equals(z);
    }

    /** The name one label up, the root for a top-level name, or null for the root itself. */
    public static String parent(String name) {
        List<String> labels = splitLabels(absolute(name));
        if (labels.isEmpty()) return null;
        if (labels.size() == 1) return ROOT;
        return String.join(".", labels.subList(1, labels.size())) + ".";
    }

    public static int labelCount(String name) {
        return splitLabels(absolute(name)).size();
    }

    /** Resolves a zone-file name against an origin: {@code @} is the origin, relative names get it appended. */
    public static String resolve(String name, String origin) {
        if (name.equals("@")) return absolute(origin);
        if (endsWithUnescapedDot(name)) return name;
        String o = absolute(origin);
        return o.equals(ROOT) ? name + "." : name + "." + o;
    }

    /** The name's labels as raw bytes, validated against the RFC 1035 length limits. */
    public static List<byte[]> toWireLabels(String name) {
        List<byte[]> out = new ArrayList<>();
        int total = 1; // the terminating zero-length label
        for (String label : splitLabels(absolute(name))) {
            byte[] bytes = decodeLabel(label);
            if (bytes.length > MAX_LABEL_LENGTH) {
                throw new IllegalArgumentException("label longer than 63 bytes in " + name);
            }
            total += bytes.length + 1;
            out.add(bytes);
        }
        if (total > MAX_NAME_LENGTH) throw new IllegalArgumentException("name longer than 255 bytes: " + name);
        return out;
    }

    /** Presentation form of one wire label. */
    static String escapeLabel(byte[] buf, int offset, int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = offset; i < offset + length; i++) {
            int b = buf[i] & 0xFF;
            if (b == '.' || b == '\\') {
                sb.append('\\').append((char) b);
            } else if (b < 0x21 || b > 0x7E) {
                sb.append('\\').append(String.format("%03d", b));
            } else {
                sb.append((char) b);
            }
        }
        return sb.toString();
    }

    /** Splits a name at its unescaped dots. Labels stay in presentation form. */
    static List<String> splitLabels(String name) {
        List<String> out = new ArrayList<>();
        if (name.isEmpty() || name.equals(ROOT)) return out;
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '\\' && i + 1 < name.length()) {
                current.append(c).append(name.charAt(++i));
            } else if (c == '.') {
                if (current.isEmpty()) throw new IllegalArgumentException("empty label in " + name);
                out.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        if (!current.isEmpty()) out.add(current.toString());
        return out;
    }

    private static byte[] decodeLabel(String label) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(label.length());
        for (int i = 0; i < label.length(); i++) {
            char c = label.charAt(i);
            if (c == '\\') {
                if (isDigits(label, i + 1)) {
                    int value = Integer.parseInt(label.substring(i + 1, i + 4));
                    if (value > 255) throw new IllegalArgumentException("bad escape in label " + label);
                    out.write(value);
                    i += 3;
                } else if (i + 1 < label.length()) {
                    out.write(label.charAt(++i));
                } else {
                    throw new IllegalArgumentException("dangling backslash in label " + label);
                }
            } else if (c > 0x7E) {
                throw new IllegalArgumentException("non-ASCII name " + label + ": use its punycode (xn--) form");
            } else {
                out.write(c);
            }
        }
        return out.toByteArray();
    }

    private static boolean isDigits(String s, int from) {
        if (from + 3 > s.length()) return false;
        for (int i = from; i < from + 3; i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') return false;
        }
        return true;
    }

    static boolean endsWithUnescapedDot(String s) {
        if (!s.endsWith(".")) return false;
        int backslashes = 0;
        for (int i = s.length() - 2; i >= 0 && s.charAt(i) == '\\'; i--) backslashes++;
        return backslashes % 2 == 0;
    }

    static String asciiLower(String s) {
        char[] chars = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                if (chars == null) chars = s.toCharArray();
                chars[i] = (char) (c + ('a' - 'A'));
            }
        }
        return chars == null ? s : new String(chars);
    }
}
