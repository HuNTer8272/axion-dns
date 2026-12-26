package axion.zone;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import axion.protocol.DnsClass;
import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;

/**
 * Reads RFC 1035 §5 master files: {@code $ORIGIN}, {@code $TTL}, relative names, {@code @},
 * blank owners, parentheses across lines, comments, quoted strings, and TTLs like {@code 1h30m}.
 * Supported types are A, AAAA, NS, CNAME, PTR, MX, TXT and SOA.
 */
public final class ZoneParser {
    private static final Pattern TTL = Pattern.compile("(?:\\d{1,10}[smhdwSMHDW]?)+");
    private static final Pattern TTL_PART = Pattern.compile("(\\d+)([smhdwSMHDW]?)");

    private record Token(String text, boolean quoted) {}

    /** One logical record: everything up to the end of the line or the closing parenthesis. */
    private record Entry(int line, boolean inheritsOwner, List<Token> tokens) {}

    private final String source;
    private String origin;
    private long defaultTtl = -1;
    private String lastOwner;

    private ZoneParser(String source, String origin) {
        this.source = source;
        this.origin = origin == null ? null : Names.absolute(origin);
    }

    public static Zone parse(Path file) throws IOException, ZoneParseException {
        return parse(Files.readString(file), null, file.toString());
    }

    /**
     * @param origin the origin to start with, or null to require a {@code $ORIGIN} line
     * @param source a name for error messages, usually the file name
     */
    public static Zone parse(String text, String origin, String source) throws ZoneParseException {
        return new ZoneParser(source, origin).run(text);
    }

    private Zone run(String text) throws ZoneParseException {
        List<ResourceRecord> records = new ArrayList<>();
        String apex = null;
        for (Entry entry : tokenize(text)) {
            try {
                ResourceRecord rr = parseEntry(entry);
                if (rr == null) continue;
                if (apex == null) {
                    if (rr.type() != RecordType.SOA) throw new IllegalArgumentException("the first record must be the SOA");
                    apex = rr.name();
                }
                records.add(rr);
            } catch (IllegalArgumentException e) {
                throw new ZoneParseException(source, entry.line(), e.getMessage());
            }
        }
        if (apex == null) throw new ZoneParseException(source, 0, "no SOA record");
        try {
            return new Zone(apex, records);
        } catch (IllegalArgumentException e) {
            throw new ZoneParseException(source, 0, e.getMessage());
        }
    }

    /** Returns the record on this entry, or null for a directive. */
    private ResourceRecord parseEntry(Entry entry) {
        List<Token> t = entry.tokens();
        Token first = t.getFirst();
        if (!entry.inheritsOwner() && !first.quoted() && first.text().startsWith("$")) {
            switch (first.text().toUpperCase(Locale.ROOT)) {
                case "$ORIGIN" -> {
                    String value = argument(t, "$ORIGIN");
                    if (!value.endsWith(".")) throw new IllegalArgumentException("$ORIGIN must be an absolute name");
                    origin = checkedName(value);
                }
                case "$TTL" -> defaultTtl = parseTtl(argument(t, "$TTL"));
                default -> throw new IllegalArgumentException(first.text() + " is not supported");
            }
            return null;
        }
        if (origin == null) throw new IllegalArgumentException("no $ORIGIN before the first record");

        int i = 0;
        String owner;
        if (entry.inheritsOwner()) {
            if (lastOwner == null) throw new IllegalArgumentException("record has no owner name");
            owner = lastOwner;
        } else {
            owner = name(t.get(i++).text());
        }

        long ttl = -1;
        for (int k = 0; k < 2 && i < t.size(); k++) { // [ttl] [class] in either order
            String s = t.get(i).text();
            if (ttl < 0 && TTL.matcher(s).matches()) {
                ttl = parseTtl(s);
                i++;
            } else if (s.equalsIgnoreCase("IN")) {
                i++;
            } else if (s.equalsIgnoreCase("CH") || s.equalsIgnoreCase("HS")) {
                throw new IllegalArgumentException("only class IN is supported");
            } else {
                break;
            }
        }
        if (i >= t.size()) throw new IllegalArgumentException("missing record type");
        int type = RecordType.parse(t.get(i++).text());
        if (ttl < 0) ttl = defaultTtl;
        if (ttl < 0) throw new IllegalArgumentException("no TTL on the record and no $TTL set");

        RData data = rdata(type, t.subList(i, t.size()));
        lastOwner = owner;
        return new ResourceRecord(owner, type, DnsClass.IN, ttl, data);
    }

    private RData rdata(int type, List<Token> fields) {
        return switch (type) {
            case RecordType.A -> RData.A.parse(fields(fields, 1, type).getFirst());
            case RecordType.AAAA -> RData.AAAA.parse(fields(fields, 1, type).getFirst());
            case RecordType.NS -> new RData.NS(name(fields(fields, 1, type).getFirst()));
            case RecordType.CNAME -> new RData.CNAME(name(fields(fields, 1, type).getFirst()));
            case RecordType.PTR -> new RData.PTR(name(fields(fields, 1, type).getFirst()));
            case RecordType.MX -> {
                List<String> f = fields(fields, 2, type);
                yield new RData.MX((int) unsigned(f.get(0), 0xFFFF, "MX preference"), name(f.get(1)));
            }
            case RecordType.TXT -> txt(fields);
            case RecordType.SOA -> {
                List<String> f = fields(fields, 7, type);
                yield new RData.SOA(name(f.get(0)), name(f.get(1)), unsigned(f.get(2), 0xFFFFFFFFL, "serial"),
                        parseTtl(f.get(3)), parseTtl(f.get(4)), parseTtl(f.get(5)), parseTtl(f.get(6)));
            }
            case RecordType.DNSKEY -> {
                List<String> f = atLeast(fields, 4, type);
                yield new RData.DNSKEY((int) unsigned(f.get(0), 0xFFFF, "DNSKEY flags"),
                        (int) unsigned(f.get(1), 0xFF, "DNSKEY protocol"),
                        (int) unsigned(f.get(2), 0xFF, "DNSKEY algorithm"), base64(f.subList(3, f.size())));
            }
            case RecordType.DS -> {
                List<String> f = atLeast(fields, 4, type);
                yield new RData.DS((int) unsigned(f.get(0), 0xFFFF, "DS key tag"),
                        (int) unsigned(f.get(1), 0xFF, "DS algorithm"),
                        (int) unsigned(f.get(2), 0xFF, "DS digest type"), hex(String.join("", f.subList(3, f.size()))));
            }
            case RecordType.RRSIG -> {
                List<String> f = atLeast(fields, 9, type);
                yield new RData.RRSIG(RecordType.parse(f.get(0)), (int) unsigned(f.get(1), 0xFF, "RRSIG algorithm"),
                        (int) unsigned(f.get(2), 0xFF, "RRSIG labels"), parseTtl(f.get(3)),
                        signatureTime(f.get(4)), signatureTime(f.get(5)),
                        (int) unsigned(f.get(6), 0xFFFF, "RRSIG key tag"), name(f.get(7)), base64(f.subList(8, f.size())));
            }
            case RecordType.NSEC -> {
                List<String> f = atLeast(fields, 1, type);
                yield new RData.NSEC(name(f.get(0)), types(f.subList(1, f.size())));
            }
            case RecordType.NSEC3 -> {
                List<String> f = atLeast(fields, 5, type);
                yield new RData.NSEC3((int) unsigned(f.get(0), 0xFF, "NSEC3 algorithm"),
                        (int) unsigned(f.get(1), 0xFF, "NSEC3 flags"), (int) unsigned(f.get(2), 0xFFFF, "NSEC3 iterations"),
                        f.get(3).equals("-") ? new byte[0] : hex(f.get(3)), RData.Base32Hex.decode(f.get(4)),
                        types(f.subList(5, f.size())));
            }
            default -> throw new IllegalArgumentException(RecordType.toString(type) + " records are not supported in zone files");
        };
    }

    /** Each quoted string becomes one or more character-strings; long ones are split at 255 bytes. */
    private static RData txt(List<Token> fields) {
        if (fields.isEmpty()) throw new IllegalArgumentException("TXT needs at least one string");
        List<String> strings = new ArrayList<>();
        for (Token token : fields) {
            byte[] bytes = unescape(token.text());
            int offset = 0;
            do {
                int n = Math.min(255, bytes.length - offset);
                strings.add(new String(bytes, offset, n, ISO_8859_1));
                offset += n;
            } while (offset < bytes.length);
        }
        return new RData.TXT(strings);
    }

    private String name(String text) {
        return checkedName(Names.resolve(text, origin));
    }

    private static String checkedName(String name) {
        Names.toWireLabels(name); // throws if a label or the whole name is too long
        return name;
    }

    private static List<String> fields(List<Token> fields, int count, int type) {
        if (fields.size() != count) {
            throw new IllegalArgumentException(RecordType.toString(type) + " takes " + count
                    + (count == 1 ? " field" : " fields") + ", found " + fields.size());
        }
        return fields.stream().map(Token::text).toList();
    }

    private static List<String> atLeast(List<Token> fields, int count, int type) {
        if (fields.size() < count) {
            throw new IllegalArgumentException(RecordType.toString(type) + " takes at least " + count + " fields, found " + fields.size());
        }
        return fields.stream().map(Token::text).toList();
    }

    /** Base64 may be split across several fields (and lines, inside parentheses). */
    private static byte[] base64(List<String> parts) {
        try {
            return Base64.getDecoder().decode(String.join("", parts));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("bad base64 data");
        }
    }

    private static byte[] hex(String text) {
        try {
            return HexFormat.of().parseHex(text);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("bad hex data: " + text);
        }
    }

    private static Set<Integer> types(List<String> names) {
        Set<Integer> types = new TreeSet<>();
        for (String n : names) types.add(RecordType.parse(n));
        return types;
    }

    /** RRSIG times are YYYYMMDDHHmmSS in UTC, or plain seconds since 1970 (RFC 4034 §3.2). */
    private static long signatureTime(String text) {
        if (text.length() == 14 && text.chars().allMatch(Character::isDigit)) {
            return LocalDateTime.parse(text, SIGNATURE_TIME).toEpochSecond(ZoneOffset.UTC);
        }
        return unsigned(text, 0xFFFFFFFFL, "signature time");
    }

    private static final DateTimeFormatter SIGNATURE_TIME = DateTimeFormatter.ofPattern("uuuuMMddHHmmss");

    private static String argument(List<Token> t, String directive) {
        if (t.size() != 2) throw new IllegalArgumentException(directive + " takes one argument");
        return t.get(1).text();
    }

    private static long unsigned(String text, long max, String what) {
        try {
            long v = Long.parseLong(text);
            if (v >= 0 && v <= max) return v;
        } catch (NumberFormatException ignored) {
            // reported below
        }
        throw new IllegalArgumentException("bad " + what + ": " + text);
    }

    static long parseTtl(String text) {
        if (!TTL.matcher(text).matches()) throw new IllegalArgumentException("bad TTL: " + text);
        Matcher m = TTL_PART.matcher(text);
        long total = 0;
        while (m.find()) {
            long unit = switch (m.group(2).toLowerCase(Locale.ROOT)) {
                case "", "s" -> 1;
                case "m" -> 60;
                case "h" -> 3_600;
                case "d" -> 86_400;
                default -> 604_800; // "w"
            };
            total += Long.parseLong(m.group(1)) * unit;
        }
        if (total > Integer.MAX_VALUE) throw new IllegalArgumentException("TTL too large: " + text);
        return total;
    }

    /** Turns {@code \"}, {@code \\} and {@code \DDD} escapes into bytes; other text is UTF-8. */
    static byte[] unescape(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        StringBuilder plain = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c != '\\') {
                plain.append(c);
                continue;
            }
            out.writeBytes(plain.toString().getBytes(UTF_8));
            plain.setLength(0);
            if (i + 3 < s.length() && s.substring(i + 1, i + 4).matches("\\d{3}")) {
                int v = Integer.parseInt(s.substring(i + 1, i + 4));
                if (v > 255) throw new IllegalArgumentException("bad escape \\" + v);
                out.write(v);
                i += 3;
            } else if (i + 1 < s.length()) {
                plain.append(s.charAt(++i));
            } else {
                throw new IllegalArgumentException("dangling backslash");
            }
        }
        out.writeBytes(plain.toString().getBytes(UTF_8));
        return out.toByteArray();
    }

    private List<Entry> tokenize(String text) throws ZoneParseException {
        List<Entry> entries = new ArrayList<>();
        String[] lines = text.split("\\R", -1);
        List<Token> tokens = new ArrayList<>();
        int depth = 0;
        int startLine = 0;
        boolean inheritsOwner = false;
        for (int n = 0; n < lines.length; n++) {
            String line = lines[n];
            if (depth == 0) {
                tokens = new ArrayList<>();
                startLine = n + 1;
                inheritsOwner = !line.isEmpty() && (line.charAt(0) == ' ' || line.charAt(0) == '\t');
            }
            int j = 0;
            while (j < line.length()) {
                char c = line.charAt(j);
                if (c == ';') break;
                if (Character.isWhitespace(c)) {
                    j++;
                } else if (c == '(') {
                    depth++;
                    j++;
                } else if (c == ')') {
                    if (depth == 0) throw new ZoneParseException(source, n + 1, "')' without '('");
                    depth--;
                    j++;
                } else if (c == '"') {
                    StringBuilder sb = new StringBuilder();
                    j++;
                    boolean closed = false;
                    while (j < line.length()) {
                        char d = line.charAt(j);
                        if (d == '\\' && j + 1 < line.length()) {
                            sb.append(d).append(line.charAt(j + 1));
                            j += 2;
                        } else if (d == '"') {
                            closed = true;
                            j++;
                            break;
                        } else {
                            sb.append(d);
                            j++;
                        }
                    }
                    if (!closed) throw new ZoneParseException(source, n + 1, "unterminated string");
                    tokens.add(new Token(sb.toString(), true));
                } else {
                    int k = j;
                    while (k < line.length() && !Character.isWhitespace(line.charAt(k)) && "();\"".indexOf(line.charAt(k)) < 0) k++;
                    tokens.add(new Token(line.substring(j, k), false));
                    j = k;
                }
            }
            if (depth == 0 && !tokens.isEmpty()) entries.add(new Entry(startLine, inheritsOwner, tokens));
        }
        if (depth != 0) throw new ZoneParseException(source, startLine, "'(' is never closed");
        return entries;
    }
}
