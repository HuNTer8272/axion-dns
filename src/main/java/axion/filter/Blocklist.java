package axion.filter;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * A set of blocked names, read from the list formats ad blockers publish, and an allowlist that
 * overrides it. Immutable: a refresh builds a new one and swaps it in.
 *
 * <p>Formats, detected line by line, so lists can be mixed:
 * <ul>
 *   <li>hosts file: {@code 0.0.0.0 ads.example.com} blocks that exact name (as Pi-hole does);</li>
 *   <li>plain list: {@code ads.example.com} likewise;</li>
 *   <li>wildcard: {@code *.example.com} blocks every name under it, not the name itself;</li>
 *   <li>Adblock: {@code ||example.com^} blocks the name and everything under it, and
 *       {@code @@||example.com^} is an exception, added to the allowlist.</li>
 * </ul>
 * Comments ({@code #}, {@code !}), rules with options or paths, and lines that are not domain
 * names are skipped and counted.
 */
public final class Blocklist {
    /** Names in hosts files that point at the machine itself, not at anything worth blocking. */
    private static final Set<String> HOSTS_NOISE = Set.of("localhost", "localhost.localdomain", "local", "broadcasthost",
            "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
            "ip6-allhosts", "0.0.0.0");

    public static final Blocklist EMPTY = new Builder().build();

    // Names are stored lowercase with a trailing dot, the form Names.key() gives.
    private final Set<String> exact;
    private final Set<String> under;
    private final Set<String> allowExact;
    private final Set<String> allowUnder;
    private final int skipped;

    private Blocklist(Builder b) {
        this.exact = Set.copyOf(b.exact);
        this.under = Set.copyOf(b.under);
        this.allowExact = Set.copyOf(b.allowExact);
        this.allowUnder = Set.copyOf(b.allowUnder);
        this.skipped = b.skipped;
    }

    /** True if the name is blocked and not allowed. Expects the lowercase, dot-terminated key form. */
    public boolean blocks(String key) {
        if (exact.isEmpty() && under.isEmpty()) return false;
        if (!matches(key, exact, under)) return false;
        return !matches(key, allowExact, allowUnder);
    }

    private static boolean matches(String key, Set<String> exactSet, Set<String> underSet) {
        if (exactSet.contains(key)) return true;
        if (underSet.isEmpty()) return false;
        // Walk up the strict ancestors: a.b.example.com. -> b.example.com. -> example.com. -> com.
        for (int i = key.indexOf('.'); i >= 0 && i < key.length() - 1; i = key.indexOf('.', i + 1)) {
            if (underSet.contains(key.substring(i + 1))) return true;
        }
        return false;
    }

    /** Distinct blocking rules (an Adblock rule counts once though it covers a whole subtree). */
    public int size() {
        Set<String> all = new HashSet<>(exact);
        all.addAll(under);
        return all.size();
    }

    public int allowedSize() {
        Set<String> all = new HashSet<>(allowExact);
        all.addAll(allowUnder);
        return all.size();
    }

    /** Lines that were neither rules nor comments. */
    public int skipped() {
        return skipped;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final Set<String> exact = new HashSet<>();
        private final Set<String> under = new HashSet<>();
        private final Set<String> allowExact = new HashSet<>();
        private final Set<String> allowUnder = new HashSet<>();
        private int skipped;

        private Builder() {}

        /** Adds every rule in a list's text. */
        public Builder addList(String text) {
            text.lines().forEach(line -> addLine(line, false));
            return this;
        }

        /** Adds an allowlist's text: the same formats, but each rule allows instead of blocks. */
        public Builder addAllowList(String text) {
            text.lines().forEach(line -> addLine(line, true));
            return this;
        }

        /** Allows one name and everything under it. */
        public Builder allow(String name) {
            String key = domain(name);
            if (key == null) throw new IllegalArgumentException("not a domain name: " + name);
            allowExact.add(key);
            allowUnder.add(key);
            return this;
        }

        void addLine(String raw, boolean allowing) {
            String line = raw.strip();
            // A hosts-style comment starts a line or follows a space. A '#' inside a word is an
            // Adblock cosmetic rule (example.com##.banner), which must not turn into "block example.com".
            int hash = commentStart(line);
            if (hash >= 0) line = line.substring(0, hash).strip();
            if (line.isEmpty() || line.startsWith("!") || line.startsWith("[")) return; // Adblock comments and headers

            if (line.startsWith("@@||")) {
                String key = adblockDomain(line.substring(4));
                if (key == null) { skipped++; return; }
                allowExact.add(key);
                allowUnder.add(key);
                return;
            }
            if (line.startsWith("||")) {
                String key = adblockDomain(line.substring(2));
                if (key == null) { skipped++; return; }
                (allowing ? allowExact : exact).add(key);
                (allowing ? allowUnder : under).add(key);
                return;
            }

            String[] fields = line.split("\\s+");
            if (fields.length >= 2 && looksLikeAddress(fields[0])) {
                // hosts file: an address and one or more names
                for (int i = 1; i < fields.length; i++) {
                    if (HOSTS_NOISE.contains(fields[i].toLowerCase(Locale.ROOT))) continue;
                    String key = domain(fields[i]);
                    if (key == null) { skipped++; continue; }
                    (allowing ? allowExact : exact).add(key);
                }
                return;
            }
            if (fields.length != 1) { skipped++; return; }
            String name = fields[0];
            if (name.startsWith("*.")) {
                String key = domain(name.substring(2));
                if (key == null) { skipped++; return; }
                (allowing ? allowUnder : under).add(key);
                return;
            }
            String key = domain(name);
            if (key == null) { skipped++; return; }
            (allowing ? allowExact : exact).add(key);
        }

        /** {@code example.com^} with no options or path, else null. */
        private String adblockDomain(String rest) {
            int caret = rest.indexOf('^');
            String body = caret >= 0 ? rest.substring(0, caret) : rest;
            String after = caret >= 0 ? rest.substring(caret + 1) : "";
            // "$important" changes nothing for a DNS filter; any other option narrows the rule to
            // certain pages or request types, which DNS cannot see, so the rule is skipped.
            if (!after.isEmpty() && !after.equals("$important")) return null;
            return domain(body);
        }

        public Blocklist build() {
            return new Blocklist(this);
        }
    }

    private static int commentStart(String line) {
        for (int i = line.indexOf('#'); i >= 0; i = line.indexOf('#', i + 1)) {
            if (i == 0 || Character.isWhitespace(line.charAt(i - 1))) return i;
        }
        return -1;
    }

    private static boolean looksLikeAddress(String s) {
        return s.indexOf(':') >= 0 || (!s.isEmpty() && Character.isDigit(s.charAt(0)) && s.chars().allMatch(c -> c == '.' || Character.isDigit(c)));
    }

    /**
     * The key form of a domain name, or null if the text is not one: letters, digits, hyphens and
     * underscores, labels of 1-63 characters, at least two labels, and not an IP address.
     */
    static String domain(String text) {
        String s = text.toLowerCase(Locale.ROOT);
        if (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        if (s.isEmpty() || s.length() > 253) return null;
        int labels = 0;
        int labelLength = 0;
        boolean allDigits = true;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '.') {
                if (labelLength == 0) return null;
                labels++;
                labelLength = 0;
                continue;
            }
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok) return null;
            if (c < '0' || c > '9') allDigits = false;
            if (++labelLength > 63) return null;
        }
        if (labelLength == 0) return null;
        labels++;
        if (labels < 2 || allDigits) return null;
        return s + ".";
    }
}
