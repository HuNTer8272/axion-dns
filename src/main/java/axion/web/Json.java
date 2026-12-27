package axion.web;

/**
 * A minimal JSON writer, enough for the dashboard's API without a library. Commas are placed
 * automatically; strings are escaped per RFC 8259, including every control character, so names
 * from DNS queries (which can hold any byte) cannot break the document.
 */
final class Json {
    private final StringBuilder out = new StringBuilder(8192);
    private boolean needComma;

    Json begin() {
        comma();
        out.append('{');
        needComma = false;
        return this;
    }

    Json end() {
        out.append('}');
        needComma = true;
        return this;
    }

    Json beginArray() {
        comma();
        out.append('[');
        needComma = false;
        return this;
    }

    Json endArray() {
        out.append(']');
        needComma = true;
        return this;
    }

    Json key(String name) {
        comma();
        string(name);
        out.append(':');
        needComma = false;
        return this;
    }

    Json field(String name, String value) {
        key(name);
        return value(value);
    }

    Json field(String name, long value) {
        key(name);
        return value(value);
    }

    Json field(String name, double value) {
        key(name);
        return value(value);
    }

    Json field(String name, boolean value) {
        key(name);
        comma();
        out.append(value);
        needComma = true;
        return this;
    }

    Json value(String value) {
        comma();
        if (value == null) out.append("null");
        else string(value);
        needComma = true;
        return this;
    }

    Json value(long value) {
        comma();
        out.append(value);
        needComma = true;
        return this;
    }

    Json value(double value) {
        comma();
        if (Double.isNaN(value) || Double.isInfinite(value)) out.append("null");
        else out.append(Math.round(value * 1000) / 1000.0);
        needComma = true;
        return this;
    }

    Json nullValue() {
        comma();
        out.append("null");
        needComma = true;
        return this;
    }

    private void comma() {
        if (needComma) out.append(',');
    }

    private void string(String s) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                // < > & escaped too, so the JSON is safe even if someone embeds it in HTML
                case '<' -> out.append("\\u003c");
                case '>' -> out.append("\\u003e");
                case '&' -> out.append("\\u0026");
                default -> {
                    if (c < 0x20 || c == 0x2028 || c == 0x2029) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        out.append('"');
    }

    @Override
    public String toString() {
        return out.toString();
    }
}
