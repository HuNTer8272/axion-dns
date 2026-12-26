package axion.zone;

import java.io.Serial;

/** A zone file could not be loaded. The message names the file and line. */
public class ZoneParseException extends Exception {
    @Serial
    private static final long serialVersionUID = 1L;

    private final int line;

    public ZoneParseException(String source, int line, String message) {
        super(source + (line > 0 ? ":" + line : "") + ": " + message);
        this.line = line;
    }

    /** The 1-based line the problem is on, or 0 if it concerns the zone as a whole. */
    public int line() {
        return line;
    }
}
