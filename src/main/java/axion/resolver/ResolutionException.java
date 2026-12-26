package axion.resolver;

import java.io.IOException;
import java.io.Serial;

/** A name could not be resolved: every server failed, or a loop or depth limit was hit. */
public class ResolutionException extends IOException {
    @Serial
    private static final long serialVersionUID = 1L;

    public ResolutionException(String message) {
        super(message);
    }

    public ResolutionException(String message, Throwable cause) {
        super(message, cause);
    }
}
