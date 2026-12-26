package axion.protocol;

import java.io.Serial;

/** Thrown when bytes off the wire are not a well-formed DNS message. */
public class MessageFormatException extends RuntimeException {
    @Serial
    private static final long serialVersionUID = 1L;

    public MessageFormatException(String message) {
        super(message);
    }
}
