package axion.protocol;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Locale;

import com.code_intelligence.jazzer.junit.FuzzTest;

/**
 * Fuzzes the wire-format decoder, which reads bytes from anyone on the network. Any exception
 * other than {@link MessageFormatException}, any hang and any out-of-memory is a bug. A message
 * that does parse must also encode and parse back to the same message.
 *
 * <p>"The same" ignores letter case in names: compression matches suffixes case-insensitively
 * (names are case-insensitive, RFC 4343), so a later {@code WWW.example} may come back spelled
 * like an earlier {@code www.example}. The question, written first, always keeps its case.
 * The fuzzer found that within seconds, which is what led to this note.
 */
class MessageFuzzTest {
    @FuzzTest(maxDuration = "2m")
    void parseIsTotalAndRoundTrips(byte[] data) {
        Message message;
        try {
            message = Message.parse(data);
        } catch (MessageFormatException e) {
            return; // rejecting bad input is the right answer
        }
        Message once = Message.parse(message.encode());
        assertEquals(message.toString().toLowerCase(Locale.ROOT), once.toString().toLowerCase(Locale.ROOT));
        if (!message.questions().isEmpty()) {
            assertEquals(message.questions().getFirst().name(), once.questions().getFirst().name());
        }
        Message twice = Message.parse(once.encode());
        assertEquals(once, twice, "encoding is stable after one round trip");
    }
}
