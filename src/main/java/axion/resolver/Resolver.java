package axion.resolver;

import java.io.IOException;

import axion.protocol.Question;

/** Answers questions for names this server is not authoritative for. */
public interface Resolver {
    LookupResult resolve(Question question) throws IOException;

    /**
     * Resolves with the client's CD (checking disabled) bit. Only validating resolvers care:
     * with CD set they return the answer without judging its DNSSEC signatures.
     */
    default LookupResult resolve(Question question, boolean checkingDisabled) throws IOException {
        return resolve(question);
    }
}
