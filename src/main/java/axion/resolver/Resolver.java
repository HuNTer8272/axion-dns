package axion.resolver;

import java.io.IOException;

import axion.protocol.Question;

/** Answers questions for names this server is not authoritative for. */
public interface Resolver {
    LookupResult resolve(Question question) throws IOException;
}
