package axion.resolver;

import java.util.List;

import axion.protocol.Rcode;
import axion.protocol.ResourceRecord;

/**
 * What a zone or a resolver found for one question: the response code, the three record
 * sections, and whether DNSSEC validation proved the data authentic.
 */
public record LookupResult(int rcode, boolean authoritative, List<ResourceRecord> answers,
                           List<ResourceRecord> authority, List<ResourceRecord> additional,
                           boolean authenticated) {

    public LookupResult {
        answers = List.copyOf(answers);
        authority = List.copyOf(authority);
        additional = List.copyOf(additional);
    }

    public LookupResult(int rcode, boolean authoritative, List<ResourceRecord> answers,
                        List<ResourceRecord> authority, List<ResourceRecord> additional) {
        this(rcode, authoritative, answers, authority, additional, false);
    }

    public LookupResult withAuthenticated(boolean value) {
        return new LookupResult(rcode, authoritative, answers, authority, additional, value);
    }

    public static LookupResult serverFailure() {
        return new LookupResult(Rcode.SERVFAIL, false, List.of(), List.of(), List.of());
    }
}
