package axion.resolver;

import java.util.List;

import axion.protocol.Rcode;
import axion.protocol.ResourceRecord;

/** What a zone or a resolver found for one question: the response code and the three record sections. */
public record LookupResult(int rcode, boolean authoritative, List<ResourceRecord> answers,
                           List<ResourceRecord> authority, List<ResourceRecord> additional) {

    public LookupResult {
        answers = List.copyOf(answers);
        authority = List.copyOf(authority);
        additional = List.copyOf(additional);
    }

    public static LookupResult serverFailure() {
        return new LookupResult(Rcode.SERVFAIL, false, List.of(), List.of(), List.of());
    }
}
