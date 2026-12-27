package axion.dnssec;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Logger;

import axion.protocol.Question;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;
import axion.resolver.RecursiveResolver;
import axion.resolver.Resolver;

/**
 * Resolves with a {@link RecursiveResolver}, then validates the answer. Secure answers get the
 * AD flag; bogus ones become SERVFAIL, so a forged answer never reaches the client. A client can
 * set CD (checking disabled) to get the raw answer anyway, for debugging (RFC 4035 §3.2.2).
 */
public final class ValidatingResolver implements Resolver {
    private static final Logger LOG = Logger.getLogger(ValidatingResolver.class.getName());

    private final RecursiveResolver resolver;
    private final Validator validator;
    private final LongAdder secure = new LongAdder();
    private final LongAdder insecure = new LongAdder();
    private final LongAdder bogus = new LongAdder();

    public ValidatingResolver(RecursiveResolver resolver) {
        this(resolver, TrustAnchors.ROOT);
    }

    public ValidatingResolver(RecursiveResolver resolver, List<ResourceRecord> rootAnchors) {
        this.resolver = resolver;
        Validator.Lookup lookup = new Validator.Lookup() {
            @Override
            public LookupResult lookup(String name, int type) throws IOException {
                return resolver.resolve(new Question(name, type));
            }

            @Override
            public String zoneOf(String name) {
                return resolver.zoneOf(name);
            }
        };
        this.validator = new Validator(lookup, rootAnchors, () -> System.currentTimeMillis() / 1000);
    }

    public long secureCount() {
        return secure.sum();
    }

    public long insecureCount() {
        return insecure.sum();
    }

    /** Answers rejected because their signatures or proofs failed: forged, broken or misconfigured. */
    public long bogusCount() {
        return bogus.sum();
    }

    @Override
    public LookupResult resolve(Question question) throws IOException {
        return resolve(question, false);
    }

    @Override
    public LookupResult resolve(Question question, boolean checkingDisabled) throws IOException {
        LookupResult result = resolver.resolve(question);
        if (checkingDisabled) return result;
        Validator.Verdict verdict = validator.validate(question, result);
        return switch (verdict.security()) {
            case SECURE -> {
                secure.increment();
                yield result.withAuthenticated(true);
            }
            case INSECURE -> {
                insecure.increment();
                yield result;
            }
            case BOGUS -> {
                bogus.increment();
                LOG.warning("DNSSEC validation failed for " + question + ": " + verdict.reason());
                yield LookupResult.serverFailure();
            }
        };
    }
}
