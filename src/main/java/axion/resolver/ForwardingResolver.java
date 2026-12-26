package axion.resolver;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;

import axion.protocol.Message;
import axion.protocol.Question;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;

/** Sends questions to upstream resolvers (such as 1.1.1.1) and caches what they say. */
public final class ForwardingResolver implements Resolver {
    private final List<InetSocketAddress> upstreams;
    private final Transport transport;
    private final DnsCache cache;
    private final SecureRandom random = new SecureRandom();

    public ForwardingResolver(List<InetSocketAddress> upstreams, Transport transport, DnsCache cache) {
        if (upstreams.isEmpty()) throw new IllegalArgumentException("need at least one upstream");
        this.upstreams = List.copyOf(upstreams);
        this.transport = transport;
        this.cache = cache;
    }

    @Override
    public LookupResult resolve(Question q) throws IOException {
        Optional<DnsCache.Hit> hit = cache.get(q.name(), q.type());
        if (hit.isPresent()) {
            return new LookupResult(hit.get().rcode(), false, hit.get().records(), hit.get().authority(), List.of());
        }
        IOException failure = null;
        for (InetSocketAddress upstream : upstreams) {
            Message query = Message.query(random.nextInt(0x10000), q.name(), q.type(), true)
                    .toBuilder().addAdditional(ResourceRecord.opt(1232)).build();
            Message response;
            try {
                response = transport.exchange(query, upstream);
            } catch (IOException e) {
                failure = e;
                continue;
            }
            int rcode = response.rcode();
            if (rcode != Rcode.NOERROR && rcode != Rcode.NXDOMAIN) {
                failure = new IOException(upstream + " answered " + Rcode.toString(rcode));
                continue;
            }
            if (!response.answers().isEmpty()) {
                cache.put(q.name(), q.type(), response.answers());
            } else {
                ResourceRecord soa = response.authority().stream()
                        .filter(rr -> rr.type() == RecordType.SOA).findFirst().orElse(null);
                cache.putNegative(q.name(), q.type(), rcode, soa);
            }
            return new LookupResult(rcode, false, response.answers(), response.authority(), List.of());
        }
        throw new ResolutionException("no upstream answered " + q, failure);
    }
}
