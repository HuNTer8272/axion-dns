package axion.server;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Comparator;
import java.util.List;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;

import axion.protocol.DnsClass;
import axion.protocol.Header;
import axion.protocol.Message;
import axion.protocol.MessageFormatException;
import axion.protocol.Names;
import axion.protocol.Question;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;
import axion.resolver.Resolver;
import axion.zone.Zone;

/**
 * Turns a request into a response: authoritative answers from local zones first, then recursion
 * for clients that are allowed it, otherwise REFUSED. Independent of any socket, so it is easy to test.
 */
public final class QueryHandler {
    private static final Logger LOG = Logger.getLogger(QueryHandler.class.getName());
    private static final int EDNS_PAYLOAD = 1232;
    private static final int MAX_TCP_MESSAGE = 65_535;

    /** Loopback and private-network clients: the safe default for who may use recursion. */
    public static final Predicate<InetAddress> PRIVATE_CLIENTS = a -> a.isLoopbackAddress()
            || a.isSiteLocalAddress()
            || a.isLinkLocalAddress()
            || (a instanceof Inet6Address && (a.getAddress()[0] & 0xFE) == 0xFC); // fc00::/7 unique local

    private final List<Zone> zones;
    private final Resolver resolver;
    private final Predicate<InetAddress> recursionAllowed;
    private final Stats stats;

    /**
     * @param resolver         null for an authoritative-only server
     * @param recursionAllowed which clients may use the resolver; open resolvers get abused for DDoS
     */
    public QueryHandler(List<Zone> zones, Resolver resolver, Predicate<InetAddress> recursionAllowed, Stats stats) {
        // Most specific zone first, so a child zone wins over its parent.
        this.zones = zones.stream().sorted(Comparator.comparingInt((Zone z) -> -labelCount(z))).toList();
        this.resolver = resolver;
        this.recursionAllowed = recursionAllowed;
        this.stats = stats;
    }

    /**
     * Handles one request off the wire.
     *
     * @return the encoded response, or null when nothing should be sent back
     */
    public byte[] handle(byte[] request, InetAddress client, boolean udp) {
        long start = System.nanoTime();
        Message query;
        try {
            query = Message.parse(request);
        } catch (MessageFormatException e) {
            stats.malformed();
            return formatError(request);
        }
        if (query.header().response()) return null; // never answer a response: that is how reflection loops start

        Message response = answer(query, client);
        byte[] out = response.encode();
        int limit = udp ? query.maxUdpPayload() : MAX_TCP_MESSAGE;
        boolean truncated = out.length > limit;
        if (truncated) {
            stats.truncated();
            out = truncate(response).encode();
        }
        long elapsed = System.nanoTime() - start;
        stats.answered(response.rcode(), elapsed);
        if (LOG.isLoggable(Level.INFO)) {
            int count = response.answers().size();
            LOG.info(String.format("%-15s %s %s -> %s, %d answer%s%s, %.1f ms", client.getHostAddress(),
                    udp ? "udp" : "tcp", describe(query), Rcode.toString(response.rcode()),
                    count, count == 1 ? "" : "s", truncated ? " (truncated)" : "", elapsed / 1e6));
        }
        return out;
    }

    /** Builds the response message for a parsed query. */
    public Message answer(Message query, InetAddress client) {
        Header h = query.header();
        boolean canRecurse = resolver != null && recursionAllowed.test(client);
        Message.Builder r = Message.builder()
                .id(h.id())
                .response(true)
                .opcode(h.opcode())
                .recursionDesired(h.recursionDesired())
                .recursionAvailable(canRecurse);
        boolean edns = query.opt().isPresent();

        if (h.opcode() != Header.OPCODE_QUERY) return finish(r.rcode(Rcode.NOTIMP), edns);
        if (query.questions().size() != 1) return finish(r.rcode(Rcode.FORMERR), edns);
        Question q = query.question();
        r.question(q);
        if (q.dnsClass() != DnsClass.IN && q.dnsClass() != DnsClass.ANY) return finish(r.rcode(Rcode.NOTIMP), edns);
        if (q.type() == RecordType.OPT) return finish(r.rcode(Rcode.FORMERR), edns);

        LookupResult result;
        Zone zone = zoneFor(q.name());
        if (zone != null) {
            result = zone.lookup(q.name(), q.type());
        } else if (canRecurse && h.recursionDesired()) {
            try {
                result = resolver.resolve(q);
            } catch (IOException | RuntimeException e) {
                LOG.warning("resolution failed for " + q + ": " + e.getMessage());
                result = LookupResult.serverFailure();
            }
        } else {
            return finish(r.rcode(Rcode.REFUSED), edns);
        }

        r.rcode(result.rcode())
                .authoritative(result.authoritative())
                .answers(result.answers())
                .authority(result.authority())
                .additional(result.additional());
        return finish(r, edns);
    }

    private static Message finish(Message.Builder r, boolean edns) {
        if (edns) r.addAdditional(ResourceRecord.opt(EDNS_PAYLOAD));
        return r.build();
    }

    /** Keeps the header and question and sets TC, telling the client to retry over TCP (RFC 2181 §9). */
    private static Message truncate(Message response) {
        Message.Builder r = response.toBuilder().truncated(true).answers(List.of()).authority(List.of()).additional(List.of());
        response.opt().ifPresent(r::addAdditional);
        return r.build();
    }

    /** FORMERR echoing the request ID, if there is enough of a header to reply to. */
    private static byte[] formatError(byte[] request) {
        if (request.length < 12 || (request[2] & 0x80) != 0) return null;
        int id = ((request[0] & 0xFF) << 8) | (request[1] & 0xFF);
        return Message.builder().id(id).response(true).rcode(Rcode.FORMERR).build().encode();
    }

    private Zone zoneFor(String name) {
        for (Zone z : zones) {
            if (z.contains(name)) return z;
        }
        return null;
    }

    private static int labelCount(Zone z) {
        return Names.labelCount(z.origin());
    }

    private static String describe(Message query) {
        Question q = query.question();
        return q == null ? "(no question)" : q.name() + " " + RecordType.toString(q.type());
    }
}
