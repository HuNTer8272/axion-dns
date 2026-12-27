package axion.server;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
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
    private static final int TRANSFER_BATCH = 100;

    /** Loopback and private-network clients: the safe default for who may use recursion. */
    public static final Predicate<InetAddress> PRIVATE_CLIENTS = a -> a.isLoopbackAddress()
            || a.isSiteLocalAddress()
            || a.isLinkLocalAddress()
            || (a instanceof Inet6Address && (a.getAddress()[0] & 0xFE) == 0xFC); // fc00::/7 unique local

    /** Swapped as a whole on reload, so a query always sees one consistent set of zones. */
    private volatile List<Zone> zones;
    private final Resolver resolver;
    private final Predicate<InetAddress> recursionAllowed;
    private final Predicate<InetAddress> transferAllowed;
    private final Stats stats;

    /** How a request arrived, which decides size limits, logging, and whether a zone transfer is possible. */
    public enum Protocol { UDP, TCP, TLS, HTTPS }

    public QueryHandler(List<Zone> zones, Resolver resolver, Predicate<InetAddress> recursionAllowed, Stats stats) {
        this(zones, resolver, recursionAllowed, InetAddress::isLoopbackAddress, stats);
    }

    /**
     * @param resolver         null for an authoritative-only server
     * @param recursionAllowed which clients may use the resolver; open resolvers get abused for DDoS
     * @param transferAllowed  which clients may copy whole zones with AXFR
     */
    public QueryHandler(List<Zone> zones, Resolver resolver, Predicate<InetAddress> recursionAllowed,
                        Predicate<InetAddress> transferAllowed, Stats stats) {
        this.zones = ordered(zones);
        this.resolver = resolver;
        this.recursionAllowed = recursionAllowed;
        this.transferAllowed = transferAllowed;
        this.stats = stats;
    }

    /** Most specific zone first, so a child zone wins over its parent. */
    private static List<Zone> ordered(List<Zone> zones) {
        return zones.stream().sorted(Comparator.comparingInt((Zone z) -> -labelCount(z))).toList();
    }

    /** Replaces the served zones at once; queries in progress finish with the old set. */
    public void replaceZones(List<Zone> newZones) {
        this.zones = ordered(newZones);
    }

    public List<Zone> zones() {
        return zones;
    }

    /** Handles one request off the wire. Returns the encoded response, or null to send nothing. */
    public byte[] handle(byte[] request, InetAddress client, boolean udp) {
        return handle(request, client, udp ? Protocol.UDP : Protocol.TCP);
    }

    public byte[] handle(byte[] request, InetAddress client, Protocol protocol) {
        List<byte[]> out = handleStream(request, client, protocol);
        return out.isEmpty() ? null : out.getFirst();
    }

    /**
     * Handles one request and returns every message to send back: one for a normal query, many
     * for a zone transfer, none if the request should be ignored.
     */
    public List<byte[]> handleStream(byte[] request, InetAddress client, Protocol protocol) {
        long start = System.nanoTime();
        Message query;
        try {
            query = Message.parse(request);
        } catch (MessageFormatException e) {
            stats.malformed();
            byte[] error = formatError(request);
            return error == null ? List.of() : List.of(error);
        }
        if (query.header().response()) return List.of(); // never answer a response: that is how reflection loops start

        Question q = query.question();
        if (q != null && q.type() == RecordType.AXFR && protocol != Protocol.UDP && protocol != Protocol.HTTPS) {
            List<byte[]> transfer = transfer(query, client);
            if (transfer != null) {
                log(client, protocol, query, Rcode.NOERROR, transfer.size(), "message", false, System.nanoTime() - start);
                stats.answered(Rcode.NOERROR, System.nanoTime() - start);
                return transfer;
            }
        }

        Message response = answer(query, client);
        byte[] out = response.encode();
        int limit = protocol == Protocol.UDP ? query.maxUdpPayload() : MAX_TCP_MESSAGE;
        boolean truncated = out.length > limit;
        if (truncated) {
            stats.truncated();
            out = truncate(response).encode();
        }
        long elapsed = System.nanoTime() - start;
        if (q != null) {
            stats.answered(protocol, client, q.name(), q.type(), response.rcode(), response.answers().size(),
                    response.header().authoritative(), response.header().authenticData(), elapsed);
        } else {
            stats.answered(response.rcode(), elapsed);
        }
        log(client, protocol, query, response.rcode(), response.answers().size(), "answer", truncated, elapsed);
        return List.of(out);
    }

    private static void log(InetAddress client, Protocol protocol, Message query, int rcode, int count, String unit,
                            boolean truncated, long nanos) {
        if (!LOG.isLoggable(Level.INFO)) return;
        LOG.info(String.format("%-15s %-5s %s -> %s, %d %s%s%s, %.1f ms", client.getHostAddress(),
                protocol.name().toLowerCase(java.util.Locale.ROOT), describe(query), Rcode.toString(rcode),
                count, unit, count == 1 ? "" : "s", truncated ? " (truncated)" : "", nanos / 1e6));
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
                .checkingDisabled(h.checkingDisabled())
                .recursionAvailable(canRecurse);
        boolean edns = query.opt().isPresent();
        boolean dnssecOk = query.dnssecOk();

        if (h.opcode() != Header.OPCODE_QUERY) return finish(r.rcode(Rcode.NOTIMP), edns, dnssecOk);
        if (query.questions().size() != 1) return finish(r.rcode(Rcode.FORMERR), edns, dnssecOk);
        Question q = query.question();
        r.question(q);
        if (q.dnsClass() != DnsClass.IN && q.dnsClass() != DnsClass.ANY) return finish(r.rcode(Rcode.NOTIMP), edns, dnssecOk);
        if (q.type() == RecordType.OPT) return finish(r.rcode(Rcode.FORMERR), edns, dnssecOk);
        if (q.type() == RecordType.IXFR) return finish(r.rcode(Rcode.NOTIMP), edns, dnssecOk);
        if (q.type() == RecordType.AXFR) return finish(r.rcode(Rcode.REFUSED), edns, dnssecOk); // TCP transfers never get here

        LookupResult result;
        Zone zone = zoneFor(q.name());
        if (zone != null) {
            result = zone.lookup(q.name(), q.type());
        } else if (canRecurse && h.recursionDesired()) {
            try {
                result = resolver.resolve(q, h.checkingDisabled());
            } catch (IOException | RuntimeException e) {
                LOG.warning("resolution failed for " + q + ": " + e.getMessage());
                result = LookupResult.serverFailure();
            }
        } else {
            return finish(r.rcode(Rcode.REFUSED), edns, dnssecOk);
        }

        // RFC 6840 §5.7-5.8: set AD only for clients that showed they understand it.
        boolean ad = result.authenticated() && (dnssecOk || h.authenticData());
        r.rcode(result.rcode())
                .authoritative(result.authoritative())
                .authenticData(ad)
                .answers(forClient(result.answers(), q.type(), dnssecOk))
                .authority(forClient(result.authority(), q.type(), dnssecOk))
                .additional(forClient(result.additional(), q.type(), dnssecOk));
        return finish(r, edns, dnssecOk);
    }

    /** RFC 4035 §3.2.1: DNSSEC records go only to clients that set DO, unless they asked for that type. */
    private static List<ResourceRecord> forClient(List<ResourceRecord> records, int qtype, boolean dnssecOk) {
        if (dnssecOk) return records;
        return records.stream().filter(rr -> !RecordType.isDnssec(rr.type()) || rr.type() == qtype).toList();
    }

    /** An AXFR stream for an exact zone apex, or null if the client may not have it. */
    private List<byte[]> transfer(Message query, InetAddress client) {
        Question q = query.question();
        Zone zone = zoneFor(q.name());
        if (zone == null || !Names.equal(zone.origin(), q.name()) || !transferAllowed.test(client)) return null;
        List<byte[]> out = new ArrayList<>();
        List<ResourceRecord> batch = new ArrayList<>();
        for (ResourceRecord rr : zone.transferRecords()) {
            batch.add(rr);
            if (batch.size() >= TRANSFER_BATCH) {
                out.add(transferMessage(query, batch));
                batch.clear();
            }
        }
        if (!batch.isEmpty()) out.add(transferMessage(query, batch));
        return out;
    }

    private static byte[] transferMessage(Message query, List<ResourceRecord> records) {
        return Message.builder().id(query.id()).response(true).authoritative(true)
                .question(query.question()).answers(records).build().encode();
    }

    private static Message finish(Message.Builder r, boolean edns, boolean dnssecOk) {
        if (edns) r.addAdditional(ResourceRecord.opt(EDNS_PAYLOAD, dnssecOk));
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
