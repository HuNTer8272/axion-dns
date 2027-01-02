package axion.server;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;

import axion.filter.BlockingFilter;
import axion.protocol.DnsClass;
import axion.protocol.Header;
import axion.protocol.Message;
import axion.protocol.MessageFormatException;
import axion.protocol.Names;
import axion.protocol.Question;
import axion.protocol.RData;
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
    /** How long clients may cache a blocked answer. Short, so unblocking takes effect quickly. */
    private static final long BLOCKED_TTL = 60;
    private static final Inet4Address NULL_V4 = (Inet4Address) address(new byte[4]);
    private static final Inet6Address NULL_V6 = (Inet6Address) address(new byte[16]);

    /** Loopback and private-network clients: the safe default for who may use recursion. */
    public static final Predicate<InetAddress> PRIVATE_CLIENTS = a -> a.isLoopbackAddress()
            || a.isSiteLocalAddress()
            || a.isLinkLocalAddress()
            || (a instanceof Inet6Address && (a.getAddress()[0] & 0xFE) == 0xFC); // fc00::/7 unique local

    /**
     * A zone being served, or a secondary zone we are responsible for but hold no data for yet
     * (or any more): {@code zone} is null then, and queries for it get SERVFAIL.
     */
    private record Served(String origin, Zone zone) {}

    /**
     * Answers a NOTIFY (RFC 1996) for a zone: NOERROR if it was accepted, REFUSED if it came from
     * the wrong server, NOTAUTH if we are not a secondary for that zone.
     */
    @FunctionalInterface
    public interface NotifyHandler {
        int notified(String zone, InetAddress source);
    }

    /** Zones from files, swapped as a whole on reload. */
    private volatile List<Zone> zones;
    private volatile List<Zone> secondaryZones = List.of();
    private volatile List<String> unavailableSecondaries = List.of();
    /** Everything above, most specific first: what lookups search. */
    private volatile List<Served> served;
    private volatile BlockingFilter blocking;
    private volatile NotifyHandler notifyHandler;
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
        this.zones = List.copyOf(zones);
        this.served = combine();
        this.resolver = resolver;
        this.recursionAllowed = recursionAllowed;
        this.transferAllowed = transferAllowed;
        this.stats = stats;
    }

    /** Most specific zone first, so a child zone wins over its parent. */
    private List<Served> combine() {
        List<Served> all = new ArrayList<>();
        for (Zone z : zones) all.add(new Served(z.origin(), z));
        for (Zone z : secondaryZones) all.add(new Served(z.origin(), z));
        for (String origin : unavailableSecondaries) all.add(new Served(Names.absolute(origin), null));
        all.sort(Comparator.comparingInt((Served s) -> -Names.labelCount(s.origin())));
        return List.copyOf(all);
    }

    /** Replaces the zones loaded from files at once; queries in progress finish with the old set. */
    public synchronized void replaceZones(List<Zone> newZones) {
        this.zones = List.copyOf(newZones);
        this.served = combine();
    }

    /**
     * Replaces the secondary zones: those with data, and the origins we are responsible for but
     * cannot answer yet (never transferred, or expired).
     */
    public synchronized void replaceSecondaryZones(List<Zone> loaded, List<String> unavailable) {
        this.secondaryZones = List.copyOf(loaded);
        this.unavailableSecondaries = List.copyOf(unavailable);
        this.served = combine();
    }

    /** Every zone with data, most specific first. */
    public List<Zone> zones() {
        return served.stream().map(Served::zone).filter(z -> z != null).toList();
    }

    /** Blocks names on the recursive path; null turns blocking off. */
    public void setBlocking(BlockingFilter filter) {
        this.blocking = filter;
    }

    /** Accepts NOTIFY messages; null answers them NOTIMP, as a server without secondaries should. */
    public void setNotifyHandler(NotifyHandler handler) {
        this.notifyHandler = handler;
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

        Outcome outcome = respond(query, client);
        Message response = outcome.message();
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
                    response.header().authoritative(), response.header().authenticData(), outcome.blocked(), elapsed);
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

    /** A response, and whether the blocklist decided it. */
    private record Outcome(Message message, boolean blocked) {}

    /** Builds the response message for a parsed query. */
    public Message answer(Message query, InetAddress client) {
        return respond(query, client).message();
    }

    private Outcome respond(Message query, InetAddress client) {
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

        if (h.opcode() == Header.OPCODE_NOTIFY) return plain(notify(query, client, r), edns, dnssecOk);
        if (h.opcode() != Header.OPCODE_QUERY) return plain(r.rcode(Rcode.NOTIMP), edns, dnssecOk);
        if (query.questions().size() != 1) return plain(r.rcode(Rcode.FORMERR), edns, dnssecOk);
        Question q = query.question();
        r.question(q);
        if (q.dnsClass() != DnsClass.IN && q.dnsClass() != DnsClass.ANY) return plain(r.rcode(Rcode.NOTIMP), edns, dnssecOk);
        if (q.type() == RecordType.OPT) return plain(r.rcode(Rcode.FORMERR), edns, dnssecOk);
        if (q.type() == RecordType.IXFR) return plain(r.rcode(Rcode.NOTIMP), edns, dnssecOk);
        if (q.type() == RecordType.AXFR) return plain(r.rcode(Rcode.REFUSED), edns, dnssecOk); // TCP transfers never get here

        LookupResult result;
        boolean blocked = false;
        Served match = servedFor(q.name());
        if (match != null && match.zone() == null) {
            result = LookupResult.serverFailure(); // a secondary zone with no data: not authoritative, not resolvable
        } else if (match != null) {
            result = match.zone().lookup(q.name(), q.type());
        } else if (canRecurse && h.recursionDesired()) {
            BlockingFilter filter = blocking;
            if (filter != null && filter.blocks(q.name())) {
                blocked = true;
                result = blockedResult(q, filter.mode());
            } else {
                try {
                    result = resolver.resolve(q, h.checkingDisabled());
                } catch (IOException | RuntimeException e) {
                    LOG.warning("resolution failed for " + q + ": " + e.getMessage());
                    result = LookupResult.serverFailure();
                }
                // A tracker hidden behind a CNAME on an innocent-looking name is still blocked.
                if (filter != null && cnameLeadsToBlocked(result, filter)) {
                    blocked = true;
                    result = blockedResult(q, filter.mode());
                }
            }
        } else {
            return plain(r.rcode(Rcode.REFUSED), edns, dnssecOk);
        }

        // RFC 6840 §5.7-5.8: set AD only for clients that showed they understand it.
        boolean ad = result.authenticated() && (dnssecOk || h.authenticData());
        r.rcode(result.rcode())
                .authoritative(result.authoritative())
                .authenticData(ad)
                .answers(forClient(result.answers(), q.type(), dnssecOk))
                .authority(forClient(result.authority(), q.type(), dnssecOk))
                .additional(forClient(result.additional(), q.type(), dnssecOk));
        if (blocked && edns) {
            r.addAdditional(ResourceRecord.optWithError(EDNS_PAYLOAD, dnssecOk, ResourceRecord.EDE_BLOCKED, "blocklist"));
            return new Outcome(r.build(), true);
        }
        return new Outcome(finish(r, edns, dnssecOk), blocked);
    }

    private static Outcome plain(Message.Builder r, boolean edns, boolean dnssecOk) {
        return new Outcome(finish(r, edns, dnssecOk), false);
    }

    /** RFC 1996: acknowledge a NOTIFY for a zone we are a secondary for, and let the secondary refresh. */
    private Message.Builder notify(Message query, InetAddress client, Message.Builder r) {
        r.recursionAvailable(false);
        if (query.questions().size() != 1) return r.rcode(Rcode.FORMERR);
        Question q = query.question();
        r.question(q);
        NotifyHandler handler = notifyHandler;
        if (handler == null || q.type() != RecordType.SOA) return r.rcode(Rcode.NOTIMP);
        int rcode = handler.notified(q.name(), client);
        return r.rcode(rcode).authoritative(rcode == Rcode.NOERROR);
    }

    /** What a blocked name answers: an unroutable address, no data, or NXDOMAIN. */
    private static LookupResult blockedResult(Question q, BlockingFilter.Mode mode) {
        if (mode == BlockingFilter.Mode.NXDOMAIN) {
            return new LookupResult(Rcode.NXDOMAIN, false, List.of(), List.of(), List.of());
        }
        List<ResourceRecord> answers = switch (q.type()) {
            case RecordType.A -> List.of(ResourceRecord.of(q.name(), BLOCKED_TTL, new RData.A(NULL_V4)));
            case RecordType.AAAA -> List.of(ResourceRecord.of(q.name(), BLOCKED_TTL, new RData.AAAA(NULL_V6)));
            default -> List.of();
        };
        return new LookupResult(Rcode.NOERROR, false, answers, List.of(), List.of());
    }

    private static boolean cnameLeadsToBlocked(LookupResult result, BlockingFilter filter) {
        for (ResourceRecord rr : result.answers()) {
            if (rr.data() instanceof RData.CNAME c && filter.blocks(c.target())) return true;
        }
        return false;
    }

    private static InetAddress address(byte[] bytes) {
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) {
            throw new AssertionError(e);
        }
    }

    /** RFC 4035 §3.2.1: DNSSEC records go only to clients that set DO, unless they asked for that type. */
    private static List<ResourceRecord> forClient(List<ResourceRecord> records, int qtype, boolean dnssecOk) {
        if (dnssecOk) return records;
        return records.stream().filter(rr -> !RecordType.isDnssec(rr.type()) || rr.type() == qtype).toList();
    }

    /** An AXFR stream for an exact zone apex, or null if the client may not have it. */
    private List<byte[]> transfer(Message query, InetAddress client) {
        Question q = query.question();
        Served match = servedFor(q.name());
        Zone zone = match == null ? null : match.zone();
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

    private Served servedFor(String name) {
        for (Served s : served) {
            if (Names.isSubdomain(name, s.origin())) return s;
        }
        return null;
    }

    private static String describe(Message query) {
        Question q = query.question();
        String text = q == null ? "(no question)" : q.name() + " " + RecordType.toString(q.type());
        return query.header().opcode() == Header.OPCODE_NOTIFY ? "NOTIFY " + text : text;
    }
}
