package axion.resolver;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Logger;

import axion.protocol.DnsClass;
import axion.protocol.Message;
import axion.protocol.Names;
import axion.protocol.Question;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;

/**
 * An iterative resolver: it starts at the root servers and follows referrals down the tree, the
 * way a real recursive resolver such as Unbound does, instead of forwarding to someone else's.
 *
 * <p>Defences against cache poisoning: a referral is followed only if it moves strictly closer
 * to the name being resolved and stays under the zone that was asked; glue addresses are taken
 * only for the nameservers the referral names, and only when they lie inside the bailiwick of
 * the server that sent them; answer records are taken only for the exact name asked.
 */
public final class RecursiveResolver implements Resolver {
    private static final Logger LOG = Logger.getLogger(RecursiveResolver.class.getName());

    /** IPv4 addresses of a.root-servers.net to m.root-servers.net, from the IANA root hints. */
    public static final List<String> ROOT_HINTS = List.of(
            "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10",
            "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
            "193.0.14.129", "199.7.83.42", "202.12.27.33");

    private static final int MAX_DEPTH = 8;          // nested lookups, e.g. for nameserver addresses
    private static final int MAX_REFERRALS = 16;
    private static final int MAX_CNAME_CHAIN = 8;
    private static final int MAX_ATTEMPTS_PER_ZONE = 6;
    private static final int EDNS_PAYLOAD = 1232;    // avoids IP fragmentation (DNS flag day 2020)

    /** The servers for one zone: names from an NS set, or fixed addresses for the root. */
    private record Delegation(String zone, List<String> nameservers, List<InetAddress> addresses) {}

    /** The outcome of resolving one name, before any CNAME is followed. */
    private record Step(int rcode, List<ResourceRecord> records, List<ResourceRecord> authority, String cnameTarget) {
        static Step done(int rcode, List<ResourceRecord> records, List<ResourceRecord> authority) {
            return new Step(rcode, records, authority, null);
        }
    }

    private final Transport transport;
    private final DnsCache cache;
    private final Delegation root;
    private final int port;
    private final SecureRandom random = new SecureRandom();

    public RecursiveResolver(Transport transport, DnsCache cache) {
        this(transport, cache, ROOT_HINTS.stream().map(ip -> (InetAddress) RData.A.parse(ip).address()).toList(), 53);
    }

    public RecursiveResolver(Transport transport, DnsCache cache, List<InetAddress> rootServers, int port) {
        this.transport = transport;
        this.cache = cache;
        this.root = new Delegation(Names.ROOT, List.of(), List.copyOf(rootServers));
        this.port = port;
    }

    @Override
    public LookupResult resolve(Question question) throws IOException {
        return resolve(question.name(), question.type(), 0);
    }

    private LookupResult resolve(String name, int type, int depth) throws IOException {
        if (depth > MAX_DEPTH) throw new ResolutionException("lookup nested too deeply at " + name);
        List<ResourceRecord> answers = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        String current = name;
        for (int hop = 0; hop <= MAX_CNAME_CHAIN; hop++) {
            if (!seen.add(Names.key(current))) throw new ResolutionException("CNAME loop at " + current);
            Step step = resolveOne(current, type, depth);
            answers.addAll(step.records());
            if (step.cnameTarget() == null) {
                return new LookupResult(step.rcode(), false, answers, step.authority(), List.of());
            }
            current = step.cnameTarget();
        }
        throw new ResolutionException("CNAME chain too long from " + name);
    }

    /** Resolves one name. A CNAME is returned as a step to follow rather than chased here. */
    private Step resolveOne(String qname, int type, int depth) throws IOException {
        Optional<DnsCache.Hit> hit = cache.get(qname, type);
        if (hit.isPresent()) return Step.done(hit.get().rcode(), hit.get().records(), hit.get().authority());
        if (type != RecordType.CNAME) {
            Optional<DnsCache.Hit> alias = cache.peek(qname, RecordType.CNAME);
            if (alias.isPresent() && !alias.get().records().isEmpty()) return cname(alias.get().records().getFirst());
        }

        Delegation zone = closestKnownDelegation(qname);
        for (int referrals = 0; referrals < MAX_REFERRALS; referrals++) {
            Message response = ask(zone, qname, type, depth);

            if (response.rcode() == Rcode.NXDOMAIN) {
                ResourceRecord soa = soaFrom(response, zone, qname);
                cache.putNegative(qname, type, Rcode.NXDOMAIN, soa);
                return Step.done(Rcode.NXDOMAIN, List.of(), soa == null ? List.of() : List.of(soa));
            }

            List<ResourceRecord> direct = response.answers().stream()
                    .filter(rr -> Names.equal(rr.name(), qname))
                    .filter(rr -> rr.type() == type || (type == RecordType.ANY && rr.type() != RecordType.CNAME))
                    .toList();
            if (!direct.isEmpty()) {
                cacheByType(qname, direct);
                return Step.done(Rcode.NOERROR, direct, List.of());
            }

            Optional<ResourceRecord> alias = response.answers().stream()
                    .filter(rr -> rr.type() == RecordType.CNAME && Names.equal(rr.name(), qname))
                    .findFirst();
            if (alias.isPresent()) {
                cache.put(qname, RecordType.CNAME, List.of(alias.get()));
                return cname(alias.get());
            }

            Delegation next = referral(response, zone, qname);
            if (next != null) {
                zone = next;
                continue;
            }

            // NODATA: the name exists but has no records of this type.
            ResourceRecord soa = soaFrom(response, zone, qname);
            cache.putNegative(qname, type, Rcode.NOERROR, soa);
            return Step.done(Rcode.NOERROR, List.of(), soa == null ? List.of() : List.of(soa));
        }
        throw new ResolutionException("too many referrals for " + qname);
    }

    private static Step cname(ResourceRecord rr) {
        return new Step(Rcode.NOERROR, List.of(rr), List.of(), ((RData.CNAME) rr.data()).target());
    }

    /**
     * Turns a referral into the next set of servers, caching the NS set and acceptable glue.
     * Returns null if the response is not a usable referral.
     */
    private Delegation referral(Message response, Delegation current, String qname) {
        List<ResourceRecord> ns = response.authority().stream().filter(rr -> rr.type() == RecordType.NS).toList();
        if (ns.isEmpty()) return null;
        String child = ns.getFirst().name();
        boolean closer = Names.isSubdomain(qname, child)
                && Names.isSubdomain(child, current.zone())
                && !Names.equal(child, current.zone());
        if (!closer) {
            LOG.fine(() -> "ignoring referral to " + child + " from " + current.zone() + " for " + qname);
            return null;
        }
        List<ResourceRecord> nsSet = ns.stream().filter(rr -> Names.equal(rr.name(), child)).toList();
        cache.put(child, RecordType.NS, nsSet);
        List<String> hosts = nsSet.stream().map(rr -> ((RData.NS) rr.data()).host()).toList();
        Set<String> hostKeys = new HashSet<>();
        hosts.forEach(h -> hostKeys.add(Names.key(h)));

        Map<String, List<ResourceRecord>> glue = new LinkedHashMap<>();
        for (ResourceRecord rr : response.additional()) {
            if (rr.type() != RecordType.A) continue;
            if (!hostKeys.contains(Names.key(rr.name()))) continue;          // not one of the listed nameservers
            if (!Names.isSubdomain(rr.name(), current.zone())) continue;     // out of bailiwick: could be a lie
            glue.computeIfAbsent(Names.key(rr.name()), k -> new ArrayList<>()).add(rr);
        }
        glue.forEach((host, rrs) -> cache.put(host, RecordType.A, rrs));
        return new Delegation(child, hosts, List.of());
    }

    /** The deepest zone whose nameservers and at least one of their addresses are already cached. */
    private Delegation closestKnownDelegation(String qname) {
        for (String n = Names.absolute(qname); n != null; n = Names.parent(n)) {
            Optional<DnsCache.Hit> ns = cache.peek(n, RecordType.NS);
            if (ns.isEmpty() || ns.get().records().isEmpty()) continue;
            List<String> hosts = ns.get().records().stream()
                    .filter(rr -> rr.type() == RecordType.NS)
                    .map(rr -> ((RData.NS) rr.data()).host())
                    .toList();
            if (hosts.stream().anyMatch(h -> !cachedAddresses(h).isEmpty())) return new Delegation(n, hosts, List.of());
        }
        return root;
    }

    /** Queries the zone's servers in random order until one gives a usable answer. */
    private Message ask(Delegation zone, String qname, int type, int depth) throws IOException {
        List<String> hosts = new ArrayList<>(zone.nameservers());
        Collections.shuffle(hosts, random);
        List<InetAddress> known = new ArrayList<>(zone.addresses());
        for (String host : hosts) known.addAll(cachedAddresses(host));
        Collections.shuffle(known, random);

        IOException failure = null;
        int attempts = 0;
        for (InetAddress address : known) {
            if (attempts++ >= MAX_ATTEMPTS_PER_ZONE) break;
            try {
                return query(address, qname, type);
            } catch (IOException e) {
                failure = e;
            }
        }
        // Nameservers that came without glue: look their addresses up, then try them.
        for (String host : hosts) {
            if (attempts >= MAX_ATTEMPTS_PER_ZONE) break;
            if (!cachedAddresses(host).isEmpty()) continue; // already tried above
            List<InetAddress> found;
            try {
                found = resolve(host, RecordType.A, depth + 1).answers().stream()
                        .filter(rr -> rr.data() instanceof RData.A)
                        .map(rr -> (InetAddress) ((RData.A) rr.data()).address())
                        .toList();
            } catch (IOException e) {
                failure = e;
                continue;
            }
            for (InetAddress address : found) {
                if (attempts++ >= MAX_ATTEMPTS_PER_ZONE) break;
                try {
                    return query(address, qname, type);
                } catch (IOException e) {
                    failure = e;
                }
            }
        }
        throw new ResolutionException("no server for " + zone.zone() + " answered " + qname, failure);
    }

    private Message query(InetAddress server, String qname, int type) throws IOException {
        Message query = Message.builder()
                .id(random.nextInt(0x10000))
                .question(new Question(qname, type, DnsClass.IN))
                .addAdditional(ResourceRecord.opt(EDNS_PAYLOAD))
                .build();
        Message response = transport.exchange(query, new InetSocketAddress(server, port));
        int rcode = response.rcode();
        if (rcode != Rcode.NOERROR && rcode != Rcode.NXDOMAIN) {
            throw new IOException(server.getHostAddress() + " answered " + Rcode.toString(rcode) + " for " + qname);
        }
        return response;
    }

    private List<InetAddress> cachedAddresses(String host) {
        return cache.peek(host, RecordType.A)
                .map(hit -> hit.records().stream()
                        .filter(rr -> rr.data() instanceof RData.A)
                        .map(rr -> (InetAddress) ((RData.A) rr.data()).address())
                        .toList())
                .orElse(List.of());
    }

    /** The SOA from a negative answer, if it belongs to a zone the asked server may speak for. */
    private static ResourceRecord soaFrom(Message response, Delegation zone, String qname) {
        return response.authority().stream()
                .filter(rr -> rr.type() == RecordType.SOA)
                .filter(rr -> Names.isSubdomain(rr.name(), zone.zone()) && Names.isSubdomain(qname, rr.name()))
                .findFirst()
                .orElse(null);
    }

    private void cacheByType(String qname, List<ResourceRecord> records) {
        Map<Integer, List<ResourceRecord>> byType = new LinkedHashMap<>();
        for (ResourceRecord rr : records) byType.computeIfAbsent(rr.type(), t -> new ArrayList<>()).add(rr);
        byType.forEach((t, rrs) -> cache.put(qname, t, rrs));
    }
}
