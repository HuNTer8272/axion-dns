package axion.resolver;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.logging.Logger;
import java.util.stream.Stream;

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
 *
 * <p>Every query sets the EDNS DO bit, so signed zones send their RRSIG, NSEC and NSEC3 records.
 * They are kept next to the data they cover, for {@link axion.dnssec.ValidatingResolver} to check.
 */
public final class RecursiveResolver implements Resolver {
    private static final Logger LOG = Logger.getLogger(RecursiveResolver.class.getName());

    /** IPv4 addresses of a.root-servers.net to m.root-servers.net, from the IANA root hints. */
    public static final List<String> ROOT_HINTS = List.of(
            "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10",
            "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
            "193.0.14.129", "199.7.83.42", "202.12.27.33");

    /** IPv6 addresses of the same thirteen root servers. */
    public static final List<String> ROOT_HINTS_V6 = List.of(
            "2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e",
            "2001:500:2f::f", "2001:500:12::d0d", "2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30",
            "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35");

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
    private final boolean ipv6;
    private final SecureRandom random = new SecureRandom();

    /** Resolves from the real root servers, over IPv6 as well when {@code ipv6} is set. */
    public RecursiveResolver(Transport transport, DnsCache cache, boolean ipv6) {
        this(transport, cache, rootAddresses(ipv6), 53, ipv6);
    }

    public RecursiveResolver(Transport transport, DnsCache cache, List<InetAddress> rootServers, int port) {
        this(transport, cache, rootServers, port, false);
    }

    public RecursiveResolver(Transport transport, DnsCache cache, List<InetAddress> rootServers, int port, boolean ipv6) {
        this.transport = transport;
        this.cache = cache;
        this.root = new Delegation(Names.ROOT, List.of(), List.copyOf(rootServers));
        this.port = port;
        this.ipv6 = ipv6;
    }

    private static List<InetAddress> rootAddresses(boolean ipv6) {
        Stream<InetAddress> v4 = ROOT_HINTS.stream().map(ip -> RData.A.parse(ip).address());
        Stream<InetAddress> v6 = ipv6 ? ROOT_HINTS_V6.stream().map(ip -> RData.AAAA.parse(ip).address()) : Stream.empty();
        return Stream.concat(v4, v6).toList();
    }

    @Override
    public LookupResult resolve(Question question) throws IOException {
        return resolve(question.name(), question.type(), 0);
    }

    /**
     * The zone a name's data comes from, as far as the cache knows: the deepest ancestor whose NS
     * set was learned from a referral, or the root.
     */
    public String zoneOf(String name) {
        for (String n = Names.absolute(name); n != null; n = Names.parent(n)) {
            Optional<DnsCache.Hit> ns = cache.peek(n, RecordType.NS);
            if (ns.isPresent() && ns.get().records().stream().anyMatch(rr -> rr.type() == RecordType.NS)) return n;
        }
        return Names.ROOT;
    }

    private LookupResult resolve(String name, int type, int depth) throws IOException {
        if (depth > MAX_DEPTH) throw new ResolutionException("lookup nested too deeply at " + name);
        List<ResourceRecord> answers = new ArrayList<>();
        Set<ResourceRecord> authority = new LinkedHashSet<>(); // wildcard proofs along a CNAME chain
        Set<String> seen = new HashSet<>();
        String current = name;
        for (int hop = 0; hop <= MAX_CNAME_CHAIN; hop++) {
            if (!seen.add(Names.key(current))) throw new ResolutionException("CNAME loop at " + current);
            Step step = resolveOne(current, type, depth);
            answers.addAll(step.records());
            authority.addAll(step.authority());
            if (step.cnameTarget() == null) {
                return new LookupResult(step.rcode(), false, answers, List.copyOf(authority), List.of());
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
            if (alias.isPresent() && !alias.get().records().isEmpty()) {
                return cname(alias.get().records(), alias.get().authority());
            }
        }

        Delegation zone = closestKnownDelegation(qname, type);
        for (int referrals = 0; referrals < MAX_REFERRALS; referrals++) {
            Message response = ask(zone, qname, type, depth);
            String bailiwick = zone.zone();

            if (response.rcode() == Rcode.NXDOMAIN) {
                ResourceRecord soa = soaFrom(response, bailiwick, qname);
                List<ResourceRecord> proof = proofFrom(response, bailiwick);
                cache.putNegative(qname, type, Rcode.NXDOMAIN, soa, proof);
                return Step.done(Rcode.NXDOMAIN, List.of(), negativeAuthority(soa, proof));
            }

            List<ResourceRecord> direct = response.answers().stream()
                    .filter(rr -> Names.equal(rr.name(), qname))
                    .filter(rr -> rr.type() == type
                            || (type == RecordType.ANY && rr.type() != RecordType.CNAME)
                            || (rr.data() instanceof RData.RRSIG sig
                                && (sig.typeCovered() == type || type == RecordType.ANY)))
                    .toList();
            if (direct.stream().anyMatch(rr -> rr.type() != RecordType.RRSIG || type == RecordType.RRSIG)) {
                List<ResourceRecord> proof = wildcardProof(response, direct, bailiwick);
                cacheByType(qname, direct, proof);
                return Step.done(Rcode.NOERROR, direct, proof);
            }

            List<ResourceRecord> alias = response.answers().stream()
                    .filter(rr -> Names.equal(rr.name(), qname))
                    .filter(rr -> rr.type() == RecordType.CNAME
                            || (rr.data() instanceof RData.RRSIG sig && sig.typeCovered() == RecordType.CNAME))
                    .toList();
            if (alias.stream().anyMatch(rr -> rr.type() == RecordType.CNAME)) {
                List<ResourceRecord> proof = wildcardProof(response, alias, bailiwick);
                cache.put(qname, RecordType.CNAME, alias, proof);
                return cname(alias, proof);
            }

            Delegation next = referral(response, zone, qname, type);
            if (next != null) {
                zone = next;
                continue;
            }

            // NODATA: the name exists but has no records of this type.
            ResourceRecord soa = soaFrom(response, bailiwick, qname);
            List<ResourceRecord> proof = proofFrom(response, bailiwick);
            cache.putNegative(qname, type, Rcode.NOERROR, soa, proof);
            return Step.done(Rcode.NOERROR, List.of(), negativeAuthority(soa, proof));
        }
        throw new ResolutionException("too many referrals for " + qname);
    }

    private static Step cname(List<ResourceRecord> records, List<ResourceRecord> authority) {
        ResourceRecord alias = records.stream().filter(rr -> rr.type() == RecordType.CNAME).findFirst().orElseThrow();
        return new Step(Rcode.NOERROR, records, authority, ((RData.CNAME) alias.data()).target());
    }

    /**
     * An answer synthesised from a wildcard carries an RRSIG with fewer labels than its owner, and
     * needs the NSEC or NSEC3 records proving the exact name does not exist (RFC 4035 §5.3.4).
     */
    private static List<ResourceRecord> wildcardProof(Message response, List<ResourceRecord> answer, String bailiwick) {
        boolean expanded = answer.stream().anyMatch(rr -> rr.data() instanceof RData.RRSIG sig
                && sig.labels() < Names.labelCount(rr.name()));
        if (!expanded) return List.of();
        return response.authority().stream()
                .filter(rr -> Names.isSubdomain(rr.name(), bailiwick))
                .filter(rr -> rr.type() == RecordType.NSEC || rr.type() == RecordType.NSEC3
                        || (rr.data() instanceof RData.RRSIG sig && (sig.typeCovered() == RecordType.NSEC
                            || sig.typeCovered() == RecordType.NSEC3)))
                .toList();
    }

    /**
     * Turns a referral into the next set of servers, caching the NS set and acceptable glue.
     * Returns null if the response is not a usable referral.
     */
    private Delegation referral(Message response, Delegation current, String qname, int type) {
        List<ResourceRecord> ns = response.authority().stream().filter(rr -> rr.type() == RecordType.NS).toList();
        if (ns.isEmpty()) return null;
        String child = ns.getFirst().name();
        boolean closer = Names.isSubdomain(qname, child)
                && Names.isSubdomain(child, current.zone())
                && !Names.equal(child, current.zone())
                && !(type == RecordType.DS && Names.equal(child, qname)); // the parent answers DS itself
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
            boolean address = rr.type() == RecordType.A || (ipv6 && rr.type() == RecordType.AAAA);
            if (!address) continue;
            if (!hostKeys.contains(Names.key(rr.name()))) continue;          // not one of the listed nameservers
            if (!Names.isSubdomain(rr.name(), current.zone())) continue;     // out of bailiwick: could be a lie
            glue.computeIfAbsent(Names.key(rr.name()) + "/" + rr.type(), k -> new ArrayList<>()).add(rr);
        }
        glue.values().forEach(rrs -> cache.put(rrs.getFirst().name(), rrs.getFirst().type(), rrs));
        return new Delegation(child, hosts, List.of());
    }

    /** The deepest zone whose nameservers and at least one of their addresses are already cached. */
    private Delegation closestKnownDelegation(String qname, int type) {
        String start = Names.absolute(qname);
        if (type == RecordType.DS && !start.equals(Names.ROOT)) start = Names.parent(start); // DS lives in the parent
        for (String n = start; n != null; n = Names.parent(n)) {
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
            List<InetAddress> found = new ArrayList<>();
            try {
                found.addAll(addresses(resolve(host, RecordType.A, depth + 1).answers()));
                if (ipv6) found.addAll(addresses(resolve(host, RecordType.AAAA, depth + 1).answers()));
            } catch (IOException e) {
                failure = e;
                if (found.isEmpty()) continue;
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
                .addAdditional(ResourceRecord.opt(EDNS_PAYLOAD, true))
                .build();
        Message response = transport.exchange(query, new InetSocketAddress(server, port));
        int rcode = response.rcode();
        if (rcode != Rcode.NOERROR && rcode != Rcode.NXDOMAIN) {
            throw new IOException(server.getHostAddress() + " answered " + Rcode.toString(rcode) + " for " + qname);
        }
        return response;
    }

    private List<InetAddress> cachedAddresses(String host) {
        List<InetAddress> out = new ArrayList<>();
        cache.peek(host, RecordType.A).ifPresent(hit -> out.addAll(addresses(hit.records())));
        if (ipv6) cache.peek(host, RecordType.AAAA).ifPresent(hit -> out.addAll(addresses(hit.records())));
        return out;
    }

    private static List<InetAddress> addresses(List<ResourceRecord> records) {
        List<InetAddress> out = new ArrayList<>();
        for (ResourceRecord rr : records) {
            switch (rr.data()) {
                case RData.A a -> out.add(a.address());
                case RData.AAAA a -> out.add(a.address());
                default -> { }
            }
        }
        return out;
    }

    /** The SOA from a negative answer, if it belongs to a zone the asked server may speak for. */
    private static ResourceRecord soaFrom(Message response, String bailiwick, String qname) {
        return response.authority().stream()
                .filter(rr -> rr.type() == RecordType.SOA)
                .filter(rr -> Names.isSubdomain(rr.name(), bailiwick) && Names.isSubdomain(qname, rr.name()))
                .findFirst()
                .orElse(null);
    }

    /** The DNSSEC records in a negative answer: NSEC, NSEC3, and the signatures over them and the SOA. */
    private static List<ResourceRecord> proofFrom(Message response, String bailiwick) {
        return response.authority().stream()
                .filter(rr -> Names.isSubdomain(rr.name(), bailiwick))
                .filter(rr -> rr.type() == RecordType.NSEC || rr.type() == RecordType.NSEC3
                        || (rr.data() instanceof RData.RRSIG sig && (sig.typeCovered() == RecordType.NSEC
                            || sig.typeCovered() == RecordType.NSEC3 || sig.typeCovered() == RecordType.SOA)))
                .toList();
    }

    private static List<ResourceRecord> negativeAuthority(ResourceRecord soa, List<ResourceRecord> proof) {
        List<ResourceRecord> out = new ArrayList<>();
        if (soa != null) out.add(soa);
        out.addAll(proof);
        return out;
    }

    /** Caches each RRset of an answer, keeping every RRSIG with the type it covers. */
    private void cacheByType(String qname, List<ResourceRecord> records, List<ResourceRecord> proof) {
        Map<Integer, List<ResourceRecord>> byType = new LinkedHashMap<>();
        for (ResourceRecord rr : records) {
            int key = rr.data() instanceof RData.RRSIG sig ? sig.typeCovered() : rr.type();
            byType.computeIfAbsent(key, t -> new ArrayList<>()).add(rr);
        }
        byType.forEach((t, rrs) -> cache.put(qname, t, rrs, proof));
    }
}
