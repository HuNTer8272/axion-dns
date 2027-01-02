package axion.zone;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import axion.protocol.Canonical;
import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;

/**
 * An immutable authoritative zone and the RFC 1034 §4.3.2 lookup algorithm over it: answers,
 * CNAME chains inside the zone, wildcards (RFC 4592), referrals at delegation points, NXDOMAIN,
 * and NODATA.
 *
 * <p>If the zone was signed ahead of time (it holds RRSIG and NSEC records), answers carry their
 * signatures and negative answers carry the NSEC records that prove them (RFC 4035 §3.1).
 */
public final class Zone {
    private static final int MAX_CNAME_CHAIN = 16;

    private final String origin;
    private final ResourceRecord soa;
    private final Map<String, List<ResourceRecord>> nodes;
    /** Every owner name plus its ancestors up to the apex, so empty non-terminals are not NXDOMAIN. */
    private final Set<String> existingNames;
    /** NSEC records in canonical order, for finding the one that covers a missing name. */
    private final TreeMap<String, ResourceRecord> nsecChain = new TreeMap<>(Canonical.NAME_ORDER);
    private final List<ResourceRecord> allRecords;

    public Zone(String origin, Collection<ResourceRecord> records) {
        this.origin = Names.absolute(origin);
        Map<String, List<ResourceRecord>> byName = new HashMap<>();
        for (ResourceRecord rr : records) {
            if (!Names.isSubdomain(rr.name(), this.origin)) {
                throw new IllegalArgumentException(rr.name() + " is outside zone " + this.origin);
            }
            byName.computeIfAbsent(Names.key(rr.name()), k -> new ArrayList<>()).add(rr);
            if (rr.type() == RecordType.NSEC) nsecChain.put(rr.name(), rr);
        }

        List<ResourceRecord> apex = byName.getOrDefault(Names.key(this.origin), List.of());
        List<ResourceRecord> soas = apex.stream().filter(rr -> rr.type() == RecordType.SOA).toList();
        if (soas.size() != 1) throw new IllegalArgumentException("zone " + this.origin + " needs exactly one SOA at its apex");
        if (apex.stream().noneMatch(rr -> rr.type() == RecordType.NS)) {
            throw new IllegalArgumentException("zone " + this.origin + " has no NS records at its apex");
        }
        this.soa = soas.getFirst();

        Set<String> names = new HashSet<>();
        Map<String, List<ResourceRecord>> frozen = new HashMap<>();
        for (Map.Entry<String, List<ResourceRecord>> e : byName.entrySet()) {
            List<ResourceRecord> rrs = e.getValue();
            String owner = rrs.getFirst().name();
            long data = rrs.stream().filter(rr -> rr.type() != RecordType.RRSIG && rr.type() != RecordType.NSEC).count();
            if (rrs.stream().anyMatch(rr -> rr.type() == RecordType.CNAME) && data > 1) {
                throw new IllegalArgumentException("CNAME at " + owner + " cannot sit alongside other records");
            }
            if (!Names.equal(owner, this.origin) && rrs.stream().anyMatch(rr -> rr.type() == RecordType.SOA)) {
                throw new IllegalArgumentException("SOA at " + owner + " is not at the zone apex");
            }
            for (String n = e.getKey(); n != null && Names.isSubdomain(n, this.origin); n = Names.parent(n)) {
                names.add(Names.key(n));
            }
            frozen.put(e.getKey(), List.copyOf(rrs));
        }
        this.nodes = Map.copyOf(frozen);
        this.existingNames = Set.copyOf(names);
        this.allRecords = List.copyOf(records);
    }

    public String origin() {
        return origin;
    }

    public ResourceRecord soa() {
        return soa;
    }

    /** The SOA serial: the zone's version number. */
    public long serial() {
        return ((RData.SOA) soa.data()).serial();
    }

    /** True if {@code after} is a later serial than {@code before}, in RFC 1982 arithmetic (it wraps at 2^32). */
    public static boolean serialNewer(long before, long after) {
        long diff = (after - before) & 0xFFFFFFFFL;
        return diff != 0 && diff < 0x80000000L;
    }

    public int recordCount() {
        return allRecords.size();
    }

    public boolean contains(String name) {
        return Names.isSubdomain(name, origin);
    }

    /** The zone as a transfer sends it (RFC 5936 §2.2): SOA first, every other record, SOA again. */
    public List<ResourceRecord> transferRecords() {
        List<ResourceRecord> out = new ArrayList<>(allRecords.size() + 1);
        out.add(soa);
        allRecords.stream()
                .filter(rr -> !(rr.type() == RecordType.SOA && Names.equal(rr.name(), origin)))
                .sorted((a, b) -> Canonical.compareNames(a.name(), b.name()))
                .forEach(out::add);
        out.add(soa);
        return out;
    }

    public LookupResult lookup(String qname, int qtype) {
        List<ResourceRecord> answers = new ArrayList<>();
        Set<ResourceRecord> proof = new LinkedHashSet<>();
        String name = qname;
        for (int hop = 0; hop < MAX_CNAME_CHAIN; hop++) {
            if (!contains(name)) {
                // A CNAME led out of the zone. The asker has to continue from the target itself.
                return new LookupResult(Rcode.NOERROR, true, answers, List.copyOf(proof), List.of());
            }
            List<ResourceRecord> cut = delegationAbove(name, qtype);
            if (cut != null) return referral(answers, cut);

            String key = Names.key(name);
            List<ResourceRecord> rrs = nodes.get(key);
            List<ResourceRecord> wildcardNode = null;
            if (rrs == null) {
                if (existingNames.contains(key)) {
                    // Empty non-terminal: the name exists only because something lies below it.
                    return negative(Rcode.NOERROR, answers, proof, nsecCovering(name));
                }
                String encloser = closestEncloser(name);
                wildcardNode = nodes.get(Names.key(Names.resolve("*", encloser)));
                if (wildcardNode == null) {
                    List<ResourceRecord> denial = new ArrayList<>(nsecCovering(name));
                    denial.addAll(nsecCovering(Names.resolve("*", encloser)));
                    return negative(Rcode.NXDOMAIN, answers, proof, denial);
                }
                // RFC 4592: synthesise from the wildcard, under the name that was asked for.
                String asked = name;
                rrs = wildcardNode.stream()
                        .filter(rr -> rr.type() != RecordType.NSEC)
                        .map(rr -> rr.withName(asked))
                        .toList();
                proof.addAll(nsecCovering(name)); // proves the exact name does not exist
            }

            List<ResourceRecord> matching = rrs.stream()
                    .filter(rr -> qtype == RecordType.ANY || rr.type() == qtype)
                    .toList();
            if (!matching.isEmpty()) {
                answers.addAll(matching);
                if (qtype != RecordType.ANY) answers.addAll(signatures(rrs, qtype));
                return new LookupResult(Rcode.NOERROR, true, answers, List.copyOf(proof), additionalFor(matching));
            }
            Optional<ResourceRecord> cname = rrs.stream().filter(rr -> rr.type() == RecordType.CNAME).findFirst();
            if (cname.isEmpty()) {
                List<ResourceRecord> denial = new ArrayList<>(
                        wildcardNode != null ? nsecAt(wildcardNode) : nsecAt(rrs));
                return negative(Rcode.NOERROR, answers, proof, denial);
            }
            answers.add(cname.get());
            answers.addAll(signatures(rrs, RecordType.CNAME));
            name = ((RData.CNAME) cname.get().data()).target();
        }
        return new LookupResult(Rcode.SERVFAIL, false, answers, List.of(), List.of()); // CNAME loop
    }

    /**
     * The NS set of the highest zone cut between the apex and {@code name}, or null if there is none.
     * A DS query is answered by the parent side of a cut, so the name itself is not treated as one.
     */
    private List<ResourceRecord> delegationAbove(String name, int qtype) {
        List<String> chain = new ArrayList<>();
        for (String n = Names.absolute(name); !Names.equal(n, origin); n = Names.parent(n)) chain.add(n);
        int lowest = qtype == RecordType.DS && !chain.isEmpty() ? 1 : 0;
        for (int i = chain.size() - 1; i >= lowest; i--) {
            List<ResourceRecord> rrs = nodes.get(Names.key(chain.get(i)));
            if (rrs == null) continue;
            List<ResourceRecord> ns = rrs.stream().filter(rr -> rr.type() == RecordType.NS).toList();
            if (!ns.isEmpty()) return ns;
        }
        return null;
    }

    /** A referral: the child's NS set, its DS records or a proof there are none, and glue. */
    private LookupResult referral(List<ResourceRecord> answers, List<ResourceRecord> cut) {
        List<ResourceRecord> authority = new ArrayList<>(cut);
        List<ResourceRecord> cutNode = nodes.get(Names.key(cut.getFirst().name()));
        List<ResourceRecord> ds = cutNode.stream().filter(rr -> rr.type() == RecordType.DS).toList();
        if (!ds.isEmpty()) {
            authority.addAll(ds);
            authority.addAll(signatures(cutNode, RecordType.DS));
        } else {
            authority.addAll(nsecAt(cutNode));
        }
        List<String> hosts = cut.stream().map(rr -> ((RData.NS) rr.data()).host()).toList();
        return new LookupResult(Rcode.NOERROR, false, answers, authority, addressesOf(hosts));
    }

    private LookupResult negative(int rcode, List<ResourceRecord> answers, Set<ResourceRecord> proof,
                                  List<ResourceRecord> denial) {
        List<ResourceRecord> authority = new ArrayList<>();
        authority.add(negativeSoa());
        authority.addAll(signatures(nodes.get(Names.key(origin)), RecordType.SOA));
        Set<ResourceRecord> all = new LinkedHashSet<>(proof);
        all.addAll(denial);
        authority.addAll(all);
        return new LookupResult(rcode, true, answers, authority, List.of());
    }

    /** The deepest existing ancestor of a name that does not exist (RFC 4592 §3.3.1). */
    private String closestEncloser(String name) {
        String n = Names.parent(name);
        while (n != null && !existingNames.contains(Names.key(n))) n = Names.parent(n);
        return n == null ? origin : n;
    }

    /** The NSEC record whose span covers {@code name}, with its signature; empty for an unsigned zone. */
    private List<ResourceRecord> nsecCovering(String name) {
        if (nsecChain.isEmpty()) return List.of();
        Map.Entry<String, ResourceRecord> e = nsecChain.floorEntry(name);
        ResourceRecord nsec = e != null ? e.getValue() : nsecChain.lastEntry().getValue(); // wraps around
        return nsecAt(nodes.get(Names.key(nsec.name())));
    }

    private static List<ResourceRecord> nsecAt(List<ResourceRecord> node) {
        List<ResourceRecord> out = new ArrayList<>();
        node.stream().filter(rr -> rr.type() == RecordType.NSEC).forEach(out::add);
        if (!out.isEmpty()) out.addAll(signatures(node, RecordType.NSEC));
        return out;
    }

    private static List<ResourceRecord> signatures(List<ResourceRecord> node, int type) {
        if (node == null) return List.of();
        return node.stream()
                .filter(rr -> rr.data() instanceof RData.RRSIG sig && sig.typeCovered() == type)
                .toList();
    }

    /** Addresses for the hosts that MX and NS answers point at, so the client can skip a lookup. */
    private List<ResourceRecord> additionalFor(List<ResourceRecord> answers) {
        List<String> hosts = new ArrayList<>();
        for (ResourceRecord rr : answers) {
            switch (rr.data()) {
                case RData.MX mx -> hosts.add(mx.exchange());
                case RData.NS ns -> hosts.add(ns.host());
                default -> { }
            }
        }
        return addressesOf(hosts);
    }

    private List<ResourceRecord> addressesOf(List<String> hosts) {
        List<ResourceRecord> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String host : hosts) {
            if (!seen.add(Names.key(host))) continue;
            List<ResourceRecord> rrs = nodes.get(Names.key(host));
            if (rrs == null) continue;
            for (ResourceRecord rr : rrs) {
                if (rr.type() == RecordType.A || rr.type() == RecordType.AAAA) out.add(rr);
            }
        }
        return out;
    }

    /** The SOA to put in a negative answer, with the TTL negative caches should use (RFC 2308 §5). */
    private ResourceRecord negativeSoa() {
        long minimum = ((RData.SOA) soa.data()).minimum();
        return soa.withTtl(Math.min(soa.ttl(), minimum));
    }
}
