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

import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;

/**
 * An immutable authoritative zone and the RFC 1034 §4.3.2 lookup algorithm over it: answers,
 * CNAME chains inside the zone, referrals at delegation points, NXDOMAIN, and NODATA.
 */
public final class Zone {
    private static final int MAX_CNAME_CHAIN = 16;

    private final String origin;
    private final ResourceRecord soa;
    private final Map<String, List<ResourceRecord>> nodes;
    /** Every owner name plus its ancestors up to the apex, so empty non-terminals are not NXDOMAIN. */
    private final Set<String> existingNames;
    private final int recordCount;

    public Zone(String origin, Collection<ResourceRecord> records) {
        this.origin = Names.absolute(origin);
        Map<String, List<ResourceRecord>> byName = new HashMap<>();
        for (ResourceRecord rr : records) {
            if (!Names.isSubdomain(rr.name(), this.origin)) {
                throw new IllegalArgumentException(rr.name() + " is outside zone " + this.origin);
            }
            byName.computeIfAbsent(Names.key(rr.name()), k -> new ArrayList<>()).add(rr);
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
            if (rrs.stream().anyMatch(rr -> rr.type() == RecordType.CNAME) && rrs.size() > 1) {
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
        this.recordCount = records.size();
    }

    public String origin() {
        return origin;
    }

    public ResourceRecord soa() {
        return soa;
    }

    public int recordCount() {
        return recordCount;
    }

    public boolean contains(String name) {
        return Names.isSubdomain(name, origin);
    }

    public LookupResult lookup(String qname, int qtype) {
        List<ResourceRecord> answers = new ArrayList<>();
        String name = qname;
        for (int hop = 0; hop < MAX_CNAME_CHAIN; hop++) {
            if (!contains(name)) {
                // A CNAME led out of the zone. The asker has to continue from the target itself.
                return new LookupResult(Rcode.NOERROR, true, answers, List.of(), List.of());
            }
            List<ResourceRecord> cut = delegationAbove(name);
            if (cut != null) {
                List<String> hosts = cut.stream().map(rr -> ((RData.NS) rr.data()).host()).toList();
                return new LookupResult(Rcode.NOERROR, false, answers, cut, addressesOf(hosts));
            }
            List<ResourceRecord> rrs = nodes.get(Names.key(name));
            if (rrs == null) {
                int rcode = existingNames.contains(Names.key(name)) ? Rcode.NOERROR : Rcode.NXDOMAIN;
                return new LookupResult(rcode, true, answers, List.of(negativeSoa()), List.of());
            }
            List<ResourceRecord> matching = rrs.stream()
                    .filter(rr -> qtype == RecordType.ANY || rr.type() == qtype)
                    .toList();
            if (!matching.isEmpty()) {
                answers.addAll(matching);
                return new LookupResult(Rcode.NOERROR, true, answers, List.of(), additionalFor(matching));
            }
            Optional<ResourceRecord> cname = rrs.stream().filter(rr -> rr.type() == RecordType.CNAME).findFirst();
            if (cname.isEmpty()) {
                return new LookupResult(Rcode.NOERROR, true, answers, List.of(negativeSoa()), List.of());
            }
            answers.add(cname.get());
            name = ((RData.CNAME) cname.get().data()).target();
        }
        return new LookupResult(Rcode.SERVFAIL, false, answers, List.of(), List.of()); // CNAME loop
    }

    /** The NS set of the highest zone cut between the apex and {@code name}, or null if there is none. */
    private List<ResourceRecord> delegationAbove(String name) {
        List<String> chain = new ArrayList<>();
        for (String n = Names.absolute(name); !Names.equal(n, origin); n = Names.parent(n)) chain.add(n);
        for (int i = chain.size() - 1; i >= 0; i--) {
            List<ResourceRecord> rrs = nodes.get(Names.key(chain.get(i)));
            if (rrs == null) continue;
            List<ResourceRecord> ns = rrs.stream().filter(rr -> rr.type() == RecordType.NS).toList();
            if (!ns.isEmpty()) return ns;
        }
        return null;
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
        Set<String> seen = new LinkedHashSet<>();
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
