package axion.dnssec;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

import axion.protocol.Names;
import axion.protocol.Question;
import axion.protocol.RData;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.LookupResult;

/**
 * A DNSSEC validator (RFC 4033-4035, RFC 5155). It builds a chain of trust from the root trust
 * anchor down to the zone that signed an answer: root DNSKEY, then DS in the parent and DNSKEY
 * in the child for every zone cut, checking each signature on the way. Each RRset in an answer
 * ends up as one of three verdicts:
 *
 * <ul>
 *   <li><b>secure</b>: the whole chain and every signature checked out;</li>
 *   <li><b>insecure</b>: the parent proved, with signed NSEC or NSEC3, that a zone on the path is unsigned;</li>
 *   <li><b>bogus</b>: something should have been signed and was not, or a signature is wrong.</li>
 * </ul>
 */
public final class Validator {

    public enum Security { SECURE, INSECURE, BOGUS }

    public record Verdict(Security security, String reason) {
        static Verdict secure() {
            return new Verdict(Security.SECURE, "");
        }

        static Verdict insecure(String reason) {
            return new Verdict(Security.INSECURE, reason);
        }

        static Verdict bogus(String reason) {
            return new Verdict(Security.BOGUS, reason);
        }
    }

    /** How the validator fetches DS and DNSKEY records, and finds which zone a name lives in. */
    public interface Lookup {
        LookupResult lookup(String name, int type) throws IOException;

        String zoneOf(String name);
    }

    private record ZoneKeys(Verdict verdict, List<RData.DNSKEY> keys, long expiresAt) {}

    private static final int MAX_CHAIN_DEPTH = 32;
    private static final long KEY_CACHE_SECONDS = 3600;
    private static final long FAILURE_CACHE_SECONDS = 60;

    private final Lookup lookup;
    private final List<RData.DS> anchors;
    private final LongSupplier epochSeconds;
    private final VerificationCache verified = new VerificationCache(50_000);
    private final Map<String, ZoneKeys> keyCache = new ConcurrentHashMap<>();

    public Validator(Lookup lookup, List<ResourceRecord> rootAnchors, LongSupplier epochSeconds) {
        this.lookup = lookup;
        this.anchors = rootAnchors.stream().map(rr -> (RData.DS) rr.data()).toList();
        this.epochSeconds = epochSeconds;
    }

    /** Validates everything in a resolver's answer to {@code q}. */
    public Verdict validate(Question q, LookupResult result) {
        try {
            Map<String, List<ResourceRecord>> rrsets = new LinkedHashMap<>();
            for (ResourceRecord rr : result.answers()) {
                if (rr.type() == RecordType.RRSIG) continue;
                rrsets.computeIfAbsent(Names.key(rr.name()) + "/" + rr.type(), k -> new ArrayList<>()).add(rr);
            }
            boolean insecure = false;
            for (List<ResourceRecord> rrset : rrsets.values()) {
                Verdict v = checkRrset(rrset, signaturesFor(result.answers(), rrset), result.authority());
                if (v.security() == Security.BOGUS) return v;
                insecure |= v.security() == Security.INSECURE;
            }

            String finalName = followCnames(q.name(), rrsets);
            boolean answered = q.type() == RecordType.ANY || rrsets.containsKey(Names.key(finalName) + "/" + q.type())
                    || (q.type() == RecordType.CNAME && rrsets.containsKey(Names.key(q.name()) + "/" + RecordType.CNAME));
            if (!answered) {
                Verdict v = checkNegative(finalName, q.type(), result);
                if (v.security() == Security.BOGUS) return v;
                insecure |= v.security() == Security.INSECURE;
            }
            return insecure ? Verdict.insecure("unsigned zone on the path") : Verdict.secure();
        } catch (IOException e) {
            return Verdict.bogus("could not fetch DNSSEC records: " + e.getMessage());
        }
    }

    private Verdict checkRrset(List<ResourceRecord> rrset, List<ResourceRecord> sigs, List<ResourceRecord> authority)
            throws IOException {
        ResourceRecord first = rrset.getFirst();
        String owner = first.name();
        if (sigs.isEmpty()) {
            String zone = first.type() == RecordType.DS ? lookup.zoneOf(parentOrRoot(owner)) : lookup.zoneOf(owner);
            ZoneKeys zk = keysFor(zone, 0);
            if (zk.verdict().security() == Security.SECURE) {
                return Verdict.bogus("no signature on " + owner + " " + RecordType.toString(first.type())
                        + " although " + zone + " is signed");
            }
            return zk.verdict();
        }
        Optional<String> signer = sigs.stream()
                .map(rr -> ((RData.RRSIG) rr.data()).signer())
                .filter(s -> Names.isSubdomain(owner, s))
                .findFirst();
        if (signer.isEmpty()) return Verdict.bogus("signatures on " + owner + " name an unrelated signer");
        ZoneKeys zk = keysFor(signer.get(), 0);
        if (zk.verdict().security() != Security.SECURE) return zk.verdict();
        RData.RRSIG used = verifyRrset(rrset, sigs, zk.keys(), signer.get());
        if (used == null) {
            return Verdict.bogus("no valid signature on " + owner + " " + RecordType.toString(first.type()));
        }
        int ownerLabels = Crypto.labelsWithoutWildcard(owner);
        if (used.labels() < ownerLabels) {
            String encloser = owner;
            for (int i = 0; i < ownerLabels - used.labels(); i++) encloser = Names.parent(encloser);
            Denial denial = new Denial(verifiedProof(authority, signer.get(), zk.keys()), signer.get());
            Denial.Outcome outcome = denial.wildcardExpansion(owner, encloser);
            if (outcome == Denial.Outcome.FAILED) {
                return Verdict.bogus("wildcard answer for " + owner + " without proof that the name does not exist");
            }
            if (outcome == Denial.Outcome.INSECURE) return Verdict.insecure("NSEC3 opt-out");
        }
        return Verdict.secure();
    }

    private Verdict checkNegative(String name, int type, LookupResult result) throws IOException {
        List<ResourceRecord> authority = result.authority();
        ResourceRecord soa = authority.stream().filter(rr -> rr.type() == RecordType.SOA).findFirst().orElse(null);
        List<ResourceRecord> soaSigs = soa == null ? List.of() : signaturesFor(authority, List.of(soa));
        String zone;
        if (!soaSigs.isEmpty()) zone = ((RData.RRSIG) soaSigs.getFirst().data()).signer();
        else if (soa != null) zone = soa.name();
        else zone = type == RecordType.DS ? lookup.zoneOf(parentOrRoot(name)) : lookup.zoneOf(name);

        ZoneKeys zk = keysFor(zone, 0);
        if (zk.verdict().security() != Security.SECURE) return zk.verdict();
        if (soa == null || verifyRrset(List.of(soa), soaSigs, zk.keys(), zone) == null) {
            return Verdict.bogus("negative answer for " + name + " lacks a valid signed SOA from " + zone);
        }
        Denial denial = new Denial(verifiedProof(authority, zone, zk.keys()), zone);
        Denial.Outcome outcome = result.rcode() == Rcode.NXDOMAIN ? denial.nameError(name) : denial.noData(name, type);
        return switch (outcome) {
            case PROVEN -> Verdict.secure();
            case INSECURE -> Verdict.insecure("NSEC3 opt-out or excessive iterations");
            case FAILED -> Verdict.bogus((result.rcode() == Rcode.NXDOMAIN ? "NXDOMAIN" : "NODATA")
                    + " for " + name + " is not proven by NSEC/NSEC3");
        };
    }

    /** The validated keys of a zone, or the reason there are none. */
    private ZoneKeys keysFor(String zone, int depth) throws IOException {
        String key = Names.key(zone);
        ZoneKeys cached = keyCache.get(key);
        long now = epochSeconds.getAsLong();
        if (cached != null && now < cached.expiresAt()) return cached;
        if (depth > MAX_CHAIN_DEPTH) return new ZoneKeys(Verdict.bogus("chain of trust too long"), List.of(), now);

        ZoneKeys computed = Names.equal(zone, Names.ROOT) ? rootKeys(now) : childKeys(zone, depth, now);
        keyCache.put(key, computed);
        return computed;
    }

    private ZoneKeys rootKeys(long now) throws IOException {
        LookupResult r = lookup.lookup(Names.ROOT, RecordType.DNSKEY);
        List<ResourceRecord> keySet = rrset(r.answers(), Names.ROOT, RecordType.DNSKEY);
        List<RData.DNSKEY> keys = keySet.stream().map(rr -> (RData.DNSKEY) rr.data()).toList();
        List<RData.DNSKEY> trusted = keys.stream()
                .filter(k -> anchors.stream().anyMatch(ds -> Crypto.dsMatches(Names.ROOT, k, ds)))
                .toList();
        if (trusted.isEmpty()) return failed(Verdict.bogus("no root DNSKEY matches the trust anchor"), now);
        if (verifyRrset(keySet, signaturesFor(r.answers(), keySet), trusted, Names.ROOT) == null) {
            return failed(Verdict.bogus("root DNSKEY set is not signed by the trust anchor"), now);
        }
        return secure(keys, keySet, now);
    }

    private ZoneKeys childKeys(String zone, int depth, long now) throws IOException {
        LookupResult dsResult = lookup.lookup(zone, RecordType.DS);
        List<ResourceRecord> dsSet = rrset(dsResult.answers(), zone, RecordType.DS);
        List<ResourceRecord> dsSigs = signaturesFor(dsResult.answers(), dsSet);

        String parent = parentZone(zone, dsSigs, dsResult.authority());
        ZoneKeys parentKeys = keysFor(parent, depth + 1);
        if (parentKeys.verdict().security() != Security.SECURE) return failed(parentKeys.verdict(), now);

        if (dsSet.isEmpty()) {
            Denial denial = new Denial(verifiedProof(dsResult.authority(), parent, parentKeys.keys()), parent);
            Denial.Outcome cut = denial.insecureDelegation(zone);
            if (cut != Denial.Outcome.FAILED) return failed(Verdict.insecure(zone + " is an unsigned delegation"), now);
            if (denial.noData(zone, RecordType.DS) == Denial.Outcome.PROVEN) {
                return parentKeys; // not a zone cut after all: the name's data lives in the parent zone
            }
            return failed(Verdict.bogus("no DS for " + zone + " and no signed proof that it is unsigned"), now);
        }
        if (verifyRrset(dsSet, dsSigs, parentKeys.keys(), parent) == null) {
            return failed(Verdict.bogus("DS for " + zone + " is not validly signed by " + parent), now);
        }
        List<RData.DS> usable = dsSet.stream()
                .map(rr -> (RData.DS) rr.data())
                .filter(ds -> Crypto.supportsAlgorithm(ds.algorithm()) && Crypto.supportsDigest(ds.digestType()))
                .toList();
        if (usable.isEmpty()) return failed(Verdict.insecure(zone + " uses only unsupported algorithms"), now);

        LookupResult keyResult = lookup.lookup(zone, RecordType.DNSKEY);
        List<ResourceRecord> keySet = rrset(keyResult.answers(), zone, RecordType.DNSKEY);
        List<RData.DNSKEY> keys = keySet.stream().map(rr -> (RData.DNSKEY) rr.data()).toList();
        List<RData.DNSKEY> entry = keys.stream()
                .filter(k -> usable.stream().anyMatch(ds -> Crypto.dsMatches(zone, k, ds)))
                .toList();
        if (entry.isEmpty()) return failed(Verdict.bogus("no DNSKEY in " + zone + " matches its DS"), now);
        if (verifyRrset(keySet, signaturesFor(keyResult.answers(), keySet), entry, zone) == null) {
            return failed(Verdict.bogus("DNSKEY set of " + zone + " is not signed by a key its DS vouches for"), now);
        }
        return secure(keys, keySet, now);
    }

    /** The zone above a name, where its DS lives; the root holds its own (it has no parent). */
    private static String parentOrRoot(String name) {
        String parent = Names.parent(name);
        return parent == null ? Names.ROOT : parent;
    }

    /** The zone that answered a DS query: its signer, its SOA owner, or the closest known zone above. */
    private String parentZone(String zone, List<ResourceRecord> dsSigs, List<ResourceRecord> authority) {
        String candidate = null;
        if (!dsSigs.isEmpty()) candidate = ((RData.RRSIG) dsSigs.getFirst().data()).signer();
        if (candidate == null) {
            candidate = authority.stream().filter(rr -> rr.type() == RecordType.SOA).map(ResourceRecord::name)
                    .findFirst().orElse(null);
        }
        boolean strictAncestor = candidate != null && Names.isSubdomain(zone, candidate) && !Names.equal(zone, candidate);
        return strictAncestor ? candidate : lookup.zoneOf(Names.parent(zone));
    }

    private ZoneKeys secure(List<RData.DNSKEY> keys, List<ResourceRecord> keySet, long now) {
        List<RData.DNSKEY> zoneKeys = keys.stream()
                .filter(k -> (k.flags() & RData.DNSKEY.ZONE) != 0 && k.protocol() == 3)
                .toList();
        long ttl = Math.min(KEY_CACHE_SECONDS, keySet.stream().mapToLong(ResourceRecord::ttl).min().orElse(0));
        return new ZoneKeys(Verdict.secure(), zoneKeys, now + ttl);
    }

    private static ZoneKeys failed(Verdict verdict, long now) {
        return new ZoneKeys(verdict, List.of(), now + FAILURE_CACHE_SECONDS);
    }

    /** Returns the signature that checks out against one of the keys, or null if none does. */
    private RData.RRSIG verifyRrset(List<ResourceRecord> rrset, List<ResourceRecord> sigs,
                                    List<RData.DNSKEY> keys, String signer) {
        if (rrset.isEmpty()) return null;
        int type = rrset.getFirst().type();
        int ownerLabels = Crypto.labelsWithoutWildcard(rrset.getFirst().name());
        long now = epochSeconds.getAsLong() & 0xFFFFFFFFL;
        for (ResourceRecord rr : sigs) {
            RData.RRSIG sig = (RData.RRSIG) rr.data();
            if (sig.typeCovered() != type || !Names.equal(sig.signer(), signer)) continue;
            if (!Crypto.supportsAlgorithm(sig.algorithm()) || sig.labels() > ownerLabels) continue;
            if (!serialLessOrEqual(sig.inception(), now) || !serialLessOrEqual(now, sig.expiration())) continue;
            for (RData.DNSKEY key : keys) {
                if (key.keyTag() != sig.keyTag() || key.algorithm() != sig.algorithm()) continue;
                if ((key.flags() & RData.DNSKEY.ZONE) == 0 || key.protocol() != 3) continue;
                if (verified.verify(key, sig, rrset)) return sig;
            }
        }
        return null;
    }

    /** The NSEC and NSEC3 records in an authority section whose signatures verify. */
    private List<ResourceRecord> verifiedProof(List<ResourceRecord> authority, String zone, List<RData.DNSKEY> keys) {
        Map<String, List<ResourceRecord>> sets = new LinkedHashMap<>();
        for (ResourceRecord rr : authority) {
            if (rr.type() == RecordType.NSEC || rr.type() == RecordType.NSEC3) {
                sets.computeIfAbsent(Names.key(rr.name()) + "/" + rr.type(), k -> new ArrayList<>()).add(rr);
            }
        }
        List<ResourceRecord> out = new ArrayList<>();
        for (List<ResourceRecord> set : sets.values()) {
            if (verifyRrset(set, signaturesFor(authority, set), keys, zone) != null) out.addAll(set);
        }
        return out;
    }

    private static List<ResourceRecord> signaturesFor(List<ResourceRecord> records, List<ResourceRecord> rrset) {
        if (rrset.isEmpty()) return List.of();
        String owner = rrset.getFirst().name();
        int type = rrset.getFirst().type();
        return records.stream()
                .filter(rr -> rr.data() instanceof RData.RRSIG sig && sig.typeCovered() == type && Names.equal(rr.name(), owner))
                .toList();
    }

    private static List<ResourceRecord> rrset(List<ResourceRecord> records, String owner, int type) {
        return records.stream().filter(rr -> rr.type() == type && Names.equal(rr.name(), owner)).toList();
    }

    private static String followCnames(String name, Map<String, List<ResourceRecord>> rrsets) {
        String current = name;
        for (int i = 0; i < 16; i++) {
            List<ResourceRecord> cname = rrsets.get(Names.key(current) + "/" + RecordType.CNAME);
            if (cname == null) return current;
            current = ((RData.CNAME) cname.getFirst().data()).target();
        }
        return current;
    }

    /** RFC 1982 serial-number arithmetic, so signature times work across the 2106 wrap. */
    static boolean serialLessOrEqual(long a, long b) {
        return ((b - a) & 0xFFFFFFFFL) < 0x80000000L;
    }
}
