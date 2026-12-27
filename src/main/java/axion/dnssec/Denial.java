package axion.dnssec;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import axion.protocol.Canonical;
import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;

/**
 * Checks authenticated denial of existence: that already-verified NSEC (RFC 4035 §5.4) or
 * NSEC3 (RFC 5155 §8) records really prove a name or type does not exist.
 */
public final class Denial {
    /** RFC 9276 §3.2: past this many extra iterations a validator may treat NSEC3 as insecure. */
    static final int MAX_NSEC3_ITERATIONS = 100;

    public enum Outcome {
        /** The records prove the claim. */
        PROVEN,
        /** The claim is covered by NSEC3 opt-out, or uses too many iterations: treat as insecure. */
        INSECURE,
        /** The records do not prove the claim. */
        FAILED
    }

    private final List<ResourceRecord> nsec;
    private final List<ResourceRecord> nsec3;
    private final String zone;

    /** @param records verified NSEC and NSEC3 records from one zone's negative answer */
    public Denial(List<ResourceRecord> records, String zone) {
        this.nsec = records.stream().filter(rr -> rr.type() == RecordType.NSEC).toList();
        this.nsec3 = records.stream()
                .filter(rr -> rr.data() instanceof RData.NSEC3 n && n.hashAlgorithm() == 1)
                .filter(rr -> {
                    String parent = Names.parent(rr.name()); // null for ".", which cannot be a hashed owner
                    return parent != null && Names.equal(parent, zone);
                })
                .toList();
        this.zone = zone;
    }

    /** The name does not exist, and no wildcard could have produced it. */
    public Outcome nameError(String qname) {
        if (!nsec.isEmpty()) {
            ResourceRecord covering = nsecCovering(qname);
            if (covering == null) return Outcome.FAILED;
            String encloser = closestEncloser(qname, covering);
            return nsecCovering(Names.resolve("*", encloser)) != null ? Outcome.PROVEN : Outcome.FAILED;
        }
        if (nsec3.isEmpty()) return Outcome.FAILED;
        if (tooManyIterations()) return Outcome.INSECURE;
        EncloserProof proof = closestEncloserProof(qname);
        if (proof == null) return Outcome.FAILED;
        if (nsec3Covering(Names.resolve("*", proof.encloser())) == null) return Outcome.FAILED;
        return proof.optOut() ? Outcome.INSECURE : Outcome.PROVEN;
    }

    /** The name exists but has no records of this type (or a wildcard matched without one). */
    public Outcome noData(String qname, int qtype) {
        if (!nsec.isEmpty()) {
            ResourceRecord match = nsecAt(qname);
            if (match != null) return lacks(((RData.NSEC) match.data()).types(), qtype) ? Outcome.PROVEN : Outcome.FAILED;
            // Empty non-terminal, or a wildcard without the type: the name is covered and
            // the wildcard at the closest encloser exists but lacks the type.
            ResourceRecord covering = nsecCovering(qname);
            if (covering == null) return Outcome.FAILED;
            RData.NSEC next = (RData.NSEC) covering.data();
            if (Names.isSubdomain(next.next(), qname) && !Names.equal(next.next(), qname)) return Outcome.PROVEN; // ENT
            ResourceRecord wildcard = nsecAt(Names.resolve("*", closestEncloser(qname, covering)));
            return wildcard != null && lacks(((RData.NSEC) wildcard.data()).types(), qtype) ? Outcome.PROVEN : Outcome.FAILED;
        }
        if (nsec3.isEmpty()) return Outcome.FAILED;
        if (tooManyIterations()) return Outcome.INSECURE;
        ResourceRecord match = nsec3Matching(qname);
        if (match != null) return lacks(((RData.NSEC3) match.data()).types(), qtype) ? Outcome.PROVEN : Outcome.FAILED;
        if (qtype == RecordType.DS) {
            // RFC 5155 §8.6: no matching NSEC3 is fine for DS if the next closer name falls in an opt-out span.
            EncloserProof proof = closestEncloserProof(qname);
            return proof != null && proof.optOut() ? Outcome.INSECURE : Outcome.FAILED;
        }
        EncloserProof proof = closestEncloserProof(qname); // wildcard NODATA (§8.7)
        if (proof == null) return Outcome.FAILED;
        ResourceRecord wildcard = nsec3Matching(Names.resolve("*", proof.encloser()));
        return wildcard != null && lacks(((RData.NSEC3) wildcard.data()).types(), qtype) ? Outcome.PROVEN : Outcome.FAILED;
    }

    /**
     * {@code child} is delegated but has no DS, so it is an insecure (unsigned) zone. The record
     * proving it must come from the parent side of the cut: NS set, but no SOA and no DS.
     */
    public Outcome insecureDelegation(String child) {
        if (!nsec.isEmpty()) {
            ResourceRecord match = nsecAt(child);
            if (match == null) return Outcome.FAILED;
            return isUnsignedCut(((RData.NSEC) match.data()).types()) ? Outcome.PROVEN : Outcome.FAILED;
        }
        if (nsec3.isEmpty()) return Outcome.FAILED;
        if (tooManyIterations()) return Outcome.INSECURE;
        ResourceRecord match = nsec3Matching(child);
        if (match != null) return isUnsignedCut(((RData.NSEC3) match.data()).types()) ? Outcome.PROVEN : Outcome.FAILED;
        EncloserProof proof = closestEncloserProof(child);
        return proof != null && proof.optOut() ? Outcome.INSECURE : Outcome.FAILED;
    }

    /** A wildcard answer is only valid if the name asked for does not exist itself (RFC 4035 §5.3.4). */
    public Outcome wildcardExpansion(String qname, String encloser) {
        if (!nsec.isEmpty()) return nsecCovering(qname) != null ? Outcome.PROVEN : Outcome.FAILED;
        if (nsec3.isEmpty()) return Outcome.FAILED;
        if (tooManyIterations()) return Outcome.INSECURE;
        return nsec3Covering(nextCloser(qname, encloser)) != null ? Outcome.PROVEN : Outcome.FAILED;
    }

    // ---- NSEC

    private ResourceRecord nsecAt(String name) {
        return nsec.stream().filter(rr -> Names.equal(rr.name(), name)).findFirst().orElse(null);
    }

    /** The NSEC whose span strictly contains {@code name}: owner < name < next, wrapping at the end. */
    private ResourceRecord nsecCovering(String name) {
        for (ResourceRecord rr : nsec) {
            String owner = rr.name();
            String next = ((RData.NSEC) rr.data()).next();
            boolean after = Canonical.compareNames(owner, name) < 0;
            boolean before = Canonical.compareNames(name, next) < 0;
            boolean last = Canonical.compareNames(next, owner) <= 0;
            boolean covers = last ? (after || before) : (after && before);
            if (!covers) continue;
            // An NSEC at a delegation point says nothing about names below the cut.
            Set<Integer> types = ((RData.NSEC) rr.data()).types();
            if (Names.isSubdomain(name, owner) && types.contains(RecordType.NS) && !types.contains(RecordType.SOA)) continue;
            return rr;
        }
        return null;
    }

    /** RFC 4035 §5.4: the longest ancestor of qname shared with the covering NSEC's owner or next name. */
    private String closestEncloser(String qname, ResourceRecord covering) {
        String a = commonAncestor(qname, covering.name());
        String b = commonAncestor(qname, ((RData.NSEC) covering.data()).next());
        return Names.labelCount(a) >= Names.labelCount(b) ? a : b;
    }

    private static String commonAncestor(String x, String y) {
        for (String n = Names.absolute(x); n != null; n = Names.parent(n)) {
            if (Names.isSubdomain(y, n)) return n;
        }
        return Names.ROOT;
    }

    // ---- NSEC3

    private record EncloserProof(String encloser, boolean optOut) {}

    /**
     * RFC 5155 §8.3: find the closest ancestor of {@code name} that provably exists, and check
     * the next closer name is covered (so it provably does not).
     */
    private EncloserProof closestEncloserProof(String name) {
        for (String candidate = Names.parent(name); candidate != null && Names.isSubdomain(candidate, zone);
             candidate = Names.parent(candidate)) {
            if (nsec3Matching(candidate) == null) continue;
            ResourceRecord covering = nsec3Covering(nextCloser(name, candidate));
            if (covering == null) return null;
            return new EncloserProof(candidate, ((RData.NSEC3) covering.data()).optOut());
        }
        return null;
    }

    /** The ancestor of {@code name} exactly one label longer than {@code encloser}. */
    private static String nextCloser(String name, String encloser) {
        String n = Names.absolute(name);
        while (Names.labelCount(n) > Names.labelCount(encloser) + 1) n = Names.parent(n);
        return n;
    }

    private ResourceRecord nsec3Matching(String name) {
        for (ResourceRecord rr : nsec3) {
            byte[] owner = ownerHash(rr);
            if (owner != null && Arrays.equals(owner, hash(name, (RData.NSEC3) rr.data()))) return rr;
        }
        return null;
    }

    private ResourceRecord nsec3Covering(String name) {
        for (ResourceRecord rr : nsec3) {
            RData.NSEC3 data = (RData.NSEC3) rr.data();
            byte[] owner = ownerHash(rr);
            if (owner == null) continue;
            byte[] h = hash(name, data);
            byte[] next = data.nextHash();
            boolean after = Arrays.compareUnsigned(owner, h) < 0;
            boolean before = Arrays.compareUnsigned(h, next) < 0;
            boolean last = Arrays.compareUnsigned(next, owner) <= 0;
            if (last ? (after || before) : (after && before)) return rr;
        }
        return null;
    }

    private static byte[] ownerHash(ResourceRecord rr) {
        String label = Names.absolute(rr.name());
        label = label.substring(0, label.indexOf('.'));
        try {
            return RData.Base32Hex.decode(label);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private boolean tooManyIterations() {
        return nsec3.stream().anyMatch(rr -> ((RData.NSEC3) rr.data()).iterations() > MAX_NSEC3_ITERATIONS);
    }

    private static byte[] hash(String name, RData.NSEC3 params) {
        return nsec3Hash(name, params.salt(), params.iterations());
    }

    /** The NSEC3 hash: SHA-1 over the canonical name and salt, repeated {@code iterations} more times. */
    public static byte[] nsec3Hash(String name, byte[] salt, int iterations) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(Canonical.name(name));
            sha1.update(salt);
            byte[] h = sha1.digest();
            for (int i = 0; i < iterations; i++) {
                sha1.update(h);
                sha1.update(salt);
                h = sha1.digest();
            }
            return h;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-1 is missing from this JDK", e);
        }
    }

    // ---- type bitmaps

    /** NODATA holds only if neither the type nor a CNAME is present (a CNAME would have answered). */
    private static boolean lacks(Set<Integer> types, int qtype) {
        return !types.contains(qtype) && !types.contains(RecordType.CNAME);
    }

    private static boolean isUnsignedCut(Set<Integer> types) {
        return types.contains(RecordType.NS) && !types.contains(RecordType.DS) && !types.contains(RecordType.SOA);
    }
}
