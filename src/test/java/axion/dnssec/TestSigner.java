package axion.dnssec;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import axion.protocol.Canonical;
import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.zone.Zone;

/**
 * A minimal zone signer for tests: one key (flags 257) signs every authoritative RRset, and an
 * NSEC chain links the names. Enough to build a small signed hierarchy without external tools.
 */
final class TestSigner {
    final String origin;
    final int algorithm;
    final RData.DNSKEY key;
    private final PrivateKey privateKey;

    TestSigner(String origin, int algorithm) throws GeneralSecurityException {
        this.origin = Names.absolute(origin);
        this.algorithm = algorithm;
        KeyPair pair;
        byte[] publicKey;
        if (algorithm == Crypto.ED25519) {
            pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            byte[] x509 = pair.getPublic().getEncoded();
            publicKey = Arrays.copyOfRange(x509, x509.length - 32, x509.length);
        } else if (algorithm == Crypto.ECDSAP256SHA256) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            pair = g.generateKeyPair();
            byte[] x509 = pair.getPublic().getEncoded(); // ends with 04 || x || y
            publicKey = Arrays.copyOfRange(x509, x509.length - 64, x509.length);
        } else {
            throw new IllegalArgumentException("test signer supports Ed25519 and P-256 only");
        }
        this.privateKey = pair.getPrivate();
        this.key = new RData.DNSKEY(RData.DNSKEY.ZONE | RData.DNSKEY.SEP, 3, algorithm, publicKey);
    }

    ResourceRecord dnskey() {
        return ResourceRecord.of(origin, 3600, key);
    }

    /** The DS record a parent publishes for this zone. */
    ResourceRecord ds() {
        return ResourceRecord.of(origin, 3600,
                new RData.DS(key.keyTag(), algorithm, Crypto.DIGEST_SHA256, Crypto.dsDigest(origin, key, Crypto.DIGEST_SHA256)));
    }

    /** Signs the zone's records (plus this zone's DNSKEY and any extra records, such as child DS). */
    Zone sign(Zone unsigned, ResourceRecord... extra) throws GeneralSecurityException {
        List<ResourceRecord> records = new ArrayList<>(unsigned.transferRecords());
        records.removeLast(); // transferRecords ends with the SOA again
        records.add(dnskey());
        records.addAll(List.of(extra));
        long minimum = ((RData.SOA) unsigned.soa().data()).minimum();

        Set<String> cuts = new TreeSet<>(Canonical.NAME_ORDER);
        for (ResourceRecord rr : records) {
            if (rr.type() == RecordType.NS && !Names.equal(rr.name(), origin)) cuts.add(rr.name());
        }

        // name -> type -> RRset, for authoritative data only (glue below a cut is left unsigned)
        Map<String, Map<Integer, List<ResourceRecord>>> nodes = new TreeMap<>(Canonical.NAME_ORDER);
        List<ResourceRecord> out = new ArrayList<>();
        for (ResourceRecord rr : records) {
            String cut = cutAbove(rr.name(), cuts);
            if (cut != null && !Names.equal(cut, rr.name())) { // glue
                out.add(rr);
                continue;
            }
            nodes.computeIfAbsent(rr.name(), n -> new LinkedHashMap<>())
                    .computeIfAbsent(rr.type(), t -> new ArrayList<>()).add(rr);
        }

        List<String> names = new ArrayList<>(nodes.keySet());
        for (int i = 0; i < names.size(); i++) {
            String name = names.get(i);
            Map<Integer, List<ResourceRecord>> node = nodes.get(name);
            boolean cut = cuts.contains(name);
            Set<Integer> types = new TreeSet<>(node.keySet());
            types.add(RecordType.NSEC);
            types.add(RecordType.RRSIG);
            String next = names.get((i + 1) % names.size());
            node.put(RecordType.NSEC, List.of(ResourceRecord.of(name, minimum, new RData.NSEC(next, types))));
            for (Map.Entry<Integer, List<ResourceRecord>> e : node.entrySet()) {
                out.addAll(e.getValue());
                boolean signed = !cut || e.getKey() == RecordType.DS || e.getKey() == RecordType.NSEC;
                if (signed) out.add(signature(e.getValue()));
            }
        }
        return new Zone(origin, out);
    }

    ResourceRecord signature(List<ResourceRecord> rrset) throws GeneralSecurityException {
        ResourceRecord first = rrset.getFirst();
        long now = System.currentTimeMillis() / 1000;
        RData.RRSIG unsignedSig = new RData.RRSIG(first.type(), algorithm, Crypto.labelsWithoutWildcard(first.name()),
                first.ttl(), now + 86_400, now - 3_600, key.keyTag(), origin, new byte[0]);
        Signature signer = Signature.getInstance(Crypto.signatureAlgorithm(algorithm));
        signer.initSign(privateKey);
        signer.update(Crypto.signedData(unsignedSig, rrset));
        byte[] sig = signer.sign();
        return ResourceRecord.of(first.name(), first.ttl(), new RData.RRSIG(first.type(), algorithm, unsignedSig.labels(),
                first.ttl(), unsignedSig.expiration(), unsignedSig.inception(), key.keyTag(), origin, sig));
    }

    private static String cutAbove(String name, Set<String> cuts) {
        for (String n = Names.absolute(name); ; n = Names.parent(n)) {
            if (cuts.contains(n)) return n;
            if (n.equals(Names.ROOT)) return null;
        }
    }
}
