package axion.dnssec;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

import axion.protocol.Canonical;
import axion.protocol.Names;
import axion.protocol.RData;
import axion.protocol.ResourceRecord;

/**
 * DNSSEC signature checks and DS digests, using only the JDK's own crypto providers.
 * Supported: RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and P-384, and Ed25519 (RFC 8624).
 */
public final class Crypto {
    public static final int RSASHA1 = 5;
    public static final int RSASHA1_NSEC3 = 7;
    public static final int RSASHA256 = 8;
    public static final int RSASHA512 = 10;
    public static final int ECDSAP256SHA256 = 13;
    public static final int ECDSAP384SHA384 = 14;
    public static final int ED25519 = 15;

    public static final int DIGEST_SHA1 = 1;
    public static final int DIGEST_SHA256 = 2;
    public static final int DIGEST_SHA384 = 4;

    private Crypto() {}

    public static boolean supportsAlgorithm(int algorithm) {
        return switch (algorithm) {
            case RSASHA1, RSASHA1_NSEC3, RSASHA256, RSASHA512, ECDSAP256SHA256, ECDSAP384SHA384, ED25519 -> true;
            default -> false;
        };
    }

    public static boolean supportsDigest(int digestType) {
        return digestType == DIGEST_SHA1 || digestType == DIGEST_SHA256 || digestType == DIGEST_SHA384;
    }

    /** True if the DS record is a digest of this key at this owner name (RFC 4034 §5.1.4). */
    public static boolean dsMatches(String owner, RData.DNSKEY key, RData.DS ds) {
        if (ds.keyTag() != key.keyTag() || ds.algorithm() != key.algorithm() || !supportsDigest(ds.digestType())) {
            return false;
        }
        return MessageDigest.isEqual(dsDigest(owner, key, ds.digestType()), ds.digest());
    }

    public static byte[] dsDigest(String owner, RData.DNSKEY key, int digestType) {
        MessageDigest md = digest(switch (digestType) {
            case DIGEST_SHA1 -> "SHA-1";
            case DIGEST_SHA256 -> "SHA-256";
            case DIGEST_SHA384 -> "SHA-384";
            default -> throw new IllegalArgumentException("unsupported DS digest type " + digestType);
        });
        md.update(Canonical.name(owner));
        md.update(Canonical.rdata(key));
        return md.digest();
    }

    /**
     * The bytes an RRSIG signs (RFC 4034 §3.1.8.1): its own fields without the signature, then
     * every record of the RRset in canonical form and canonical order, with the original TTL.
     */
    public static byte[] signedData(RData.RRSIG sig, List<ResourceRecord> rrset) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(Canonical.rrsigHeader(sig));
        String owner = rrset.getFirst().name();
        int ownerLabels = labelsWithoutWildcard(owner);
        if (sig.labels() < ownerLabels) {
            // A wildcard expansion: the signature was made over "*.<closest encloser>".
            String encloser = owner;
            for (int i = 0; i < ownerLabels - sig.labels(); i++) encloser = Names.parent(encloser);
            owner = Names.resolve("*", encloser);
        }
        byte[] name = Canonical.name(owner);
        List<byte[]> rdatas = rrset.stream()
                .map(rr -> Canonical.rdata(rr.data()))
                .sorted(Arrays::compareUnsigned)
                .toList();
        byte[] previous = null;
        for (byte[] rdata : rdatas) {
            if (previous != null && Arrays.equals(previous, rdata)) continue; // duplicates count once
            previous = rdata;
            ResourceRecord first = rrset.getFirst();
            out.writeBytes(name);
            out.write(first.type() >>> 8);
            out.write(first.type());
            out.write(first.dnsClass() >>> 8);
            out.write(first.dnsClass());
            long ttl = sig.originalTtl();
            out.write((int) (ttl >>> 24));
            out.write((int) (ttl >>> 16));
            out.write((int) (ttl >>> 8));
            out.write((int) ttl);
            out.write(rdata.length >>> 8);
            out.write(rdata.length);
            out.writeBytes(rdata);
        }
        return out.toByteArray();
    }

    /** Checks one signature with one key. Never throws: malformed keys or signatures just fail. */
    public static boolean verify(RData.DNSKEY key, RData.RRSIG sig, List<ResourceRecord> rrset) {
        try {
            return verify(key, sig, signedData(sig, rrset));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** As above, with the signed data already built by {@link #signedData}. */
    public static boolean verify(RData.DNSKEY key, RData.RRSIG sig, byte[] signedData) {
        try {
            Signature verifier = Signature.getInstance(signatureAlgorithm(sig.algorithm()));
            verifier.initVerify(publicKey(key));
            verifier.update(signedData);
            return verifier.verify(sig.signature());
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    static String signatureAlgorithm(int algorithm) {
        return switch (algorithm) {
            case RSASHA1, RSASHA1_NSEC3 -> "SHA1withRSA";
            case RSASHA256 -> "SHA256withRSA";
            case RSASHA512 -> "SHA512withRSA";
            // DNSSEC sends ECDSA signatures as raw r||s (RFC 6605), which is the P1363 format.
            case ECDSAP256SHA256 -> "SHA256withECDSAinP1363Format";
            case ECDSAP384SHA384 -> "SHA384withECDSAinP1363Format";
            case ED25519 -> "Ed25519";
            default -> throw new IllegalArgumentException("unsupported algorithm " + algorithm);
        };
    }

    /** Converts DNSKEY wire data into a JDK public key. */
    public static PublicKey publicKey(RData.DNSKEY key) throws GeneralSecurityException {
        byte[] data = key.publicKey();
        return switch (key.algorithm()) {
            case RSASHA1, RSASHA1_NSEC3, RSASHA256, RSASHA512 -> {
                // RFC 3110 §2: exponent length (1 byte, or 0 then 2 bytes), exponent, modulus.
                int offset = 1;
                int expLength = data[0] & 0xFF;
                if (expLength == 0) {
                    expLength = ((data[1] & 0xFF) << 8) | (data[2] & 0xFF);
                    offset = 3;
                }
                BigInteger exponent = new BigInteger(1, Arrays.copyOfRange(data, offset, offset + expLength));
                BigInteger modulus = new BigInteger(1, Arrays.copyOfRange(data, offset + expLength, data.length));
                yield KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, exponent));
            }
            case ECDSAP256SHA256, ECDSAP384SHA384 -> {
                // RFC 6605 §4: the point as x || y.
                int half = data.length / 2;
                ECPoint point = new ECPoint(new BigInteger(1, Arrays.copyOfRange(data, 0, half)),
                        new BigInteger(1, Arrays.copyOfRange(data, half, data.length)));
                AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
                params.init(new ECGenParameterSpec(key.algorithm() == ECDSAP256SHA256 ? "secp256r1" : "secp384r1"));
                ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
                yield KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, spec));
            }
            case ED25519 -> {
                // RFC 8080: the 32-byte RFC 8032 encoding: y little-endian, top bit is x's parity.
                byte[] reversed = new byte[data.length];
                for (int i = 0; i < data.length; i++) reversed[i] = data[data.length - 1 - i];
                boolean xOdd = (reversed[0] & 0x80) != 0;
                reversed[0] &= 0x7F;
                EdECPoint point = new EdECPoint(xOdd, new BigInteger(1, reversed));
                yield KeyFactory.getInstance("Ed25519").generatePublic(new EdECPublicKeySpec(NamedParameterSpec.ED25519, point));
            }
            default -> throw new GeneralSecurityException("unsupported algorithm " + key.algorithm());
        };
    }

    /** Orders an RRset canonically, which signers need too. */
    public static final Comparator<ResourceRecord> RDATA_ORDER =
            (a, b) -> Arrays.compareUnsigned(Canonical.rdata(a.data()), Canonical.rdata(b.data()));

    static int labelsWithoutWildcard(String name) {
        int labels = Names.labelCount(name);
        return Names.absolute(name).startsWith("*.") ? labels - 1 : labels;
    }

    private static MessageDigest digest(String name) {
        try {
            return MessageDigest.getInstance(name);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(name + " is missing from this JDK", e);
        }
    }
}
