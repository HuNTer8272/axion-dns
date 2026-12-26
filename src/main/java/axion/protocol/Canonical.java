package axion.protocol;

import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/** DNSSEC canonical forms (RFC 4034 §6): the exact bytes that signatures and digests are computed over. */
public final class Canonical {
    private Canonical() {}

    /** Orders names the way NSEC chains are sorted: by label from the right, case-insensitively, as raw bytes. */
    public static final Comparator<String> NAME_ORDER = Canonical::compareNames;

    public static byte[] name(String name) {
        return MessageCodec.canonicalName(name);
    }

    public static byte[] rdata(RData data) {
        return MessageCodec.canonicalRData(data);
    }

    public static byte[] rrsigHeader(RData.RRSIG sig) {
        return MessageCodec.canonicalRrsigHeader(sig);
    }

    public static int compareNames(String a, String b) {
        List<byte[]> x = Names.toWireLabels(a);
        List<byte[]> y = Names.toWireLabels(b);
        int i = x.size() - 1;
        int j = y.size() - 1;
        while (i >= 0 && j >= 0) {
            int c = Arrays.compareUnsigned(lower(x.get(i)), lower(y.get(j)));
            if (c != 0) return c;
            i--;
            j--;
        }
        return Integer.compare(x.size(), y.size());
    }

    private static byte[] lower(byte[] label) {
        byte[] out = label.clone();
        for (int i = 0; i < out.length; i++) {
            if (out[i] >= 'A' && out[i] <= 'Z') out[i] += 32;
        }
        return out;
    }
}
