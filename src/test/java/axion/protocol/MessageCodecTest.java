package axion.protocol;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

class MessageCodecTest {

    private static Message.Builder response() {
        return Message.builder().id(0xBEEF).response(true).authoritative(true).recursionDesired(true)
                .question(new Question("example.test.", RecordType.ANY));
    }

    @Test
    void everyRecordTypeSurvivesARoundTrip() {
        Message original = response().answers(List.of(
                ResourceRecord.of("example.test.", 300, RData.A.parse("192.0.2.1")),
                ResourceRecord.of("example.test.", 300, RData.AAAA.parse("2001:db8::1")),
                ResourceRecord.of("example.test.", 3600, new RData.NS("ns1.example.test.")),
                ResourceRecord.of("www.example.test.", 60, new RData.CNAME("example.test.")),
                ResourceRecord.of("example.test.", 300, new RData.MX(10, "mail.example.test.")),
                ResourceRecord.of("example.test.", 300, new RData.TXT(List.of("v=spf1 -all", "", "\u00ff bytes"))),
                ResourceRecord.of("example.test.", 300, new RData.SOA("ns1.example.test.", "hostmaster.example.test.",
                        2026122701L, 7200, 900, 1209600, 300)),
                ResourceRecord.of("1.2.0.192.in-addr.arpa.", 300, new RData.PTR("example.test.")),
                new ResourceRecord("example.test.", 99, DnsClass.IN, 300, new RData.Unknown(new byte[] {1, 2, 3}))))
                .addAdditional(ResourceRecord.opt(1232))
                .build();

        Message decoded = Message.parse(original.encode());

        assertEquals(original, decoded);
        assertEquals(1232, decoded.maxUdpPayload());
    }

    @Test
    void dnssecRecordsSurviveARoundTrip() {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) key[i] = (byte) (i * 7);
        Message original = response().answers(List.of(
                ResourceRecord.of("example.test.", 3600, new RData.DNSKEY(257, 3, 15, key)),
                ResourceRecord.of("example.test.", 3600, new RData.DS(12345, 13, 2, new byte[32])),
                ResourceRecord.of("example.test.", 3600, new RData.RRSIG(RecordType.A, 13, 2, 3600,
                        1_800_000_000L, 1_700_000_000L, 12345, "example.test.", new byte[64])),
                ResourceRecord.of("example.test.", 300, new RData.NSEC("www.example.test.",
                        java.util.Set.of(RecordType.A, RecordType.NS, RecordType.SOA, RecordType.RRSIG, RecordType.NSEC,
                                RecordType.DNSKEY, 1234))),
                ResourceRecord.of("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.test.", 300, new RData.NSEC3(1, 1, 12,
                        new byte[] {(byte) 0xaa, (byte) 0xbb}, new byte[20], java.util.Set.of(RecordType.A, RecordType.RRSIG)))))
                .addAdditional(ResourceRecord.opt(1232, true))
                .authenticData(true).checkingDisabled(true)
                .build();

        Message decoded = Message.parse(original.encode());

        assertEquals(original, decoded);
        assertTrue(decoded.dnssecOk());
        assertTrue(decoded.header().authenticData());
        assertTrue(decoded.header().checkingDisabled());
    }

    @Test
    void rrsigSignerAndNsecNextAreNeverCompressed() {
        // RFC 4034 §6.2 / RFC 3597: these names must stay uncompressed so signatures can be checked.
        Message m = response().answers(List.of(
                ResourceRecord.of("example.test.", 300, new RData.NSEC("example.test.", java.util.Set.of(RecordType.A))),
                ResourceRecord.of("example.test.", 300, new RData.RRSIG(RecordType.A, 13, 2, 300,
                        1_800_000_000L, 1_700_000_000L, 1, "example.test.", new byte[] {1})))).build();
        byte[] wire = m.encode();
        String text = new String(wire, java.nio.charset.StandardCharsets.ISO_8859_1);
        int full = 0;
        for (int i = text.indexOf("\u0007example"); i >= 0; i = text.indexOf("\u0007example", i + 1)) full++;
        assertEquals(3, full, "question name, then NSEC next and RRSIG signer written out in full");
    }

    @Test
    void repeatedNamesAreCompressedToPointers() {
        Message m = Message.builder().id(1).response(true)
                .question(new Question("www.example.test.", RecordType.A))
                .answers(List.of(ResourceRecord.of("www.example.test.", 60, RData.A.parse("192.0.2.1"))))
                .build();
        // 12 header + 22 question (18-byte name + type + class) + 16 answer (2-byte pointer + 10 fixed + 4 data)
        assertEquals(50, m.encode().length);
    }

    @Test
    void questionCaseIsPreserved() {
        Message m = Message.query(7, "WwW.ExAmPlE.TeSt.", RecordType.A, true);
        assertEquals("WwW.ExAmPlE.TeSt.", Message.parse(m.encode()).question().name());
    }

    @Test
    void headerFlagsRoundTrip() {
        Message m = Message.builder().id(0xFFFF).response(true).opcode(0).authoritative(true).truncated(true)
                .recursionDesired(true).recursionAvailable(true).rcode(Rcode.NXDOMAIN).build();
        assertEquals(m.header(), Message.parse(m.encode()).header());
    }

    @Test
    void compressionPointerLoopIsRejected() {
        byte[] wire = new byte[14];
        wire[5] = 1;                    // one question
        wire[12] = (byte) 0xC0;         // a pointer at offset 12 ...
        wire[13] = 12;                  // ... back to offset 12
        assertThrows(MessageFormatException.class, () -> Message.parse(wire));
    }

    @Test
    void forwardPointerIsRejected() {
        byte[] wire = new byte[18];
        wire[5] = 1;
        wire[12] = (byte) 0xC0;
        wire[13] = 14;
        assertThrows(MessageFormatException.class, () -> Message.parse(wire));
    }

    @Test
    void labelLoopThroughBackwardPointerHitsTheLengthLimit() {
        // offset 12: label "a", then a pointer back to 12: each pass adds a label until the name is too long.
        byte[] wire = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', (byte) 0xC0, 12, 0, 1, 0, 1};
        assertThrows(MessageFormatException.class, () -> Message.parse(wire));
    }

    @Test
    void truncatedMessagesAreRejected() {
        byte[] wire = Message.query(1, "example.test.", RecordType.A, true).encode();
        for (int len = 0; len < wire.length; len++) {
            byte[] cut = Arrays.copyOf(wire, len);
            assertThrows(MessageFormatException.class, () -> Message.parse(cut), "length " + len);
        }
    }

    @Test
    void wrongAddressLengthIsRejected() {
        Message m = response().answers(List.of(
                new ResourceRecord("example.test.", RecordType.A, DnsClass.IN, 60, new RData.Unknown(new byte[5]))))
                .build();
        assertThrows(MessageFormatException.class, () -> Message.parse(m.encode()));
    }

    @Test
    void oversizedLabelsCannotBeEncoded() {
        String name = "a".repeat(64) + ".test.";
        assertThrows(IllegalArgumentException.class, () -> Message.query(1, name, RecordType.A, true).encode());
    }

    @Test
    void escapedBytesInLabelsRoundTrip() {
        Message m = Message.query(1, "a\\.b\\000c.test.", RecordType.A, true);
        byte[] wire = m.encode();
        assertArrayEquals(new byte[] {5, 'a', '.', 'b', 0, 'c'}, Arrays.copyOfRange(wire, 12, 18));
        assertEquals("a\\.b\\000c.test.", Message.parse(wire).question().name());
    }

    @Test
    void ttlWithTopBitSetIsReadAsZero() {
        byte[] wire = response().answers(List.of(ResourceRecord.of("example.test.", 0x80000000L, RData.A.parse("192.0.2.1"))))
                .build().encode();
        assertEquals(0, Message.parse(wire).answers().getFirst().ttl());
    }

    @Test
    void namesCompareWithoutCase() {
        assertTrue(Names.isSubdomain("WWW.Example.TEST", "example.test."));
        assertTrue(Names.isSubdomain("anything.", "."));
        assertEquals("example.test.", Names.parent("www.example.test."));
        assertEquals(".", Names.parent("test."));
        assertEquals(null, Names.parent("."));
    }
}
