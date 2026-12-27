package axion.dnssec;

import java.util.ArrayList;
import java.util.List;

import com.code_intelligence.jazzer.junit.FuzzTest;

import axion.protocol.Message;
import axion.protocol.MessageFormatException;
import axion.protocol.Names;
import axion.protocol.ResourceRecord;

/**
 * Fuzzes the NSEC and NSEC3 denial proofs. Their records come from whoever answered, so a
 * hostile server controls every name, hash, salt, iteration count and type bitmap. The checks
 * may conclude anything, but must never throw or hang (NSEC3 iterations are capped for this).
 */
class DenialFuzzTest {
    @FuzzTest(maxDuration = "2m")
    void proofsNeverCrash(byte[] data) {
        Message message;
        try {
            message = Message.parse(data);
        } catch (MessageFormatException e) {
            return;
        }
        List<ResourceRecord> records = new ArrayList<>(message.answers());
        records.addAll(message.authority());
        String qname = message.question() == null ? "www.example.test." : message.question().name();
        int qtype = message.question() == null ? 1 : message.question().type();
        String zone = Names.labelCount(qname) > 1 ? Names.parent(qname) : Names.ROOT;

        Denial denial = new Denial(records, zone);
        denial.nameError(qname);
        denial.noData(qname, qtype);
        denial.insecureDelegation(qname);
        denial.wildcardExpansion(qname, zone);
    }
}
