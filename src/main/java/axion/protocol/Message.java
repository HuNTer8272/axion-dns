package axion.protocol;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** An immutable DNS message. Use {@link #builder()} to make one and {@link #parse(byte[])} to read one. */
public record Message(Header header, List<Question> questions, List<ResourceRecord> answers,
                      List<ResourceRecord> authority, List<ResourceRecord> additional) {

    /** The UDP size limit for clients that do not send EDNS (RFC 1035 §4.2.1). */
    public static final int CLASSIC_UDP_LIMIT = 512;
    private static final int MAX_EDNS_UDP_LIMIT = 4096;

    public Message {
        Objects.requireNonNull(header, "header");
        questions = List.copyOf(questions);
        answers = List.copyOf(answers);
        authority = List.copyOf(authority);
        additional = List.copyOf(additional);
    }

    public static Message parse(byte[] wire) {
        return MessageCodec.decode(wire);
    }

    public byte[] encode() {
        return MessageCodec.encode(this);
    }

    public static Message query(int id, String name, int type, boolean recursionDesired) {
        return builder().id(id).recursionDesired(recursionDesired).question(new Question(name, type)).build();
    }

    public int id() {
        return header.id();
    }

    public int rcode() {
        return header.rcode();
    }

    /** The first question, or null if there is none. */
    public Question question() {
        return questions.isEmpty() ? null : questions.getFirst();
    }

    /** The EDNS(0) OPT pseudo-record, if the sender included one. */
    public Optional<ResourceRecord> opt() {
        return additional.stream().filter(rr -> rr.type() == RecordType.OPT).findFirst();
    }

    /** True if the sender set the EDNS DO bit, asking for DNSSEC records (RFC 3225). */
    public boolean dnssecOk() {
        return opt().map(o -> (o.ttl() & ResourceRecord.DO_BIT) != 0).orElse(false);
    }

    /** How large a UDP response the sender says it can take. */
    public int maxUdpPayload() {
        return opt().map(o -> Math.clamp(o.dnsClass(), CLASSIC_UDP_LIMIT, MAX_EDNS_UDP_LIMIT))
                .orElse(CLASSIC_UDP_LIMIT);
    }

    public static Builder builder() {
        return new Builder();
    }

    public Builder toBuilder() {
        return new Builder()
                .id(header.id())
                .response(header.response())
                .opcode(header.opcode())
                .authoritative(header.authoritative())
                .truncated(header.truncated())
                .recursionDesired(header.recursionDesired())
                .recursionAvailable(header.recursionAvailable())
                .authenticData(header.authenticData())
                .checkingDisabled(header.checkingDisabled())
                .rcode(header.rcode())
                .questions(questions)
                .answers(answers)
                .authority(authority)
                .additional(additional);
    }

    /** Renders the message the way {@code dig} does. */
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append(";; ->>HEADER<<- opcode: ").append(switch (header.opcode()) {
                    case Header.OPCODE_QUERY -> "QUERY";
                    case Header.OPCODE_NOTIFY -> "NOTIFY";
                    default -> Integer.toString(header.opcode());
                })
                .append(", status: ").append(Rcode.toString(rcode()))
                .append(", id: ").append(id()).append('\n');
        sb.append(";; flags:");
        if (header.response()) sb.append(" qr");
        if (header.authoritative()) sb.append(" aa");
        if (header.truncated()) sb.append(" tc");
        if (header.recursionDesired()) sb.append(" rd");
        if (header.recursionAvailable()) sb.append(" ra");
        if (header.authenticData()) sb.append(" ad");
        if (header.checkingDisabled()) sb.append(" cd");
        sb.append("; QUERY: ").append(questions.size())
                .append(", ANSWER: ").append(answers.size())
                .append(", AUTHORITY: ").append(authority.size())
                .append(", ADDITIONAL: ").append(additional.size()).append('\n');
        if (!questions.isEmpty()) {
            sb.append("\n;; QUESTION SECTION:\n");
            for (Question q : questions) {
                sb.append(';').append(q.name()).append("\t\t").append(DnsClass.toString(q.dnsClass()))
                        .append('\t').append(RecordType.toString(q.type())).append('\n');
            }
        }
        section(sb, "ANSWER", answers);
        section(sb, "AUTHORITY", authority);
        section(sb, "ADDITIONAL", additional);
        return sb.toString();
    }

    private static void section(StringBuilder sb, String title, List<ResourceRecord> records) {
        if (records.isEmpty()) return;
        sb.append("\n;; ").append(title).append(" SECTION:\n");
        for (ResourceRecord rr : records) sb.append(rr).append('\n');
    }

    public static final class Builder {
        private int id;
        private boolean response;
        private int opcode = Header.OPCODE_QUERY;
        private boolean authoritative;
        private boolean truncated;
        private boolean recursionDesired;
        private boolean recursionAvailable;
        private boolean authenticData;
        private boolean checkingDisabled;
        private int rcode = Rcode.NOERROR;
        private final List<Question> questions = new ArrayList<>();
        private final List<ResourceRecord> answers = new ArrayList<>();
        private final List<ResourceRecord> authority = new ArrayList<>();
        private final List<ResourceRecord> additional = new ArrayList<>();

        private Builder() {}

        public Builder id(int value) { this.id = value; return this; }
        public Builder response(boolean value) { this.response = value; return this; }
        public Builder opcode(int value) { this.opcode = value; return this; }
        public Builder authoritative(boolean value) { this.authoritative = value; return this; }
        public Builder truncated(boolean value) { this.truncated = value; return this; }
        public Builder recursionDesired(boolean value) { this.recursionDesired = value; return this; }
        public Builder recursionAvailable(boolean value) { this.recursionAvailable = value; return this; }
        public Builder authenticData(boolean value) { this.authenticData = value; return this; }
        public Builder checkingDisabled(boolean value) { this.checkingDisabled = value; return this; }
        public Builder rcode(int value) { this.rcode = value; return this; }

        public Builder question(Question q) { questions.clear(); questions.add(q); return this; }
        public Builder questions(Collection<Question> qs) { questions.clear(); questions.addAll(qs); return this; }
        public Builder answers(Collection<ResourceRecord> rrs) { answers.clear(); answers.addAll(rrs); return this; }
        public Builder authority(Collection<ResourceRecord> rrs) { authority.clear(); authority.addAll(rrs); return this; }
        public Builder additional(Collection<ResourceRecord> rrs) { additional.clear(); additional.addAll(rrs); return this; }
        public Builder addAdditional(ResourceRecord rr) { additional.add(rr); return this; }

        public Message build() {
            Header header = new Header(id, response, opcode, authoritative, truncated,
                    recursionDesired, recursionAvailable, authenticData, checkingDisabled, rcode);
            return new Message(header, questions, answers, authority, additional);
        }
    }
}
