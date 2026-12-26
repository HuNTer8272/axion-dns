package axion.protocol;

import java.util.Objects;

/** An entry in the question section. */
public record Question(String name, int type, int dnsClass) {

    public Question {
        name = Names.absolute(Objects.requireNonNull(name, "name"));
        if (type < 0 || type > 0xFFFF) throw new IllegalArgumentException("type out of range: " + type);
        if (dnsClass < 0 || dnsClass > 0xFFFF) throw new IllegalArgumentException("class out of range: " + dnsClass);
    }

    public Question(String name, int type) {
        this(name, type, DnsClass.IN);
    }

    @Override
    public String toString() {
        return name + " " + DnsClass.toString(dnsClass) + " " + RecordType.toString(type);
    }
}
