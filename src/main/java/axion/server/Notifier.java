package axion.server;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Logger;

import axion.protocol.Header;
import axion.protocol.Message;
import axion.protocol.MessageFormatException;
import axion.protocol.Question;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.zone.Zone;

/**
 * Tells secondary servers that a zone changed (RFC 1996), so they fetch it now instead of at
 * their next refresh. A NOTIFY is a small UDP message carrying the zone's new SOA; it is sent
 * again a few times if no answer comes back, then given up on, since the secondary still
 * catches up at its next refresh.
 */
public final class Notifier {
    private static final Logger LOG = Logger.getLogger(Notifier.class.getName());

    private final List<InetSocketAddress> targets;
    private final Duration timeout;
    private final int attempts;
    private final SecureRandom random = new SecureRandom();
    private final LongAdder sent = new LongAdder();
    private final LongAdder acknowledged = new LongAdder();
    private final LongAdder failed = new LongAdder();

    public Notifier(List<InetSocketAddress> targets) {
        this(targets, Duration.ofSeconds(2), 5);
    }

    Notifier(List<InetSocketAddress> targets, Duration timeout, int attempts) {
        this.targets = List.copyOf(targets);
        this.timeout = timeout;
        this.attempts = attempts;
    }

    /** Parses {@code HOST[:PORT]}; an IPv6 address goes in brackets, as in {@code [2001:db8::1]:53}. */
    public static InetSocketAddress parseTarget(String spec) {
        String host = spec;
        int port = 53;
        try {
            if (spec.startsWith("[")) {
                int close = spec.indexOf(']');
                if (close < 0) throw new IllegalArgumentException("unclosed [ in " + spec);
                host = spec.substring(1, close);
                if (spec.length() > close + 1) {
                    if (spec.charAt(close + 1) != ':') throw new IllegalArgumentException("bad address " + spec);
                    port = Integer.parseInt(spec.substring(close + 2));
                }
            } else if (spec.indexOf(':') >= 0 && spec.indexOf(':') == spec.lastIndexOf(':')) {
                host = spec.substring(0, spec.indexOf(':'));
                port = Integer.parseInt(spec.substring(spec.indexOf(':') + 1));
            }
            if (port < 1 || port > 65535) throw new NumberFormatException();
            return new InetSocketAddress(InetAddress.getByName(host), port);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("bad port in " + spec);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("unknown host " + host);
        }
    }

    /** Sends a NOTIFY for {@code zone} to every target, in the background. */
    public void notify(Zone zone) {
        for (InetSocketAddress target : targets) {
            Thread.ofVirtual().name("notify").start(() -> send(zone, target));
        }
    }

    /** Sends one NOTIFY and waits for its answer. Returns true if the target acknowledged it. */
    boolean send(Zone zone, InetSocketAddress target) {
        int id = random.nextInt(0x10000);
        Message notify = Message.builder().id(id).opcode(Header.OPCODE_NOTIFY).authoritative(true)
                .question(new Question(zone.origin(), RecordType.SOA))
                .answers(List.of(zone.soa())).build();
        byte[] wire = notify.encode();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout((int) timeout.toMillis());
            byte[] buffer = new byte[4096];
            for (int attempt = 1; attempt <= attempts; attempt++) {
                socket.send(new DatagramPacket(wire, wire.length, target));
                sent.increment();
                long deadline = System.nanoTime() + timeout.toNanos();
                while (true) {
                    long left = (deadline - System.nanoTime()) / 1_000_000;
                    if (left <= 0) break;
                    socket.setSoTimeout((int) left);
                    DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                    try {
                        socket.receive(packet);
                    } catch (SocketTimeoutException e) {
                        break;
                    }
                    if (!packet.getAddress().equals(target.getAddress())) continue;
                    Message reply;
                    try {
                        reply = Message.parse(java.util.Arrays.copyOf(packet.getData(), packet.getLength()));
                    } catch (MessageFormatException e) {
                        continue;
                    }
                    if (!reply.header().response() || reply.id() != id || reply.header().opcode() != Header.OPCODE_NOTIFY) continue;
                    if (reply.rcode() == Rcode.NOERROR) {
                        acknowledged.increment();
                        LOG.fine("NOTIFY for " + zone.origin() + " acknowledged by " + target);
                        return true;
                    }
                    failed.increment();
                    LOG.warning("NOTIFY for " + zone.origin() + " to " + target + " answered "
                            + Rcode.toString(reply.rcode()));
                    return false;
                }
            }
        } catch (IOException e) {
            failed.increment();
            LOG.warning("NOTIFY for " + zone.origin() + " to " + target + " failed: " + e.getMessage());
            return false;
        }
        failed.increment();
        LOG.warning("NOTIFY for " + zone.origin() + " to " + target + ": no answer after " + attempts + " tries");
        return false;
    }

    public int targets() {
        return targets.size();
    }

    public long sent() {
        return sent.sum();
    }

    public long acknowledged() {
        return acknowledged.sum();
    }

    public long failed() {
        return failed.sum();
    }
}
