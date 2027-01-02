package axion.resolver;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.LongAdder;

import axion.protocol.Message;
import axion.protocol.MessageFormatException;
import axion.protocol.Names;
import axion.protocol.Question;
import axion.protocol.Rcode;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;

/**
 * Real DNS over UDP, falling back to TCP when a response comes back truncated (RFC 7766).
 *
 * <p>Each UDP query uses a fresh socket, so it goes out from a random source port, and a reply
 * is accepted only if it comes from the server asked and matches the query's ID and question.
 * Together with random query IDs this is the RFC 5452 defence against cache poisoning.
 */
public final class NetworkTransport implements Transport {
    private final Duration timeout;
    private final LongAdder sent = new LongAdder();
    private final LongAdder failed = new LongAdder();
    private final LongAdder tcpRetries = new LongAdder();

    public NetworkTransport(Duration timeout) {
        this.timeout = timeout;
    }

    @Override
    public Message exchange(Message query, InetSocketAddress server) throws IOException {
        sent.increment();
        try {
            Message response = udp(query, server);
            if (!response.header().truncated()) return response;
            tcpRetries.increment();
            return tcp(query, server);
        } catch (IOException e) {
            failed.increment();
            throw e;
        }
    }

    /** Queries sent upstream through {@link #exchange}. */
    public long sentCount() {
        return sent.sum();
    }

    /** Upstream queries that timed out or failed. */
    public long failedCount() {
        return failed.sum();
    }

    /** Upstream answers that were truncated and asked again over TCP. */
    public long tcpRetryCount() {
        return tcpRetries.sum();
    }

    public Message udp(Message query, InetSocketAddress server) throws IOException {
        byte[] out = query.encode();
        long deadline = System.nanoTime() + timeout.toNanos();
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.send(new DatagramPacket(out, out.length, server));
            byte[] buf = new byte[65_535];
            while (true) {
                long remainingMillis = (deadline - System.nanoTime()) / 1_000_000;
                if (remainingMillis <= 0) throw new SocketTimeoutException("no reply from " + server);
                socket.setSoTimeout((int) remainingMillis);
                DatagramPacket packet = new DatagramPacket(buf, buf.length);
                socket.receive(packet);
                if (!packet.getSocketAddress().equals(server)) continue; // not from the server we asked
                Message response;
                try {
                    response = Message.parse(Arrays.copyOf(buf, packet.getLength()));
                } catch (MessageFormatException e) {
                    continue;
                }
                if (matches(query, response)) return response;
            }
        }
    }

    public Message tcp(Message query, InetSocketAddress server) throws IOException {
        int millis = (int) timeout.toMillis();
        try (Socket socket = new Socket()) {
            socket.connect(server, millis);
            socket.setSoTimeout(millis);
            return overStream(socket, query, server.toString());
        }
    }

    /**
     * A zone transfer (RFC 5936): one query over TCP, answered by a stream of messages that
     * starts and ends with the zone's SOA record.
     */
    public List<ResourceRecord> transfer(Message query, InetSocketAddress server) throws IOException {
        return transfer(query, server, Integer.MAX_VALUE);
    }

    /** A zone transfer that gives up past {@code maxRecords}, so a hostile primary cannot exhaust memory. */
    public List<ResourceRecord> transfer(Message query, InetSocketAddress server, int maxRecords) throws IOException {
        int millis = (int) timeout.toMillis();
        try (Socket socket = new Socket()) {
            socket.connect(server, millis);
            socket.setSoTimeout(millis);
            send(socket, query);
            DataInputStream input = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            List<ResourceRecord> records = new ArrayList<>();
            int soas = 0;
            while (soas < 2) {
                Message m = receive(input, server.toString());
                if (m.id() != query.id()) throw new IOException("transfer message with the wrong ID");
                if (m.rcode() != Rcode.NOERROR) throw new IOException("transfer refused: " + Rcode.toString(m.rcode()));
                if (m.answers().isEmpty()) throw new IOException("empty transfer message");
                for (ResourceRecord rr : m.answers()) {
                    if (records.size() >= maxRecords) throw new IOException("transfer larger than " + maxRecords + " records");
                    records.add(rr);
                    if (rr.type() == RecordType.SOA) soas++;
                }
            }
            return records;
        }
    }

    /** Sends one length-prefixed query over a connected stream and reads the matching response. */
    public static Message overStream(Socket socket, Message query, String server) throws IOException {
        send(socket, query);
        Message response = receive(new DataInputStream(new BufferedInputStream(socket.getInputStream())), server);
        if (!matches(query, response)) throw new IOException("response from " + server + " does not match the query");
        return response;
    }

    private static void send(Socket socket, Message query) throws IOException {
        byte[] out = query.encode();
        DataOutputStream output = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
        output.writeShort(out.length);
        output.write(out);
        output.flush();
    }

    private static Message receive(DataInputStream input, String server) throws IOException {
        int length = input.readUnsignedShort();
        byte[] data = input.readNBytes(length);
        if (data.length != length) throw new EOFException("connection closed mid-response");
        try {
            return Message.parse(data);
        } catch (MessageFormatException e) {
            throw new IOException("malformed response from " + server + ": " + e.getMessage(), e);
        }
    }

    public static boolean matches(Message query, Message response) {
        if (!response.header().response() || response.id() != query.id()) return false;
        Question asked = query.question();
        Question got = response.question();
        if (got == null) return response.rcode() != Rcode.NOERROR; // e.g. FORMERR with an empty question section
        return asked != null && Names.equal(asked.name(), got.name())
                && asked.type() == got.type() && asked.dnsClass() == got.dnsClass();
    }
}
