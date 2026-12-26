package axion;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;

import axion.protocol.Message;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.DnsCache;
import axion.resolver.ForwardingResolver;
import axion.resolver.NetworkTransport;
import axion.resolver.RecursiveResolver;
import axion.resolver.Resolver;
import axion.server.DnsServer;
import axion.server.QueryHandler;
import axion.server.RateLimiter;
import axion.server.Stats;
import axion.zone.Zone;
import axion.zone.ZoneParseException;
import axion.zone.ZoneParser;

/** Command line: {@code axion serve ...} runs the server, {@code axion query ...} is a small dig. */
public final class Main {
    static {
        if (System.getProperty("java.util.logging.SimpleFormatter.format") == null) {
            System.setProperty("java.util.logging.SimpleFormatter.format", "%1$tH:%1$tM:%1$tS.%1$tL %4$-7s %5$s%6$s%n");
        }
    }

    private static final int DEFAULT_PORT = 1053;

    private static final String USAGE = """
            Usage:
              axion [serve] [options]          run the server
              axion query NAME [TYPE] [@SERVER] [-p PORT] [--tcp] [--norec]

            Server options:
              --bind ADDRESS        address to listen on (default 127.0.0.1)
              --port PORT           port for UDP and TCP (default 1053)
              --zone FILE           serve a zone file authoritatively; repeatable
              --forward IP[:PORT]   forward to an upstream resolver instead of resolving from the root; repeatable
              --no-recursion        authoritative only: refuse names outside the zones
              --open-recursion      allow recursion for every client, not just private networks
              --rate-limit QPS      UDP queries per second per client, 0 for none (default 50)
              --cache-size N        maximum cached RRsets (default 10000)
              --quiet               do not log each query
            """;

    private Main() {}

    public static void main(String[] args) {
        try {
            List<String> list = Arrays.asList(args);
            if (!list.isEmpty() && list.getFirst().equals("query")) {
                query(list.subList(1, list.size()));
            } else if (!list.isEmpty() && list.getFirst().equals("serve")) {
                serve(list.subList(1, list.size()));
            } else {
                serve(list);
            }
        } catch (UsageException e) {
            System.err.println("axion: " + e.getMessage());
            System.err.print(USAGE);
            System.exit(2);
        } catch (ZoneParseException | IOException e) {
            System.err.println("axion: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void serve(List<String> args) throws IOException, ZoneParseException {
        InetAddress bind = InetAddress.getLoopbackAddress();
        int port = DEFAULT_PORT;
        List<Path> zoneFiles = new ArrayList<>();
        List<InetSocketAddress> forwarders = new ArrayList<>();
        boolean recursion = true;
        boolean openRecursion = false;
        double rateLimit = 50;
        int cacheSize = 10_000;

        for (Iterator<String> it = args.iterator(); it.hasNext(); ) {
            String arg = it.next();
            switch (arg) {
                case "--bind" -> bind = InetAddress.getByName(value(it, arg));
                case "--port" -> port = intValue(it, arg, 0, 65_535);
                case "--zone" -> zoneFiles.add(Path.of(value(it, arg)));
                case "--forward" -> forwarders.add(hostAndPort(value(it, arg)));
                case "--no-recursion" -> recursion = false;
                case "--open-recursion" -> openRecursion = true;
                case "--rate-limit" -> rateLimit = intValue(it, arg, 0, 1_000_000);
                case "--cache-size" -> cacheSize = intValue(it, arg, 1, 10_000_000);
                case "--quiet" -> Logger.getLogger("axion.server.QueryHandler").setLevel(Level.WARNING);
                case "-h", "--help" -> {
                    System.out.print(USAGE);
                    return;
                }
                default -> throw new UsageException("unknown option " + arg);
            }
        }

        List<Zone> zones = new ArrayList<>();
        for (Path file : zoneFiles) zones.add(ZoneParser.parse(file));

        DnsCache cache = new DnsCache(cacheSize);
        NetworkTransport transport = new NetworkTransport(Duration.ofSeconds(2));
        Resolver resolver = null;
        String mode = "off (authoritative only)";
        if (recursion && !forwarders.isEmpty()) {
            resolver = new ForwardingResolver(forwarders, transport, cache);
            mode = "forwarding to " + forwarders;
        } else if (recursion) {
            resolver = new RecursiveResolver(transport, cache);
            mode = "iterative, starting at the root servers";
        }
        Predicate<InetAddress> allowed = openRecursion ? a -> true : QueryHandler.PRIVATE_CLIENTS;
        if (resolver != null) mode += openRecursion ? " (open to everyone)" : " (private networks only)";

        Stats stats = new Stats();
        QueryHandler handler = new QueryHandler(zones, resolver, allowed, stats);
        RateLimiter limiter = new RateLimiter(rateLimit, rateLimit * 2);
        DnsServer server = new DnsServer(handler, limiter, stats);
        server.start(bind, port);

        System.out.printf("AxionDNS listening on %s:%d (UDP and TCP)%n", bind.getHostAddress(), server.port());
        for (Zone z : zones) System.out.printf("  zone %s (%d records)%n", z.origin(), z.recordCount());
        System.out.println("  recursion: " + mode);
        System.out.printf("  try: java -jar target/axion.jar query example.com @%s -p %d%n", bind.getHostAddress(), server.port());

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.close();
            System.out.println("\nAxionDNS stopped. " + stats.summary()
                    + String.format(" cache: %d entries, %d hits, %d misses", cache.size(), cache.hits(), cache.misses()));
        }));
    }

    private static void query(List<String> args) throws IOException {
        List<String> positional = new ArrayList<>();
        InetAddress server = InetAddress.getLoopbackAddress();
        int port = DEFAULT_PORT;
        boolean tcp = false;
        boolean recursionDesired = true;
        for (Iterator<String> it = args.iterator(); it.hasNext(); ) {
            String arg = it.next();
            if (arg.startsWith("@")) server = InetAddress.getByName(arg.substring(1));
            else if (arg.equals("-p")) port = intValue(it, arg, 1, 65_535);
            else if (arg.equals("--tcp")) tcp = true;
            else if (arg.equals("--norec")) recursionDesired = false;
            else if (arg.startsWith("-")) throw new UsageException("unknown option " + arg);
            else positional.add(arg);
        }
        if (positional.isEmpty() || positional.size() > 2) throw new UsageException("query needs a name and an optional type");
        int type;
        try {
            type = positional.size() == 2 ? RecordType.parse(positional.get(1)) : RecordType.A;
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }

        Message query = Message.query(new SecureRandom().nextInt(0x10000), positional.getFirst(), type, recursionDesired)
                .toBuilder().addAdditional(ResourceRecord.opt(1232)).build();
        NetworkTransport transport = new NetworkTransport(Duration.ofSeconds(5));
        InetSocketAddress address = new InetSocketAddress(server, port);
        long start = System.nanoTime();
        Message response = tcp ? transport.tcp(query, address) : transport.exchange(query, address);
        long millis = (System.nanoTime() - start) / 1_000_000;

        System.out.println(response);
        System.out.println(";; Query time: " + millis + " msec");
        System.out.println(";; SERVER: " + server.getHostAddress() + "#" + port + (tcp ? " (TCP)" : ""));
    }

    private static String value(Iterator<String> it, String option) {
        if (!it.hasNext()) throw new UsageException(option + " needs a value");
        return it.next();
    }

    private static int intValue(Iterator<String> it, String option, int min, int max) {
        String v = value(it, option);
        try {
            int n = Integer.parseInt(v);
            if (n >= min && n <= max) return n;
        } catch (NumberFormatException ignored) {
            // reported below
        }
        throw new UsageException(option + " must be a number from " + min + " to " + max);
    }

    private static InetSocketAddress hostAndPort(String text) throws IOException {
        int colon = text.lastIndexOf(':');
        if (colon > 0 && text.indexOf(':') == colon) { // exactly one colon: IPv4 or name with a port
            int port = Integer.parseInt(text.substring(colon + 1));
            return new InetSocketAddress(InetAddress.getByName(text.substring(0, colon)), port);
        }
        return new InetSocketAddress(InetAddress.getByName(text), 53);
    }

    private static final class UsageException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }
}
