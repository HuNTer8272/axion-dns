package axion;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import axion.bench.LoadGenerator;
import axion.dnssec.ValidatingResolver;
import axion.filter.BlockingFilter;
import axion.protocol.Message;
import axion.protocol.Names;
import axion.protocol.Question;
import axion.protocol.RecordType;
import axion.protocol.ResourceRecord;
import axion.resolver.CoalescingResolver;
import axion.resolver.DnsCache;
import axion.resolver.ForwardingResolver;
import axion.resolver.HttpsTransport;
import axion.resolver.Ipv6;
import axion.resolver.NetworkTransport;
import axion.resolver.RecursiveResolver;
import axion.resolver.Resolver;
import axion.resolver.TlsTransport;
import axion.resolver.Upstream;
import axion.server.DnsServer;
import axion.server.Notifier;
import axion.server.QueryHandler;
import axion.server.RateLimiter;
import axion.server.SecondaryZones;
import axion.server.Stats;
import axion.server.ZoneReloader;
import axion.web.AdminServer;
import axion.web.Metrics;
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
    private static final Duration UPSTREAM_TIMEOUT = Duration.ofSeconds(2);
    private static final int DEFAULT_HTTP_PORT = 8053;
    static final String VERSION = loadVersion();

    private static final String USAGE = """
            Usage:
              axion [serve] [options]          run the server
              axion query NAME [TYPE] [@SERVER] [options]
              axion bench [NAME[/TYPE] ...] [@SERVER] [options]   load-test a server over UDP
              axion --version

            Server options:
              --bind ADDRESS        address to listen on (default 127.0.0.1)
              --port PORT           port for UDP and TCP (default 1053)
              --zone FILE           serve a zone file authoritatively; repeatable
              --forward UPSTREAM    forward instead of resolving from the root; repeatable. One of
                                      IP[:PORT]                plain DNS
                                      tls://HOST[:PORT]        DNS over TLS
                                      https://HOST/dns-query   DNS over HTTPS
              --no-recursion        authoritative only: refuse names outside the zones
              --open-recursion      allow recursion for every client, not just private networks
              --no-dnssec           do not validate DNSSEC signatures when resolving
              --ipv6 auto|on|off    use IPv6 to reach nameservers (default auto: if there is a route)
              --tls-port PORT       also serve DNS over TLS on this port (usually 853)
              --https-port PORT     also serve DNS over HTTPS on this port (usually 443)
              --tls-keystore FILE   PKCS#12 keystore with the certificate for TLS and HTTPS
              --tls-password PASS   its password (or set AXION_TLS_PASSWORD)
              --transfer-acl WHO    who may AXFR a zone: loopback, private, any, or IP addresses,
                                      comma-separated (default loopback; --notify targets are added)
              --secondary ZONE@HOST[:PORT]
                                    serve a copy of ZONE, transferred from the primary HOST and kept
                                      fresh by its SOA timers and NOTIFY; repeatable
              --notify HOST[:PORT]  send NOTIFY to this secondary when a zone file's serial goes up;
                                      repeatable
              --blocklist FILE|URL  block the names in a hosts file, domain list or Adblock-style
                                      list (recursive answers only); repeatable
              --allowlist FILE|URL  never block the names in this list; repeatable
              --allow NAME          never block NAME or anything under it; repeatable
              --block-mode MODE     null (0.0.0.0 and ::, the default) or nxdomain
              --blocklist-refresh HOURS
                                    download blocklist URLs again this often, 0 to never (default 24)
              --rate-limit QPS      UDP queries per second per client, 0 for none (default 50)
              --cache-size N        maximum cached RRsets (default 10000)
              --quiet               do not log each query
              --http-port PORT      dashboard, /metrics and /healthz (default 8053)
              --http-bind ADDRESS   address for them (default 127.0.0.1; the query log shows client IPs)
              --no-http             no dashboard or metrics endpoint
              --reload-interval SEC check zone files for changes this often, 0 to never (default 2)

            Query options:
              -p PORT               server port (default 1053, or 853 with --tls)
              --tcp                 use TCP
              --tls                 use DNS over TLS
              --https URL           use DNS over HTTPS, e.g. https://127.0.0.1:8443/dns-query
              --ca FILE             trust this certificate (PEM or DER) for --tls and --https
              --dnssec              set the DO bit to see RRSIG and NSEC records
              --cd                  set CD: ask the server not to validate
              --norec               do not ask for recursion
              Type AXFR transfers a whole zone over TCP.

            Bench options:
              -p PORT               server port (default 1053)
              --names FILE          read NAME [TYPE] lines from a file (like dnsperf's data file)
              -c, --concurrency N   clients, each keeping one query in flight (default 32)
              -d, --duration SEC    measured run time (default 10)
              --warmup SEC          unmeasured run time first, to fill caches and JIT (default 2)
              --timeout MS          count a query as lost after this long (default 1000)
              --norec               do not ask for recursion
              Run the server with --quiet --rate-limit 0, or logging and rate limiting are measured too.
            """;

    private Main() {}

    /** The project version, filled into axion/version.properties by Maven at build time. */
    private static String loadVersion() {
        try (InputStream in = Main.class.getResourceAsStream("/axion/version.properties")) {
            if (in == null) return "dev";
            java.util.Properties p = new java.util.Properties();
            p.load(in);
            String v = p.getProperty("version", "dev");
            return v.startsWith("${") ? "dev" : v;
        } catch (IOException e) {
            return "dev";
        }
    }

    public static void main(String[] args) {
        try {
            List<String> list = Arrays.asList(args);
            if (!list.isEmpty() && (list.getFirst().equals("--version") || list.getFirst().equals("version"))) {
                System.out.println("AxionDNS " + VERSION);
            } else if (!list.isEmpty() && list.getFirst().equals("query")) {
                query(list.subList(1, list.size()));
            } else if (!list.isEmpty() && list.getFirst().equals("bench")) {
                bench(list.subList(1, list.size()));
            } else if (!list.isEmpty() && list.getFirst().equals("serve")) {
                serve(list.subList(1, list.size()));
            } else {
                serve(list);
            }
        } catch (UsageException e) {
            System.err.println("axion: " + e.getMessage());
            System.err.print(USAGE);
            System.exit(2);
        } catch (NoSuchFileException e) {
            System.err.println("axion: no such file: " + e.getFile());
            System.exit(1);
        } catch (ZoneParseException | IOException | GeneralSecurityException e) {
            System.err.println("axion: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void serve(List<String> args) throws IOException, ZoneParseException, GeneralSecurityException {
        InetAddress bind = InetAddress.getLoopbackAddress();
        int port = DEFAULT_PORT;
        List<Path> zoneFiles = new ArrayList<>();
        List<String> forwarders = new ArrayList<>();
        boolean recursion = true;
        boolean openRecursion = false;
        boolean dnssec = true;
        String ipv6Mode = "auto";
        int tlsPort = -1;
        int httpsPort = -1;
        Path keystore = null;
        String keystorePassword = System.getenv("AXION_TLS_PASSWORD");
        String transferAcl = "loopback";
        List<SecondaryZones.Config> secondaries = new ArrayList<>();
        List<InetSocketAddress> notifyTargets = new ArrayList<>();
        List<String> blocklists = new ArrayList<>();
        List<String> allowlists = new ArrayList<>();
        List<String> allowNames = new ArrayList<>();
        BlockingFilter.Mode blockMode = BlockingFilter.Mode.NULL;
        int blocklistRefreshHours = 24;
        double rateLimit = 50;
        int cacheSize = 10_000;
        InetAddress httpBind = InetAddress.getLoopbackAddress();
        int httpPort = DEFAULT_HTTP_PORT;
        int reloadSeconds = 2;

        for (Iterator<String> it = args.iterator(); it.hasNext(); ) {
            String arg = it.next();
            switch (arg) {
                case "--bind" -> bind = InetAddress.getByName(value(it, arg));
                case "--port" -> port = intValue(it, arg, 0, 65_535);
                case "--zone" -> zoneFiles.add(Path.of(value(it, arg)));
                case "--forward" -> forwarders.add(value(it, arg));
                case "--no-recursion" -> recursion = false;
                case "--open-recursion" -> openRecursion = true;
                case "--no-dnssec" -> dnssec = false;
                case "--ipv6" -> ipv6Mode = oneOf(value(it, arg), arg, "auto", "on", "off");
                case "--tls-port" -> tlsPort = intValue(it, arg, 0, 65_535);
                case "--https-port" -> httpsPort = intValue(it, arg, 0, 65_535);
                case "--tls-keystore" -> keystore = Path.of(value(it, arg));
                case "--tls-password" -> keystorePassword = value(it, arg);
                case "--transfer-acl" -> transferAcl = value(it, arg);
                case "--secondary" -> secondaries.add(parsed(() -> SecondaryZones.Config.parse(value(it, arg))));
                case "--notify" -> notifyTargets.add(parsed(() -> Notifier.parseTarget(value(it, arg))));
                case "--blocklist" -> blocklists.add(value(it, arg));
                case "--allowlist" -> allowlists.add(value(it, arg));
                case "--allow" -> allowNames.add(value(it, arg));
                case "--block-mode" -> blockMode = BlockingFilter.Mode.valueOf(
                        oneOf(value(it, arg), arg, "null", "nxdomain").toUpperCase(java.util.Locale.ROOT));
                case "--blocklist-refresh" -> blocklistRefreshHours = intValue(it, arg, 0, 24 * 365);
                case "--rate-limit" -> rateLimit = intValue(it, arg, 0, 1_000_000);
                case "--cache-size" -> cacheSize = intValue(it, arg, 1, 10_000_000);
                case "--quiet" -> Logger.getLogger("axion.server.QueryHandler").setLevel(Level.WARNING);
                case "--http-port" -> httpPort = intValue(it, arg, 0, 65_535);
                case "--http-bind" -> httpBind = InetAddress.getByName(value(it, arg));
                case "--no-http" -> httpPort = -1;
                case "--reload-interval" -> reloadSeconds = intValue(it, arg, 0, 86_400);
                case "-h", "--help" -> {
                    System.out.print(USAGE);
                    return;
                }
                default -> throw new UsageException("unknown option " + arg);
            }
        }
        if ((tlsPort >= 0 || httpsPort >= 0) && keystore == null) {
            throw new UsageException("--tls-port and --https-port need --tls-keystore");
        }

        List<Zone> zones = new ArrayList<>();
        for (Path file : zoneFiles) zones.add(ZoneParser.parse(file));
        for (SecondaryZones.Config c : secondaries) {
            for (Zone z : zones) {
                if (Names.equal(z.origin(), c.origin())) {
                    throw new UsageException("zone " + c.origin() + " is given both as --zone and as --secondary");
                }
            }
        }
        if (!allowNames.isEmpty() && blocklists.isEmpty()) throw new UsageException("--allow needs --blocklist");
        if (!allowlists.isEmpty() && blocklists.isEmpty()) throw new UsageException("--allowlist needs --blocklist");

        DnsCache cache = new DnsCache(cacheSize);
        NetworkTransport transport = new NetworkTransport(UPSTREAM_TIMEOUT);
        boolean ipv6 = switch (ipv6Mode) {
            case "on" -> true;
            case "off" -> false;
            default -> Ipv6.available();
        };
        Resolver resolver = null;
        ValidatingResolver validating = null;
        String mode = "off (authoritative only)";
        if (recursion && !forwarders.isEmpty()) {
            List<Upstream> upstreams = new ArrayList<>();
            for (String f : forwarders) upstreams.add(upstream(f, transport));
            resolver = new ForwardingResolver(upstreams, cache);
            mode = "forwarding to " + upstreams;
        } else if (recursion) {
            RecursiveResolver recursive = new RecursiveResolver(transport, cache, ipv6);
            if (dnssec) validating = new ValidatingResolver(recursive);
            resolver = dnssec ? validating : recursive;
            mode = "iterative from the root servers" + (ipv6 ? " over IPv4 and IPv6" : " over IPv4")
                    + (dnssec ? ", DNSSEC validating" : "");
        }
        CoalescingResolver coalescing = resolver == null ? null : new CoalescingResolver(resolver);
        Predicate<InetAddress> allowed = openRecursion ? a -> true : QueryHandler.PRIVATE_CLIENTS;
        if (resolver != null) mode += openRecursion ? " (open to everyone)" : " (private networks only)";
        Predicate<InetAddress> transfers = transferAcl(transferAcl, notifyTargets);

        SSLContext tls = tlsPort >= 0 || httpsPort >= 0 ? serverContext(keystore, keystorePassword) : null;
        Stats stats = new Stats();
        QueryHandler handler = new QueryHandler(zones, coalescing, allowed, transfers, stats);
        BlockingFilter blocking = null;
        if (!blocklists.isEmpty()) {
            if (resolver == null) throw new UsageException("--blocklist needs recursion: blocking applies to resolved names only");
            try {
                blocking = new BlockingFilter(blocklists, allowlists, allowNames, blockMode);
            } catch (IllegalArgumentException e) {
                throw new UsageException(e.getMessage());
            }
            blocking.loadAll();
            blocking.start(Duration.ofSeconds(Math.max(reloadSeconds, 2)), Duration.ofHours(blocklistRefreshHours));
            handler.setBlocking(blocking);
        }
        SecondaryZones secondary = null;
        if (!secondaries.isEmpty()) {
            secondary = new SecondaryZones(secondaries, new NetworkTransport(Duration.ofSeconds(10)), handler);
            handler.setNotifyHandler(secondary);
        }
        Notifier notifier = notifyTargets.isEmpty() ? null : new Notifier(notifyTargets);
        RateLimiter limiter = new RateLimiter(rateLimit, rateLimit * 2);
        DnsServer server = new DnsServer(handler, limiter, stats);
        server.start(bind, port);
        String host = bind.getHostAddress();
        System.out.printf("AxionDNS listening on %s:%d (UDP and TCP)%n", host, server.port());
        if (tlsPort >= 0) {
            server.startTls(tls, bind, tlsPort);
            System.out.printf("  DNS over TLS   on %s:%d%n", host, server.tlsPort());
        }
        if (httpsPort >= 0) {
            server.startHttps(tls, bind, httpsPort);
            System.out.printf("  DNS over HTTPS at https://%s:%d/dns-query%n", host, server.httpsPort());
        }
        for (Zone z : zones) System.out.printf("  zone %s (%d records)%n", z.origin(), z.recordCount());
        for (SecondaryZones.Config c : secondaries) {
            System.out.printf("  secondary zone %s from %s:%d%n", c.origin(), c.primary().getAddress().getHostAddress(), c.primary().getPort());
        }
        for (InetSocketAddress t : notifyTargets) {
            System.out.printf("  NOTIFY goes to %s:%d%n", t.getAddress().getHostAddress(), t.getPort());
        }
        System.out.println("  recursion: " + mode);
        if (blocking != null) {
            System.out.printf("  blocking %d names (%s answers) from %d list%s%s%n", blocking.size(),
                    blockMode == BlockingFilter.Mode.NULL ? "0.0.0.0" : "NXDOMAIN", blocklists.size(),
                    blocklists.size() == 1 ? "" : "s", blocking.allowedSize() > 0 ? ", " + blocking.allowedSize() + " allowed" : "");
            for (BlockingFilter.SourceStatus src : blocking.sources()) {
                if (src.error() != null) System.out.printf("    %s not loaded: %s%n", src.source(), src.error());
            }
        }
        if (secondary != null) secondary.start();

        ZoneReloader reloader = zoneFiles.isEmpty() ? null : new ZoneReloader(zoneFiles, zones, handler);
        if (notifier != null) {
            if (reloader != null) reloader.onNewSerial(notifier::notify);
            for (Zone z : zones) notifier.notify(z);
        }
        if (reloader != null && reloadSeconds > 0) {
            reloader.start(Duration.ofSeconds(reloadSeconds));
            System.out.printf("  zone files are checked for changes every %ds%n", reloadSeconds);
        }
        Metrics metrics = new Metrics(new Metrics.Sources(stats, resolver == null ? null : cache, coalescing, validating,
                resolver == null ? null : transport, reloader, blocking, secondary, notifier, VERSION, mode));
        metrics.startSampling();
        AdminServer admin = null;
        if (httpPort >= 0) {
            admin = new AdminServer(metrics, reloader);
            try {
                admin.start(httpBind, httpPort);
                String h = httpBind.getHostAddress().contains(":") ? "[" + httpBind.getHostAddress() + "]" : httpBind.getHostAddress();
                System.out.printf("  dashboard:  http://%s:%d/   metrics: http://%s:%d/metrics%n", h, admin.port(), h, admin.port());
            } catch (IOException e) {
                System.out.printf("  dashboard not started: port %d is not available (%s); use --http-port%n", httpPort, e.getMessage());
                admin = null;
            }
        }
        System.out.printf("  try: axion query cloudflare.com @%s -p %d --dnssec%n", host, server.port());

        AdminServer adminServer = admin;
        BlockingFilter blockingFilter = blocking;
        SecondaryZones secondaryZones = secondary;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (adminServer != null) adminServer.close();
            metrics.close();
            if (reloader != null) reloader.close();
            if (blockingFilter != null) blockingFilter.close();
            if (secondaryZones != null) secondaryZones.close();
            server.close();
            System.out.println("\nAxionDNS stopped. " + stats.summary()
                    + String.format(" cache: %d entries, %d hits, %d misses", cache.size(), cache.hits(), cache.misses())
                    + (coalescing == null ? "" : ", coalesced: " + coalescing.coalescedCount()));
        }));
    }

    /** {@code --transfer-acl}: keywords and addresses, comma-separated. Secondaries we notify may always transfer. */
    static Predicate<InetAddress> transferAcl(String spec, List<InetSocketAddress> notifyTargets) {
        Predicate<InetAddress> acl = a -> false;
        for (String part : spec.split(",")) {
            String p = part.trim();
            Predicate<InetAddress> one = switch (p) {
                case "any" -> a -> true;
                case "private" -> QueryHandler.PRIVATE_CLIENTS;
                case "loopback" -> InetAddress::isLoopbackAddress;
                default -> {
                    if (p.isEmpty() || !(p.indexOf(':') >= 0 || p.chars().allMatch(c -> c == '.' || Character.isDigit(c)))) {
                        throw new UsageException("--transfer-acl takes loopback, private, any or IP addresses, not " + p);
                    }
                    try {
                        InetAddress address = InetAddress.getByName(p);
                        yield address::equals;
                    } catch (IOException e) {
                        throw new UsageException("bad address in --transfer-acl: " + p);
                    }
                }
            };
            acl = acl.or(one);
        }
        for (InetSocketAddress t : notifyTargets) acl = acl.or(t.getAddress()::equals);
        return acl;
    }

    /** Turns a parser's IllegalArgumentException into a usage error. */
    private static <T> T parsed(java.util.function.Supplier<T> parser) {
        try {
            return parser.get();
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    private static Upstream upstream(String spec, NetworkTransport transport) throws IOException, GeneralSecurityException {
        SSLContext context = SSLContext.getDefault();
        if (spec.startsWith("https://")) return Upstream.https(URI.create(spec), context, UPSTREAM_TIMEOUT);
        if (spec.startsWith("tls://")) {
            URI uri = URI.create(spec);
            if (uri.getHost() == null) throw new UsageException("bad upstream " + spec);
            return Upstream.tls(uri.getHost(), uri.getPort() > 0 ? uri.getPort() : 853, context, UPSTREAM_TIMEOUT);
        }
        return Upstream.plain(hostAndPort(spec, 53), transport);
    }

    private static void query(List<String> args) throws IOException, GeneralSecurityException {
        List<String> positional = new ArrayList<>();
        InetAddress server = InetAddress.getLoopbackAddress();
        String serverText = null;
        int port = -1;
        boolean tcp = false;
        boolean tls = false;
        String https = null;
        Path ca = null;
        boolean recursionDesired = true;
        boolean dnssecOk = false;
        boolean checkingDisabled = false;
        for (Iterator<String> it = args.iterator(); it.hasNext(); ) {
            String arg = it.next();
            if (arg.startsWith("@")) {
                serverText = arg.substring(1);
                server = InetAddress.getByName(serverText);
            } else {
                switch (arg) {
                    case "-p" -> port = intValue(it, arg, 1, 65_535);
                    case "--tcp" -> tcp = true;
                    case "--tls" -> tls = true;
                    case "--https" -> https = value(it, arg);
                    case "--ca" -> ca = Path.of(value(it, arg));
                    case "--norec" -> recursionDesired = false;
                    case "--dnssec" -> dnssecOk = true;
                    case "--cd" -> checkingDisabled = true;
                    default -> {
                        if (arg.startsWith("-")) throw new UsageException("unknown option " + arg);
                        positional.add(arg);
                    }
                }
            }
        }
        if (positional.isEmpty() || positional.size() > 2) throw new UsageException("query needs a name and an optional type");
        int type;
        try {
            type = positional.size() == 2 ? RecordType.parse(positional.get(1)) : RecordType.A;
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
        if (port < 0) port = tls ? 853 : DEFAULT_PORT;

        Message query = Message.query(new SecureRandom().nextInt(0x10000), positional.getFirst(), type, recursionDesired)
                .toBuilder().checkingDisabled(checkingDisabled)
                .addAdditional(ResourceRecord.opt(1232, dnssecOk)).build();
        NetworkTransport transport = new NetworkTransport(Duration.ofSeconds(5));
        InetSocketAddress address = new InetSocketAddress(server, port);
        long start = System.nanoTime();

        if (type == RecordType.AXFR) {
            List<ResourceRecord> records = transport.transfer(query, address);
            records.forEach(System.out::println);
            System.out.printf(";; XFR size: %d records, %d msec%n", records.size(), (System.nanoTime() - start) / 1_000_000);
            return;
        }

        String via;
        Message response;
        if (https != null) {
            response = new HttpsTransport(URI.create(https), clientContext(ca), Duration.ofSeconds(5)).exchange(query);
            via = https;
        } else if (tls) {
            String name = serverText != null ? serverText : server.getHostAddress();
            response = new TlsTransport(clientContext(ca), name, Duration.ofSeconds(5)).exchange(query, address);
            via = server.getHostAddress() + "#" + port + " (TLS)";
        } else {
            response = tcp ? transport.tcp(query, address) : transport.exchange(query, address);
            via = server.getHostAddress() + "#" + port + (tcp ? " (TCP)" : "");
        }
        long millis = (System.nanoTime() - start) / 1_000_000;
        System.out.println(response);
        System.out.println(";; Query time: " + millis + " msec");
        System.out.println(";; SERVER: " + via);
    }

    private static void bench(List<String> args) throws IOException {
        InetAddress server = InetAddress.getLoopbackAddress();
        int port = DEFAULT_PORT;
        int concurrency = 32;
        int duration = 10;
        int warmup = 2;
        int timeoutMillis = 1000;
        boolean recursionDesired = true;
        List<Question> questions = new ArrayList<>();
        for (Iterator<String> it = args.iterator(); it.hasNext(); ) {
            String arg = it.next();
            if (arg.startsWith("@")) {
                server = InetAddress.getByName(arg.substring(1));
                continue;
            }
            switch (arg) {
                case "-p" -> port = intValue(it, arg, 1, 65_535);
                case "-c", "--concurrency" -> concurrency = intValue(it, arg, 1, 10_000);
                case "-d", "--duration" -> duration = intValue(it, arg, 1, 86_400);
                case "--warmup" -> warmup = intValue(it, arg, 0, 3_600);
                case "--timeout" -> timeoutMillis = intValue(it, arg, 1, 60_000);
                case "--norec" -> recursionDesired = false;
                case "--names" -> {
                    for (String line : Files.readAllLines(Path.of(value(it, arg)))) {
                        String[] f = line.strip().split("\\s+");
                        if (f[0].isEmpty() || f[0].startsWith("#") || f[0].startsWith(";")) continue;
                        questions.add(question(f[0], f.length > 1 ? f[1] : "A"));
                    }
                }
                default -> {
                    if (arg.startsWith("-")) throw new UsageException("unknown option " + arg);
                    int slash = arg.lastIndexOf('/');
                    questions.add(slash > 0 ? question(arg.substring(0, slash), arg.substring(slash + 1)) : question(arg, "A"));
                }
            }
        }
        if (questions.isEmpty()) throw new UsageException("bench needs at least one name, or --names FILE");

        LoadGenerator.Config config = new LoadGenerator.Config(new InetSocketAddress(server, port), questions,
                concurrency, Duration.ofSeconds(warmup), Duration.ofSeconds(duration),
                Duration.ofMillis(timeoutMillis), recursionDesired);
        System.out.printf("Benchmarking %s#%d: %d names, %d clients, %ds warm-up + %ds measured%n",
                server.getHostAddress(), port, questions.size(), concurrency, warmup, duration);
        try {
            System.out.print(LoadGenerator.run(config).report());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static Question question(String name, String type) {
        try {
            return new Question(Names.absolute(name), RecordType.parse(type));
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    /** TLS for the server side, from a PKCS#12 keystore holding the certificate and its key. */
    private static SSLContext serverContext(Path keystore, String password) throws IOException, GeneralSecurityException {
        char[] pass = password == null ? new char[0] : password.toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            ks.load(in, pass);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pass);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), null, null);
        return context;
    }

    /** TLS for the client: the system's trusted CAs, or just the one certificate given with --ca. */
    private static SSLContext clientContext(Path ca) throws IOException, GeneralSecurityException {
        if (ca == null) return SSLContext.getDefault();
        KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null, null);
        try (InputStream in = Files.newInputStream(ca)) {
            int i = 0;
            for (Certificate cert : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                trust.setCertificateEntry("ca" + i++, cert);
            }
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, tmf.getTrustManagers(), null);
        return context;
    }

    private static String value(Iterator<String> it, String option) {
        if (!it.hasNext()) throw new UsageException(option + " needs a value");
        return it.next();
    }

    private static String oneOf(String value, String option, String... allowed) {
        for (String a : allowed) if (a.equals(value)) return value;
        throw new UsageException(option + " must be one of " + String.join(", ", allowed));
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

    private static InetSocketAddress hostAndPort(String text, int defaultPort) throws IOException {
        int colon = text.lastIndexOf(':');
        if (colon > 0 && text.indexOf(':') == colon) { // exactly one colon: IPv4 or name with a port
            int port = Integer.parseInt(text.substring(colon + 1));
            return new InetSocketAddress(InetAddress.getByName(text.substring(0, colon)), port);
        }
        return new InetSocketAddress(InetAddress.getByName(text), defaultPort);
    }

    private static final class UsageException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }
}
