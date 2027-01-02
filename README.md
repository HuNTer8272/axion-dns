<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="AxionDNS" height="48">
  </picture>
</p>

[![CI](https://github.com/HuNTer8272/axion-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/HuNTer8272/axion-dns/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-orange)
[![Fuzz](https://github.com/HuNTer8272/axion-dns/actions/workflows/fuzz.yml/badge.svg)](https://github.com/HuNTer8272/axion-dns/actions/workflows/fuzz.yml)
[![Release](https://img.shields.io/github/v/release/HuNTer8272/axion-dns)](https://github.com/HuNTer8272/axion-dns/releases/latest)
[![Docker image](https://img.shields.io/badge/docker-ghcr.io%2Fhunter8272%2Faxion--dns-blue)](https://github.com/HuNTer8272/axion-dns/pkgs/container/axion-dns)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)

A DNS server written from scratch in Java 21, with no runtime dependencies. It can answer authoritatively
from zone files, and it resolves everything else iteratively: it starts at the root servers and
follows referrals down the tree, the way Unbound or BIND do, rather than forwarding to Google or
Cloudflare. It validates DNSSEC all the way from the root trust anchor, and speaks plain DNS,
DNS over TLS and DNS over HTTPS.

**~30,000 queries/s** on a laptop, with sub-millisecond p99 latency at moderate load, and
**over 10 million fuzzed inputs** across four targets with no crashes left (see
[Performance](#performance) and [Fuzzing](#fuzzing)).

It comes with a live dashboard and Prometheus metrics, reloads zone files without a restart,
blocks ads and trackers from Pi-hole-style lists, runs as a primary or secondary with NOTIFY, and
ships as a Docker image, a jar, and native binaries that start in 9 ms.

![AxionDNS dashboard](docs/dashboard.png)

**Quick start.** With Docker:

```bash
docker run -d --name axion -p 1053:1053/udp -p 1053:1053/tcp -p 8053:8053 ghcr.io/hunter8272/axion-dns
dig @127.0.0.1 -p 1053 www.example.test       # from the sample zone
dig @127.0.0.1 -p 1053 cloudflare.com +dnssec # resolved from the root and validated: flags include "ad"
open http://127.0.0.1:8053                    # the dashboard
```

Or download a native binary or the jar from [Releases](https://github.com/HuNTer8272/axion-dns/releases),
or build from source with JDK 21:

```bash
git clone https://github.com/HuNTer8272/axion-dns.git && cd axion-dns
./mvnw verify                                        # build + 157 tests (mvnw.cmd on Windows)
java -jar target/axion.jar --zone zones/example.test.zone
java -jar target/axion.jar query github.com @127.0.0.1 -p 1053    # in another terminal
```

```
$ java -jar target/axion.jar query isc.org A -p 1053 --dnssec
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 24020
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 5, AUTHORITY: 0, ADDITIONAL: 1     <- ad: signatures checked

$ java -jar target/axion.jar query dnssec-failed.org A -p 1053
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 15569                 <- deliberately broken zone, rejected
```

## Features

- **Wire protocol (RFC 1035).** Hand-written encoder and decoder, including name compression on
  both read and write. The decoder is bounds-checked and safe on hostile input: compression
  pointers must point backwards and names are capped at 255 bytes, so pointer loops can't hang it.
- **Authoritative zones.** Reads standard master files (`$ORIGIN`, `$TTL`, `@`, relative names,
  multi-line records in parentheses, TTLs like `1h30m`). Lookup follows RFC 1034 §4.3.2: answers,
  CNAME chains, referrals with glue at delegation points, NXDOMAIN vs NODATA, empty non-terminals,
  and negative TTLs from the SOA (RFC 2308).
- **Wildcards (RFC 4592).** `*.example.test` answers for names that don't exist, under the name
  that was asked, using the closest-encloser rule: an existing name or empty non-terminal blocks a
  wildcard above it.
- **DNSSEC validation (RFC 4033–4035, 5155, 6840).** Builds a chain of trust from the IANA root
  trust anchors (KSK-2017 and KSK-2024) through DS and DNSKEY records to every answer. Checks
  RRSIGs with RSA/SHA-1, RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and P-384, and Ed25519, using only
  the JDK's crypto. Proves NXDOMAIN, NODATA, wildcard expansions and unsigned delegations from
  NSEC and NSEC3 records, including NSEC3 opt-out and the RFC 9276 iteration cap. Secure answers
  get the **AD** flag; forged or broken ones become **SERVFAIL**; clients can set **CD** to skip
  validation for debugging. Pre-signed zones can be served too: DNSKEY, DS, RRSIG, NSEC and NSEC3
  records load from zone files and are returned with their proofs to clients that set **DO**.
- **Iterative recursive resolver.** Starts at the 13 root servers, follows referrals, chases CNAMEs
  across zones, looks up nameservers that came without glue, and fails over between servers.
- **IPv6 transport.** Uses the roots' IPv6 addresses and AAAA glue to reach nameservers over IPv6.
  `--ipv6 auto` (the default) turns this on only when the machine has a global IPv6 route.
- **Forwarding mode.** `--forward` sends queries upstream instead, over plain DNS (`1.1.1.1`),
  DNS over TLS (`tls://one.one.one.one`) or DNS over HTTPS (`https://cloudflare-dns.com/dns-query`).
- **DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484) server.** `--tls-port` and
  `--https-port` serve encrypted DNS next to UDP and TCP. DoH supports GET and POST, and sets
  `Cache-Control` from the answer's TTL.
- **Zone transfers (AXFR, RFC 5936).** Streams a zone over TCP or TLS between two SOA records,
  in batches of 100 records per message. Only allowed for `--transfer-acl` clients (loopback by
  default), and never over UDP or HTTPS.
- **Secondary zones and NOTIFY (RFC 1996).** `--secondary example.org@10.0.0.1` keeps a copy of a
  zone from another server, checked on the SOA refresh timer and fetched again by AXFR when the
  serial goes up. The primary's NOTIFY starts a check at once, so changes arrive in milliseconds.
  As a primary, AxionDNS sends NOTIFY to its `--notify` secondaries whenever a zone file's serial
  goes up. A copy the primary hasn't confirmed for the SOA *expire* time is dropped (SERVFAIL).
- **Ad and tracker blocking.** `--blocklist` loads Pi-hole-style lists from files or URLs: hosts
  files, plain domain lists and Adblock `||domain^` rules, including `@@` exceptions. Blocked names
  answer `0.0.0.0`/`::` or NXDOMAIN, with an Extended DNS Error (RFC 8914) saying why. Trackers
  hidden behind a CNAME are caught too. Lists reload when the file changes and re-download daily.
- **In-flight deduplication.** When many clients ask the same uncached question at once, only one
  lookup goes out and they all share its answer. That saves upstream traffic and takes away the
  many identical queries a birthday-style spoofing attack needs.
- **Cache.** Thread-safe, size-bounded LRU. TTLs count down, and negative answers are cached too
  (an NXDOMAIN covers every type at that name), together with their DNSSEC proofs.
- **UDP and TCP** on the same port. UDP answers that don't fit are truncated with TC set, so the
  client retries over TCP (RFC 7766). EDNS(0) lets clients accept UDP answers larger than 512 bytes.
- **One virtual thread per query** (Java 21), so a slow recursive lookup never blocks other clients.
- **Dashboard and Prometheus metrics.** A built-in page shows queries per second, p50/p99 latency,
  cache hit rate, DNSSEC outcomes, response codes, the most-asked names and a live query log.
  `/metrics` exports the same counters and a latency histogram for Prometheus and Grafana.
- **Zone hot reload.** Edit a zone file and the change is live within seconds, with no restart and
  no dropped queries. A file that doesn't parse is rejected and the old zone keeps serving.
- **Docker image and native binaries.** A multi-arch image (amd64, arm64) runs as a non-root user
  with a health check. GraalVM native binaries for Linux, macOS and Windows need no Java.

### Security

| Threat | Defence |
| --- | --- |
| Cache poisoning (Kaminsky attack) | Random 16-bit query IDs from `SecureRandom`, and a fresh random source port for every query. A reply counts only if it comes from the server asked and echoes the same question (RFC 5452). Identical queries in flight are merged, so there is only ever one to race. |
| Forged answers | DNSSEC validation: data from a signed zone must carry a valid signature that chains to the root trust anchor, or the client gets SERVFAIL instead. Stripped signatures and missing denial proofs are caught too. |
| Eavesdropping on queries | DNS over TLS and DNS over HTTPS, both as a server and to upstream resolvers. Certificates are checked against the host name. |
| Zone enumeration | AXFR only for clients on the transfer ACL (loopback by default, or listed IP addresses). |
| Spoofed NOTIFY or transfer | NOTIFY is accepted only for our secondary zones and only from that zone's primary address; anything else gets REFUSED or NOTAUTH. A NOTIFY only starts a check, so a forged one can't change data. Transfers must start and end with the SOA, stay inside the zone and stay under a million records. There is no TSIG yet, so allow transfers by IP on the primary. |
| Hostile blocklists | A list can only block names, never redirect them. Downloads are capped at 64 MiB, a failed download keeps the last good copy, lines that aren't domain names are skipped, and local zones are never blocked. |
| Glue injection | Glue is accepted only for the nameservers the referral names, and only inside the bailiwick of the server that sent it. Answers are accepted only for the exact name asked. |
| Referral loops / lame servers | A referral must move strictly closer to the target name. CNAME chains, referral counts and nesting depth are all capped. |
| Open-resolver abuse | Recursion is only offered to loopback and private-network clients unless `--open-recursion` is given. |
| Reflection / amplification | Per-client token-bucket rate limiting on UDP. The server never replies to a packet that is itself a response. |
| Malformed packets | Strict, bounds-checked parsing; garbage gets FORMERR or is dropped. Nothing crashes the server. |
| Attacks on the dashboard | It listens on loopback by default. A strict Content-Security-Policy, and query names (which anyone can send) are only ever inserted as text, never as HTML. Reload only accepts a same-origin POST from loopback. The Host header is checked, which blocks DNS rebinding. |

## Architecture

### How a query flows through the server

```mermaid
flowchart LR
    client(["DNS client<br/>dig · browser · OS"])

    subgraph server["axion.server"]
        direction TB
        listen["<b>DnsServer</b><br/>UDP + TCP · TLS · HTTPS<br/>virtual thread per query"]
        limit["<b>RateLimiter</b><br/>token bucket per IP"]
        handler{"<b>QueryHandler</b><br/>parse · EDNS · DO/AD/CD<br/>truncate · AXFR"}
        listen --> limit --> handler
    end

    subgraph zone["axion.zone"]
        direction TB
        parser["<b>ZoneParser</b><br/>RFC 1035 zone files<br/>incl. DNSSEC records"]
        zonedb[("<b>Zone</b><br/>wildcards · NSEC proofs<br/>authoritative data")]
        parser -. "loads at startup" .-> zonedb
    end

    subgraph resolver["axion.resolver + axion.dnssec"]
        direction TB
        coalesce["<b>CoalescingResolver</b><br/>one lookup per<br/>identical question"]
        validate["<b>ValidatingResolver</b><br/>chain of trust from<br/>the root anchor"]
        recursive["<b>RecursiveResolver</b><br/>iterative from the root<br/><i>or ForwardingResolver</i>"]
        cache[("<b>DnsCache</b><br/>LRU · TTL countdown<br/>negative caching")]
        transport["<b>Transports</b><br/>UDP/TCP, IPv4 + IPv6<br/>TLS · HTTPS upstreams"]
        coalesce --> validate --> recursive
        recursive <--> cache
        recursive --> transport
    end

    internet(["Internet DNS<br/>root → TLD → domain"])

    client <== "query / response" ==> listen
    handler -- "name in a local zone<br/>→ answer with AA" --> zonedb
    handler -- "other names, private client<br/>→ answer with RA" --> coalesce
    transport <== "UDP / TCP / TLS / HTTPS" ==> internet

    classDef core fill:#1f6feb,stroke:#0b3d91,color:#fff
    classDef store fill:#2da44e,stroke:#116329,color:#fff
    classDef ext fill:#57606a,stroke:#32383f,color:#fff
    classDef gate fill:#bf8700,stroke:#7d4e00,color:#fff
    classDef sec fill:#8250df,stroke:#512a97,color:#fff
    class listen,recursive,transport,parser,coalesce core
    class zonedb,cache store
    class client,internet ext
    class limit,handler gate
    class validate sec
```

### How a name is resolved from the root

A lookup for `www.example.com` with an empty cache. Each referral is checked before the resolver
follows it, and every step is cached, so the next lookup under `.com` skips the root.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as AxionDNS
    participant K as DnsCache
    participant R as Root server
    participant T as .com server
    participant E as example.com server

    C->>A: www.example.com A?
    A->>K: cached?
    K-->>A: miss
    A->>R: www.example.com A? (random ID + port)
    R-->>A: referral: com. NS + glue
    Note over A: closer to the name? glue in bailiwick?<br/>then cache the NS set and glue
    A->>T: www.example.com A?
    T-->>A: referral: example.com. NS + glue
    A->>E: www.example.com A?
    E-->>A: answer: 192.0.2.1 + RRSIG (AA)
    A->>K: store, TTL 300
    Note over A: DNSSEC: root DNSKEY matches the trust anchor,<br/>com. DS → com. DNSKEY, example.com. DS → DNSKEY,<br/>then the RRSIG over the answer
    A-->>C: answer (RA, AD)
    Note over C,A: Next time: served from the cache in under 1 ms
```

| Package | What's in it |
| --- | --- |
| `axion.protocol` | `Message`, `Header`, `Question`, `ResourceRecord`, the sealed `RData` hierarchy (DNSKEY, DS, RRSIG, NSEC, NSEC3 included), the codec, and canonical form for signing |
| `axion.zone` | Zone file parser and the authoritative lookup algorithm, with wildcards and NSEC proofs |
| `axion.resolver` | Iterative and forwarding resolvers, query coalescing, the cache, and the UDP/TCP, TLS and HTTPS transports |
| `axion.dnssec` | Signature checks (`Crypto`), NSEC/NSEC3 denial proofs (`Denial`), the chain-of-trust `Validator`, and the root trust anchors |
| `axion.server` | Sockets (UDP, TCP, TLS, HTTPS), query handling, zone transfers, secondary zones and NOTIFY, rate limiting, and stats |
| `axion.filter` | Blocklist parsing (hosts, domain and Adblock formats) and the filter that loads and refreshes the lists |

Java 21 features used: records, sealed interfaces with exhaustive pattern-matching `switch`
(the codec can't forget a record type), virtual threads, and text blocks.

## Build and run

You need JDK 21. The Maven wrapper downloads Maven itself, so you don't have to install it.

```bash
./mvnw verify                                       # build and run the tests (mvnw.cmd on Windows)
java -jar target/axion.jar --zone zones/example.test.zone
```

```
AxionDNS listening on 127.0.0.1:1053 (UDP and TCP)
  zone example.test. (19 records)
  recursion: iterative from the root servers over IPv4, DNSSEC validating (private networks only)
```

Query it with the built-in client, or with `dig`:

```bash
java -jar target/axion.jar query blog.example.test @127.0.0.1 -p 1053     # from the zone
java -jar target/axion.jar query github.com MX @127.0.0.1 -p 1053         # resolved from the root
java -jar target/axion.jar query cloudflare.com @127.0.0.1 -p 1053 --dnssec   # ad flag, RRSIGs shown
java -jar target/axion.jar query example.test AXFR @127.0.0.1 -p 1053     # whole-zone transfer
dig @127.0.0.1 -p 1053 example.test MX
```

### Docker

```bash
docker run -d --name axion -p 53:1053/udp -p 53:1053/tcp -p 8053:8053 ghcr.io/hunter8272/axion-dns
```

The container listens on 1053 so it can run as a non-root user. The `-p 53:1053` mapping makes it a
normal DNS server on port 53 of the host. To serve your own zones, mount them and pass the arguments
yourself (everything after the image name replaces the default command):

```bash
docker run -d -p 53:1053/udp -p 53:1053/tcp -p 8053:8053 -v "$PWD/zones:/zones:ro" \
  ghcr.io/hunter8272/axion-dns serve --bind 0.0.0.0 --port 1053 --http-bind 0.0.0.0 \
  --zone /zones/example.test.zone
```

Edits to mounted zone files are picked up while the container runs. `docker ps` shows the health
check, which polls `/healthz`. To build the image yourself: `docker build -t axion-dns .`

### Native binary

Every [release](https://github.com/HuNTer8272/axion-dns/releases) has GraalVM native binaries for
`linux-x64`, `linux-arm64`, `macos-arm64` and `windows-x64`, built and smoke-tested in CI. They
need no Java installed. Measured in CI as the time from launch until `/healthz` answers:

| | Startup | Memory (RSS) | Size |
| --- | --- | --- | --- |
| Native binary | **9 ms** | **31 MB** | 37 MB |
| `java -jar` | 225 ms | 108 MB | jar + JRE |

To build one yourself you need GraalVM 21:

```bash
./mvnw -Pnative -DskipTests package
./target/axion --zone zones/example.test.zone
```

### Releases

Pushing a tag such as `v1.1.0` runs the [release workflow](.github/workflows/release.yml). It
checks the tag against the version in `pom.xml`, runs the tests, and builds the jar and the four
native binaries. It then pushes a multi-arch image to `ghcr.io/hunter8272/axion-dns` (tagged
`1.1.0`, `1.1` and `latest`), and publishes a GitHub release with every file and a `SHA256SUMS`.
`axion --version` prints the version a binary was built from.

### Encrypted DNS

DoT and DoH need a certificate. For local testing, make a self-signed one with the JDK's `keytool`:

```bash
keytool -genkeypair -alias axion -keyalg EC -groupname secp256r1 -dname CN=localhost \
        -ext SAN=ip:127.0.0.1,dns:localhost -validity 365 \
        -storetype PKCS12 -keystore axion.p12 -storepass changeit
keytool -exportcert -rfc -alias axion -keystore axion.p12 -storepass changeit -file axion.crt

AXION_TLS_PASSWORD=changeit java -jar target/axion.jar --tls-port 8853 --https-port 8443 --tls-keystore axion.p12
```

```bash
java -jar target/axion.jar query github.com @127.0.0.1 -p 8853 --tls --ca axion.crt
java -jar target/axion.jar query github.com --https https://127.0.0.1:8443/dns-query --ca axion.crt
curl --cacert axion.crt -H 'accept: application/dns-message' \
     'https://127.0.0.1:8443/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB' | xxd
```

The client talks to public resolvers too, e.g. `query example.com @1.1.1.1 --tls` or
`query example.com --https https://cloudflare-dns.com/dns-query`. To forward all lookups over an
encrypted channel instead of resolving from the root:

```bash
java -jar target/axion.jar --forward https://cloudflare-dns.com/dns-query
java -jar target/axion.jar --forward tls://dns.quad9.net
```

Windows `nslookup` can't use a non-standard port, so run on port 53 (`--port 53`) and then use
`Resolve-DnsName -Server 127.0.0.1 example.test`.

### Options

```
--bind ADDRESS        address to listen on (default 127.0.0.1)
--port PORT           port for UDP and TCP (default 1053)
--zone FILE           serve a zone file authoritatively; repeatable
--forward UPSTREAM    forward instead of resolving from the root; repeatable.
                      IP[:PORT], tls://HOST[:PORT] or https://HOST/dns-query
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
                      serve a copy of ZONE from the primary HOST; repeatable
--notify HOST[:PORT]  send NOTIFY to this secondary when a zone's serial goes up; repeatable
--blocklist FILE|URL  block the names in this list (recursive answers only); repeatable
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
```

Load generator (`axion bench [NAME[/TYPE] ...] [@SERVER]`): `--names FILE`, `-c` clients,
`-d` seconds, `--warmup` seconds, `--timeout` ms, `--norec`.

Query client (`axion query NAME [TYPE] [@SERVER]`): `-p PORT`, `--tcp`, `--tls`, `--https URL`,
`--ca FILE`, `--dnssec` (set DO), `--cd` (checking disabled), `--norec`. Type `AXFR` does a zone
transfer.

## Monitoring

The server starts an HTTP endpoint on `127.0.0.1:8053` (`--http-port`, `--http-bind`, `--no-http`):

| Path | What |
| --- | --- |
| `/` | The dashboard. It shows queries per second and p50/p99 response time for the last two minutes, cache hit rate, DNSSEC secure/insecure/bogus counts, response codes, upstream failures, blocked queries and the most-blocked names, the top names, the loaded zones (file or secondary) with a reload button, and a live log of recent queries. Works in light and dark mode, and every chart has a table view. |
| `/metrics` | Prometheus text format. |
| `/api/stats` | The dashboard's data as JSON. |
| `/healthz` | `ok`, for load balancers and the Docker health check. |
| `POST /api/reload` | Reload the zone files now (loopback only). |

Some of the metrics:

```
axion_queries_total{protocol="udp|tcp|tls|https"}
axion_responses_total{rcode="NOERROR|NXDOMAIN|SERVFAIL|..."}
axion_query_duration_seconds_bucket{le="0.0005"}             # histogram: 100 µs to 5 s
axion_cache_hits_total  axion_cache_misses_total  axion_cache_entries
axion_dnssec_validations_total{result="secure|insecure|bogus"}
axion_upstream_queries_total  axion_upstream_failures_total  axion_coalesced_queries_total
axion_zone_serial{zone="example.test.",source="file|secondary"}  axion_zone_reloads_total
axion_blocked_queries_total  axion_blocklist_rules{kind="block|allow"}  axion_blocklist_load_failures_total
axion_secondary_zone_up{zone="example.org."}  axion_zone_transfers_total  axion_zone_transfer_failures_total
axion_notify_sent_total  axion_notify_acknowledged_total  axion_notify_received_total  axion_notify_refused_total
```

For example, the p99 response time in PromQL:
`histogram_quantile(0.99, rate(axion_query_duration_seconds_bucket[5m]))`.

Counting costs very little: counters are `LongAdder`s, and the query log is a lock-free ring
buffer that formats entries only when someone opens the dashboard. Throughput with the dashboard
on is the same as with `--no-http`, within the benchmark's noise.

### Zone hot reload

The server checks its zone files every 2 seconds (`--reload-interval`). When one changes, it parses
**all** of them and swaps them in at once. A query sees either the old set or the new one, never
half of each. If any file fails to parse, nothing changes: the old zones keep serving, and the
error is logged and shown on the dashboard. The log shows serial changes, and warns when the
content changed but the SOA serial did not go up, because secondaries would then miss the update.

```
11:58:59.917 INFO    zone example.test. reloaded (serial 2026122701 -> 2026122702, 19 records)
11:59:44.904 WARNING zone reload failed, still serving the previous zones. zones/example.test.zone:26: unknown record type: AAA
```

### Ad and tracker blocking

Point `--blocklist` at the lists you would give Pi-hole. Files and `http(s)` URLs both work, and
you can give several:

```bash
java -jar target/axion.jar --forward 1.1.1.1 \
  --blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts \
  --blocklist https://big.oisd.nl/ \
  --allow login.microsoftonline.com
```

| Line in a list | Blocks |
| --- | --- |
| `0.0.0.0 ads.example.com` (hosts file) | exactly that name |
| `ads.example.com` (domain list) | exactly that name |
| `*.ads.example.com` | every name under it, not the name itself |
| `\|\|ads.example.com^` (Adblock) | the name and everything under it |
| `@@\|\|good.ads.example.com^` | nothing: an exception that un-blocks the name and everything under it |

Comments (`#`, `!`), headers, Adblock rules that only apply to certain pages (`$third-party` and
the like) and cosmetic rules (`example.com##.banner`) are skipped, since DNS cannot see pages.
`--allowlist` and `--allow` always win over the blocklists.

A blocked name answers `0.0.0.0` for A and `::` for AAAA with a 60-second TTL (`--block-mode
null`, the default, which makes apps fail fast), or NXDOMAIN (`--block-mode nxdomain`). Either
way, clients that send EDNS get Extended DNS Error 15 "Blocked" (RFC 8914), so `dig` shows why.
If a name resolves through a CNAME to a blocked name (CNAME cloaking, used to disguise
trackers as first-party), the answer is blocked too. The dashboard shows how many queries
were blocked, the most-blocked names, and a `blocked` tag in the live log.

Blocking applies only to names the server resolves for its recursion clients. Local zones are
never blocked, and clients outside the recursion ACL are refused as before. Local list files are
checked for changes like zone files; URLs are downloaded again every 24 hours
(`--blocklist-refresh`). If a download fails, the last good copy stays in use. Lists are held
in hash sets: a million names take about 80 MB of heap, and a lookup takes well under a
microsecond.

### Secondary servers

One AxionDNS can keep another's zones in sync. On the primary, list the secondaries to notify:

```bash
# primary, serving the zone file
java -jar target/axion.jar --zone zones/example.test.zone --notify 10.0.0.2
# secondary, serving a copy
java -jar target/axion.jar --secondary example.test@10.0.0.1
```

The secondary transfers the zone at startup and then follows the SOA timers (RFC 1034
§4.3.5). Every *refresh* seconds it asks the primary for the SOA and transfers the zone again if
the serial went up. Serials compare with RFC 1982 arithmetic, so they can wrap. A failed check is
retried after *retry* seconds, and if the primary can't be reached for *expire* seconds the copy is
dropped and the zone answers SERVFAIL rather than serve stale data. When a zone file on the
primary changes and its serial goes up, the primary sends NOTIFY and the secondary fetches the
change at once:

```
# primary
17:15:26.391 INFO    zone example.test. reloaded (serial 2026122701 -> 2026122702, 19 records)
# secondary, 24 ms later
17:15:26.400 INFO    127.0.0.1       udp   NOTIFY example.test. SOA -> NOERROR, 0 answers, 1.3 ms
17:15:26.415 INFO    secondary zone example.test. transferred from /127.0.0.1:5301: serial 2026122701 -> 2026122702, 19 records
```

`--notify` targets may transfer from the primary automatically. Other secondaries can be allowed
with `--transfer-acl 10.0.0.3,10.0.0.4`. A secondary also works with other primaries, such as
BIND, Knot or NSD, and can itself be transferred from. There is no TSIG: the primary is trusted
by its IP address, so keep zone transfers on a private network.

## Performance

AxionDNS ships its own load generator, `axion bench`, in the spirit of `dnsperf`. Each client
keeps one UDP query in flight (closed loop), so throughput is set by the server and the
latencies are what clients actually waited.

```bash
java -jar target/axion.jar --zone zones/example.test.zone --quiet --rate-limit 0 --cache-size 100000
java -jar target/axion.jar bench --names bench/zone.txt -c 16 -d 10 --warmup 5      # another terminal
```

Measured on a laptop (Intel i5-11400H, 6 cores / 12 threads, 16 GB, Windows 11, JDK 21), with
the load generator on the same machine over loopback. 10 s measured after a 5 s warm-up; no
queries lost in any run.

| Workload | Clients | Queries/s | p50 | p99 | p99.9 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Authoritative, [bench/zone.txt](bench/zone.txt) (A, AAAA, MX, NS, NXDOMAIN) | 1 | 7,300 | 0.12 ms | 0.27 ms | 0.98 ms |
| | 16 | 29,400 | 0.60 ms | 0.87 ms | 1.5 ms |
| | 64 | 24,500 | 2.8 ms | 4.9 ms | 17.7 ms |
| Recursive, from cache, DNSSEC validating, [bench/popular.txt](bench/popular.txt) | 1 | 5,600 | 0.15 ms | 0.67 ms | 2.1 ms |
| | 16 | 25,400 – 34,800 | 0.49 – 0.64 ms | 0.77 – 1.4 ms | 1.4 – 3.8 ms |
| | 64 | 24,200 | 2.9 ms | 5.0 ms | 15.9 ms |

Throughput peaks around 16 clients. Past that, the client and server compete for the same
12 hardware threads, so these figures are a floor for what the server does on its own machine.
Laptop turbo and thermals move results by about ±20% between runs.

**What profiling changed.** The first cache-hit run managed 21,800 queries/s. A Java Flight
Recorder profile showed about 85% of CPU in P-256 elliptic-curve math: every cached answer had
its DNSSEC signatures verified again on every query. A cache of verified signatures fixed that.
It is keyed on the exact key, signed data and signature bytes, so it can only repeat a
verification that really passed. The validity window is still checked on every query.

| Recursive, cached, 16 clients | Queries/s | p99 |
| --- | ---: | ---: |
| Before (re-verify every query) | 21,800 | 2.2 ms |
| After (verified-signature cache) | 34,800 | 0.77 ms |

After the fix, the server's CPU samples dropped about 4× at the same load. What's left is the
operating system's UDP path, not AxionDNS code.

## Fuzzing

Everything that parses untrusted bytes is fuzzed with [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer),
a coverage-guided fuzzer for the JVM (libFuzzer for Java):

| Target | What it checks | Inputs (first CI run) |
| --- | --- | ---: |
| [`MessageFuzzTest`](src/test/java/axion/protocol/MessageFuzzTest.java) | The wire decoder throws only `MessageFormatException`, never hangs, and every message it accepts encodes and parses back to the same message | 2,257,000 |
| [`QueryHandlerFuzzTest`](src/test/java/axion/server/QueryHandlerFuzzTest.java) | Any packet, through the whole query path (wildcards, CNAME loops, referrals, EDNS, truncation, AXFR): never throws, every reply is valid DNS with the right ID, and UDP replies fit the client's limit | 1,674,000 |
| [`ZoneParserFuzzTest`](src/test/java/axion/zone/ZoneParserFuzzTest.java) | Bad zone files fail with a line-numbered `ZoneParseException`; zones that load always answer lookups | 1,012,000 |
| [`DenialFuzzTest`](src/test/java/axion/dnssec/DenialFuzzTest.java) | NSEC and NSEC3 proofs built from hostile records (any hash, salt, iteration count or type bitmap) never throw or hang | 3,428,000 |

That's 8.4 million inputs in two minutes per target on a GitHub runner, plus 2.25 million in
local runs. Each scheduled run adds more.

**Findings:**

- **Crash, fixed.** An NSEC3 record owned by the root name made the denial-proof code throw a
  `NullPointerException`, since `.` has no parent. That record is now ignored. Its input is kept in
  [`src/test/resources`](src/test/resources/axion/dnssec/DenialFuzzTestInputs/proofsNeverCrash),
  so every `mvn test` replays it.
- **Expected behaviour, documented.** Names written after the first can come back in different
  letter case after a round trip. Compression matches suffixes case-insensitively, as BIND and
  dnspython do. Names are case-insensitive (RFC 4343), and the question always keeps its case.

`mvn test` replays the saved inputs as ordinary tests. To fuzz for real:

```bash
JAZZER_FUZZ=1 ./mvnw test -Dtest=MessageFuzzTest     # 2 minutes per target
```

The [Fuzz workflow](.github/workflows/fuzz.yml) fuzzes all four targets on every push to main
and every Monday. It keeps the corpus cached between runs, so coverage builds up over time.

## Tests

157 JUnit 5 tests, run on Linux, Windows and macOS in CI. CI also builds the Docker image and a
native binary, and runs both against live DNS: answers from the zone, a DNSSEC-signed name that
must come back with AD, and a deliberately broken one that must be SERVFAIL.

- **Codec:** round trips for every record type including the DNSSEC ones, compression sizes
  (and the names that must never be compressed), pointer loops, every truncation length, and bad
  data lengths.
- **Zones:** answers, CNAME chains and loops, NXDOMAIN vs NODATA, empty non-terminals,
  referrals with glue, and parse errors reported with their line numbers.
- **Resolver:** runs against a fake Internet of real `QueryHandler`s (a root, a TLD, two zones).
  Covers walking down from the root, cache reuse, glueless delegations, CNAMEs across zones,
  failover, and the poisoning attempts: smuggled records, out-of-bailiwick glue, and upward
  referrals.
- **Wildcards:** synthesis under the asked name, multi-label matches, wildcard CNAMEs and NODATA,
  and the closest-encloser and empty non-terminal rules.
- **DNSSEC:** a test signer generates P-256 and Ed25519 keys and signs a root, a TLD and a zone,
  with an NSEC chain. The validator must authenticate answers, CNAME chains, NXDOMAIN, NODATA and
  wildcard expansions, treat an unsigned delegation as insecure, and turn forged data, stripped
  signatures, stripped proofs or a wrong trust anchor into SERVFAIL. Also checked: the RFC 5155
  NSEC3 hash test vectors, and that a signed zone reloads from its own zone file text.
- **Coalescing:** ten concurrent identical lookups reach the resolver once; failures reach every
  waiter and are not remembered.
- **Server:** real UDP and TCP sockets, truncation and TCP retry, EDNS, REFUSED and FORMERR.
  AXFR across several messages, the transfer ACL, AXFR over UDP refused. DoT and DoH with a
  certificate made by `keytool`, including GET with `Cache-Control`, bad requests, and refusing
  an untrusted certificate.
- **IPv6:** AAAA glue is used when IPv6 is on and ignored when it is off.
- **Fuzz regressions:** the four Jazzer targets replay their saved inputs, including the crash
  they found.
- **Load generator:** a real run against a local server, and percentile maths on a known
  distribution.
- **Hot reload:** edits go live, a broken file keeps the old zones, a deleted file is an error,
  and a manual reload reports the serial change.
- **Blocking:** every list format, exceptions and allowlists, cosmetic rules that must not block
  a site, both block modes, the Extended DNS Error, CNAME cloaking, local zones never blocked,
  the recursion ACL still applying, and reloading lists from files and from a local HTTP server
  (including a failing download that keeps the last good copy).
- **Secondary zones:** a real primary and secondary on loopback. Transfer at startup, refresh by
  timer, NOTIFY sent by the `Notifier` and answered by the secondary, NOTIFY from the wrong
  address (REFUSED) or for an unknown zone (NOTAUTH), a lower serial ignored, serial wrap-around,
  and expiry turning the zone into SERVFAIL.
- **Metrics and dashboard:** Prometheus output and histogram percentiles, JSON for hostile query
  names (`<img onerror=…>` comes out escaped), CSP headers, no `innerHTML` in the page script,
  and the reload guards: POST only, loopback only, same-origin only, Host header checked.
