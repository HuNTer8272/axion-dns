# AxionDNS

[![CI](https://github.com/HuNTer8272/axion-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/HuNTer8272/axion-dns/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-orange)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

A DNS server written from scratch in Java 21, with no dependencies. It can answer authoritatively
from zone files, and it resolves everything else iteratively: it starts at the root servers and
follows referrals down the tree, the way Unbound or BIND do, rather than forwarding to Google or
Cloudflare.

**Quick start** (needs JDK 21):

```bash
git clone https://github.com/HuNTer8272/axion-dns.git && cd axion-dns
./mvnw verify                                        # build + 61 tests (mvnw.cmd on Windows)
java -jar target/axion.jar --zone zones/example.test.zone
java -jar target/axion.jar query github.com @127.0.0.1 -p 1053    # in another terminal
```

```
$ java -jar target/axion.jar query www.wikipedia.org AAAA @127.0.0.1 -p 1053
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 5802
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
www.wikipedia.org.	86400	IN	CNAME	dyna.wikimedia.org.
dyna.wikimedia.org.	180	IN	AAAA	2001:df2:e500:ed1a:0:0:0:1
```

## Features

- **Wire protocol (RFC 1035).** Hand-written encoder and decoder, including name compression on
  both read and write. The decoder is bounds-checked and safe on hostile input: compression
  pointers must point backwards and names are capped at 255 bytes, so pointer loops can't hang it.
- **Authoritative zones.** Reads standard master files (`$ORIGIN`, `$TTL`, `@`, relative names,
  multi-line records in parentheses, TTLs like `1h30m`). Lookup follows RFC 1034 §4.3.2: answers,
  CNAME chains, referrals with glue at delegation points, NXDOMAIN vs NODATA, empty non-terminals,
  and negative TTLs from the SOA (RFC 2308).
- **Iterative recursive resolver.** Starts at the 13 root servers, follows referrals, chases CNAMEs
  across zones, looks up nameservers that came without glue, and fails over between servers.
- **Forwarding mode.** `--forward 1.1.1.1` sends queries upstream instead.
- **Cache.** Thread-safe, size-bounded LRU. TTLs count down, and negative answers are cached too
  (an NXDOMAIN covers every type at that name).
- **UDP and TCP** on the same port. UDP answers that don't fit are truncated with TC set, so the
  client retries over TCP (RFC 7766). EDNS(0) lets clients accept UDP answers larger than 512 bytes.
- **One virtual thread per query** (Java 21), so a slow recursive lookup never blocks other clients.

### Security

| Threat | Defence |
| --- | --- |
| Cache poisoning (Kaminsky attack) | Random 16-bit query IDs from `SecureRandom`, and a fresh random source port for every query. A reply counts only if it comes from the server asked and echoes the same question (RFC 5452). |
| Glue injection | Glue is accepted only for the nameservers the referral names, and only inside the bailiwick of the server that sent it. Answers are accepted only for the exact name asked. |
| Referral loops / lame servers | A referral must move strictly closer to the target name. CNAME chains, referral counts and nesting depth are all capped. |
| Open-resolver abuse | Recursion is only offered to loopback and private-network clients unless `--open-recursion` is given. |
| Reflection / amplification | Per-client token-bucket rate limiting on UDP. The server never replies to a packet that is itself a response. |
| Malformed packets | Strict, bounds-checked parsing; garbage gets FORMERR or is dropped. Nothing crashes the server. |

## Architecture

### How a query flows through the server

```mermaid
flowchart LR
    client(["DNS client<br/>dig · browser · OS"])

    subgraph server["axion.server"]
        direction TB
        listen["<b>DnsServer</b><br/>UDP + TCP, one port<br/>virtual thread per query"]
        limit["<b>RateLimiter</b><br/>token bucket per IP"]
        handler{"<b>QueryHandler</b><br/>parse · validate<br/>EDNS · truncate"}
        listen --> limit --> handler
    end

    subgraph zone["axion.zone"]
        direction TB
        parser["<b>ZoneParser</b><br/>RFC 1035 zone files"]
        zonedb[("<b>Zone</b><br/>authoritative data")]
        parser -. "loads at startup" .-> zonedb
    end

    subgraph resolver["axion.resolver"]
        direction TB
        recursive["<b>RecursiveResolver</b><br/>iterative from the root<br/><i>or ForwardingResolver</i>"]
        cache[("<b>DnsCache</b><br/>LRU · TTL countdown<br/>negative caching")]
        transport["<b>NetworkTransport</b><br/>random ID + port<br/>TCP on truncation"]
        recursive <--> cache
        recursive --> transport
    end

    internet(["Internet DNS<br/>root → TLD → domain"])

    client <== "query / response" ==> listen
    handler -- "name in a local zone<br/>→ answer with AA" --> zonedb
    handler -- "other names, private client<br/>→ answer with RA" --> recursive
    transport <== "UDP / TCP" ==> internet

    classDef core fill:#1f6feb,stroke:#0b3d91,color:#fff
    classDef store fill:#2da44e,stroke:#116329,color:#fff
    classDef ext fill:#57606a,stroke:#32383f,color:#fff
    classDef gate fill:#bf8700,stroke:#7d4e00,color:#fff
    class listen,recursive,transport,parser core
    class zonedb,cache store
    class client,internet ext
    class limit,handler gate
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
    E-->>A: answer: 192.0.2.1 (AA)
    A->>K: store, TTL 300
    A-->>C: answer (RA)
    Note over C,A: Next time: served from the cache in under 1 ms
```

| Package | What's in it |
| --- | --- |
| `axion.protocol` | `Message`, `Header`, `Question`, `ResourceRecord`, the sealed `RData` hierarchy, and the codec |
| `axion.zone` | Zone file parser and the authoritative lookup algorithm |
| `axion.resolver` | Iterative and forwarding resolvers, the cache, and the `Transport` interface |
| `axion.server` | Sockets, query handling, rate limiting, and stats |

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
  recursion: iterative, starting at the root servers (private networks only)
```

Query it with the built-in client, or with `dig`:

```bash
java -jar target/axion.jar query blog.example.test @127.0.0.1 -p 1053     # from the zone
java -jar target/axion.jar query github.com MX @127.0.0.1 -p 1053         # resolved from the root
dig @127.0.0.1 -p 1053 example.test MX
```

Windows `nslookup` can't use a non-standard port, so run on port 53 (`--port 53`) and then use
`Resolve-DnsName -Server 127.0.0.1 example.test`.

### Options

```
--bind ADDRESS        address to listen on (default 127.0.0.1)
--port PORT           port for UDP and TCP (default 1053)
--zone FILE           serve a zone file authoritatively; repeatable
--forward IP[:PORT]   forward to an upstream resolver instead of resolving from the root
--no-recursion        authoritative only: refuse names outside the zones
--open-recursion      allow recursion for every client, not just private networks
--rate-limit QPS      UDP queries per second per client, 0 for none (default 50)
--cache-size N        maximum cached RRsets (default 10000)
--quiet               do not log each query
```

## Tests

61 JUnit 5 tests, run on Linux, Windows and macOS in CI:

- **Codec:** round trips for every record type, compression sizes, pointer loops, every
  truncation length, and bad data lengths.
- **Zones:** answers, CNAME chains and loops, NXDOMAIN vs NODATA, empty non-terminals,
  referrals with glue, and parse errors reported with their line numbers.
- **Resolver:** runs against a fake Internet of real `QueryHandler`s (a root, a TLD, two zones).
  Covers walking down from the root, cache reuse, glueless delegations, CNAMEs across zones,
  failover, and the poisoning attempts: smuggled records, out-of-bailiwick glue, and upward
  referrals.
- **Server:** real UDP and TCP sockets, truncation and TCP retry, EDNS, REFUSED and FORMERR.

## Not implemented yet

DNSSEC validation, wildcard records, IPv6 transport to upstream servers, DNS-over-HTTPS/TLS,
zone transfers (AXFR), and in-flight deduplication of identical queries.
