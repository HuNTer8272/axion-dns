# AxionDNS

[![CI](https://github.com/HuNTer8272/axion-dns/actions/workflows/ci.yml/badge.svg)](https://github.com/HuNTer8272/axion-dns/actions/workflows/ci.yml)
![Java 21](https://img.shields.io/badge/Java-21-orange)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

A DNS server written from scratch in Java 21, with no dependencies. It can answer authoritatively
from zone files, and it resolves everything else iteratively: it starts at the root servers and
follows referrals down the tree, the way Unbound or BIND do, rather than forwarding to Google or
Cloudflare. It validates DNSSEC all the way from the root trust anchor, and speaks plain DNS,
DNS over TLS and DNS over HTTPS.

**Quick start** (needs JDK 21):

```bash
git clone https://github.com/HuNTer8272/axion-dns.git && cd axion-dns
./mvnw verify                                        # build + 101 tests (mvnw.cmd on Windows)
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
- **In-flight deduplication.** When many clients ask the same uncached question at once, only one
  lookup goes out and they all share its answer. That saves upstream traffic and takes away the
  many identical queries a birthday-style spoofing attack needs.
- **Cache.** Thread-safe, size-bounded LRU. TTLs count down, and negative answers are cached too
  (an NXDOMAIN covers every type at that name), together with their DNSSEC proofs.
- **UDP and TCP** on the same port. UDP answers that don't fit are truncated with TC set, so the
  client retries over TCP (RFC 7766). EDNS(0) lets clients accept UDP answers larger than 512 bytes.
- **One virtual thread per query** (Java 21), so a slow recursive lookup never blocks other clients.

### Security

| Threat | Defence |
| --- | --- |
| Cache poisoning (Kaminsky attack) | Random 16-bit query IDs from `SecureRandom`, and a fresh random source port for every query. A reply counts only if it comes from the server asked and echoes the same question (RFC 5452). Identical queries in flight are merged, so there is only ever one to race. |
| Forged answers | DNSSEC validation: data from a signed zone must carry a valid signature that chains to the root trust anchor, or the client gets SERVFAIL instead. Stripped signatures and missing denial proofs are caught too. |
| Eavesdropping on queries | DNS over TLS and DNS over HTTPS, both as a server and to upstream resolvers. Certificates are checked against the host name. |
| Zone enumeration | AXFR only for clients on the transfer ACL (loopback by default). |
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
| `axion.server` | Sockets (UDP, TCP, TLS, HTTPS), query handling, zone transfers, rate limiting, and stats |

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
--transfer-acl WHO    who may AXFR a zone: loopback, private or any (default loopback)
--rate-limit QPS      UDP queries per second per client, 0 for none (default 50)
--cache-size N        maximum cached RRsets (default 10000)
--quiet               do not log each query
```

Query client (`axion query NAME [TYPE] [@SERVER]`): `-p PORT`, `--tcp`, `--tls`, `--https URL`,
`--ca FILE`, `--dnssec` (set DO), `--cd` (checking disabled), `--norec`. Type `AXFR` does a zone
transfer.

## Tests

101 JUnit 5 tests, run on Linux, Windows and macOS in CI:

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
