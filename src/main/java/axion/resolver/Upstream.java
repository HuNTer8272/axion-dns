package axion.resolver;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;

import javax.net.ssl.SSLContext;

import axion.protocol.Message;

/** An upstream resolver to forward to, over plain DNS, DNS over TLS, or DNS over HTTPS. */
public interface Upstream {
    Message exchange(Message query) throws IOException;

    /** Plain DNS over UDP, with TCP fallback, to {@code server}. */
    static Upstream plain(InetSocketAddress server, Transport transport) {
        return new Upstream() {
            @Override
            public Message exchange(Message query) throws IOException {
                return transport.exchange(query, server);
            }

            @Override
            public String toString() {
                return server.getAddress().getHostAddress() + ":" + server.getPort();
            }
        };
    }

    /** DNS over TLS (RFC 7858) to {@code host}, whose certificate must match the name. */
    static Upstream tls(String host, int port, SSLContext context, Duration timeout) {
        TlsTransport transport = new TlsTransport(context, host, timeout);
        return new Upstream() {
            @Override
            public Message exchange(Message query) throws IOException {
                return transport.exchange(query, new InetSocketAddress(host, port));
            }

            @Override
            public String toString() {
                return "tls://" + host + ":" + port;
            }
        };
    }

    /** DNS over HTTPS (RFC 8484) to a URL such as {@code https://cloudflare-dns.com/dns-query}. */
    static Upstream https(URI uri, SSLContext context, Duration timeout) {
        HttpsTransport transport = new HttpsTransport(uri, context, timeout);
        return new Upstream() {
            @Override
            public Message exchange(Message query) throws IOException {
                return transport.exchange(query);
            }

            @Override
            public String toString() {
                return uri.toString();
            }
        };
    }
}
