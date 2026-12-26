package axion.resolver;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import javax.net.ssl.SSLContext;

import axion.protocol.Message;
import axion.protocol.MessageFormatException;

/**
 * DNS over HTTPS (RFC 8484): the wire-format message is POSTed as {@code application/dns-message}.
 * Uses HTTP/2 when the server offers it, as the RFC recommends.
 */
public final class HttpsTransport {
    public static final String MEDIA_TYPE = "application/dns-message";

    private final URI uri;
    private final HttpClient client;
    private final Duration timeout;

    public HttpsTransport(URI uri, SSLContext context, Duration timeout) {
        if (!"https".equalsIgnoreCase(uri.getScheme())) throw new IllegalArgumentException("DoH needs an https:// URL");
        this.uri = uri;
        this.timeout = timeout;
        this.client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_2)
                .sslContext(context)
                .connectTimeout(timeout)
                .build();
    }

    public Message exchange(Message query) throws IOException {
        // RFC 8484 §4.1: use ID 0 so identical queries are cacheable by HTTP caches.
        Message wire = query.toBuilder().id(0).build();
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .header("Content-Type", MEDIA_TYPE)
                .header("Accept", MEDIA_TYPE)
                .POST(HttpRequest.BodyPublishers.ofByteArray(wire.encode()))
                .build();
        HttpResponse<byte[]> response;
        try {
            response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
        if (response.statusCode() != 200) throw new IOException(uri + " answered HTTP " + response.statusCode());
        String type = response.headers().firstValue("Content-Type").orElse("");
        if (!type.startsWith(MEDIA_TYPE)) throw new IOException(uri + " answered with " + type + ", not " + MEDIA_TYPE);
        Message answer;
        try {
            answer = Message.parse(response.body());
        } catch (MessageFormatException e) {
            throw new IOException("malformed response from " + uri + ": " + e.getMessage(), e);
        }
        if (!NetworkTransport.matches(wire, answer)) throw new IOException("response from " + uri + " does not match the query");
        return answer.toBuilder().id(query.id()).build(); // restore the caller's ID
    }
}
