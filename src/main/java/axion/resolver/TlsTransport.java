package axion.resolver;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

import axion.protocol.Message;

/**
 * DNS over TLS (RFC 7858): the same length-prefixed messages as DNS over TCP, inside TLS on
 * port 853. The server's certificate is checked against {@code serverName}, so a network
 * attacker can neither read the query nor answer it.
 */
public final class TlsTransport implements Transport {
    private final SSLContext context;
    private final String serverName;
    private final Duration timeout;

    public TlsTransport(SSLContext context, String serverName, Duration timeout) {
        this.context = context;
        this.serverName = serverName;
        this.timeout = timeout;
    }

    @Override
    public Message exchange(Message query, InetSocketAddress server) throws IOException {
        int millis = (int) timeout.toMillis();
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket()) {
            socket.connect(server, millis);
            socket.setSoTimeout(millis);
            SSLParameters params = socket.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS"); // check the certificate names this server
            if (!isIpLiteral(serverName)) params.setServerNames(List.of(new SNIHostName(serverName)));
            socket.setSSLParameters(params);
            socket.startHandshake();
            return NetworkTransport.overStream(socket, query, "tls://" + serverName);
        }
    }

    private static boolean isIpLiteral(String host) {
        return host.indexOf(':') >= 0 || host.matches("[0-9.]+");
    }
}
