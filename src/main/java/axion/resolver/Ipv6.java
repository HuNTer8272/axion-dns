package axion.resolver;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;

import axion.protocol.RData;

/** Detects whether this machine can reach the IPv6 Internet, without sending a single packet. */
public final class Ipv6 {
    private Ipv6() {}

    /**
     * Connecting a UDP socket only asks the OS for a route; nothing goes on the wire. If the OS
     * picks a global IPv6 source address, there is a usable IPv6 route.
     */
    public static boolean available() {
        InetAddress probe = RData.AAAA.parse("2001:4860:4860::8888").address(); // any global address works
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(new InetSocketAddress(probe, 53));
            InetAddress local = socket.getLocalAddress();
            return local instanceof Inet6Address
                    && !local.isAnyLocalAddress() && !local.isLoopbackAddress() && !local.isLinkLocalAddress();
        } catch (IOException | UncheckedIOException e) {
            return false;
        }
    }
}
