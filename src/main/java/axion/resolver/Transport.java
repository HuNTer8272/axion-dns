package axion.resolver;

import java.io.IOException;
import java.net.InetSocketAddress;

import axion.protocol.Message;

/** Sends one query to one server and returns its matching response. Tests swap in an in-memory network. */
public interface Transport {
    Message exchange(Message query, InetSocketAddress server) throws IOException;
}
