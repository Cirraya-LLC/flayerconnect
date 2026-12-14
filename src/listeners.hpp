#pragma once

#include "transport.hpp"

#include <asio/steady_timer.hpp>

namespace flayer {
// Own pending accepts and receives until cancellation completes. A stopped
// listener never dispatches a late completion to a replacement mapping.
class TcpListener : public std::enable_shared_from_this<TcpListener> {
public:
    using Handler = std::function<void(Tcp::socket, const Address&)>;
    TcpListener(Loop& io, const Endpoint& address);
    void start(Handler handler);
    void stop();

private:
    void accept();
    Tcp::acceptor acceptor_;
    asio::steady_timer retry_;
    Handler handler_;
};

class UdpListener : public std::enable_shared_from_this<UdpListener> {
public:
    using Handler = std::function<void(const Udp::endpoint&, std::span<const Byte>)>;
    UdpListener(Loop& io, const Endpoint& address, std::size_t capacity);
    void start(Handler handler);
    void stop();
    bool send(const Udp::endpoint& client, std::span<const Byte> bytes);

private:
    void receive();
    Udp::socket socket_;
    Udp::endpoint client_;
    Bytes buffer_;
    Handler handler_;
};
} // namespace flayer
