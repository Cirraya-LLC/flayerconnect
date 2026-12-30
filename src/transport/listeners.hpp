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

// Prepare every new bind before replacing handlers or closing a live port.
// Retained listeners are matched by address, even if the file is reordered.
template <class Listener, class Bind, class Handler>
void replace_listeners(std::map<ServiceId, std::shared_ptr<Listener>>& live, const Config& current,
                       const Config& next, Bind bind, Handler handler,
                       const std::function<void()>& install_permit) {
    using Ptr = std::shared_ptr<Listener>;
    std::map<Endpoint, Ptr> unused;
    for (const auto& [id, listener] : live)
        unused.emplace(current.services.at(id), listener);
    std::map<ServiceId, Ptr> staged;
    for (const auto& [id, address] : next.services) {
        auto existing = unused.extract(address);
        try {
            staged.emplace(id, existing.empty() ? bind(address) : std::move(existing.mapped()));
        } catch (const std::system_error& e) {
            throw std::runtime_error("cannot bind service " + std::to_string(id) + ": " + e.what());
        }
    }
    // A bind failure must not persist a new permit revision. Conversely, a
    // rejected permit must leave all existing handlers and sockets intact.
    install_permit();
    for (const auto& [id, listener] : staged)
        listener->start(handler(id));
    for (const auto& [address, listener] : unused)
        listener->stop();
    live.swap(staged);
}
} // namespace flayer
