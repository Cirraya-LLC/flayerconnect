#include "listeners.hpp"

namespace flayer {
TcpListener::TcpListener(Loop& io, const Endpoint& address)
    : acceptor_(io, tcp_endpoint(address)), retry_(io) {}

void TcpListener::start(Handler handler) {
    const bool active = bool(handler_);
    handler_ = std::move(handler);
    if (!active)
        accept();
}

void TcpListener::stop() {
    Error ignored;
    acceptor_.close(ignored);
    retry_.cancel();
    handler_ = {};
}

void TcpListener::accept() {
    acceptor_.async_accept([this, keep = shared_from_this()](Error ec, Tcp::socket socket) {
        if (!acceptor_.is_open())
            return;
        if (ec) {
            // A process at its file-descriptor limit must not spin on accept.
            retry_.expires_after(Millis{100});
            retry_.async_wait([this, keep](Error error) {
                if (!error && acceptor_.is_open())
                    accept();
            });
            return;
        }
        const auto client = socket.remote_endpoint(ec);
        if (!ec)
            handler_(std::move(socket), client.address());
        accept();
    });
}

UdpListener::UdpListener(Loop& io, const Endpoint& address, std::size_t capacity)
    : socket_(io, udp_endpoint(address)), buffer_(capacity + 1) {
    socket_.non_blocking(true);
}

void UdpListener::start(Handler handler) {
    const bool active = bool(handler_);
    handler_ = std::move(handler);
    if (!active)
        receive();
}

void UdpListener::stop() {
    Error ignored;
    socket_.close(ignored);
    handler_ = {};
}

void UdpListener::receive() {
    socket_.async_receive_from(asio::buffer(buffer_), client_,
                               [this, keep = shared_from_this()](Error ec, std::size_t n) {
                                   if (!socket_.is_open())
                                       return;
                                   // A spare byte lets the handler reject a truncated datagram as
                                   // oversized.
                                   if (!ec)
                                       handler_(client_, std::span(buffer_).first(n));
                                   receive();
                               });
}

bool UdpListener::send(const Udp::endpoint& client, std::span<const Byte> bytes) {
    Error ec;
    const auto n = socket_.send_to(asio::buffer(bytes.data(), bytes.size()), client, 0, ec);
    return !ec && n == bytes.size();
}
} // namespace flayer
