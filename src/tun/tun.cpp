#include "tun.hpp"
#include "overlay/overlay.hpp"
#include "routes.hpp"

#include <asio/posix/stream_descriptor.hpp>

#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#if defined(__linux__)
#include <sys/epoll.h>
#elif defined(__APPLE__)
#include <sys/uio.h>
#endif

#include <algorithm>
#include <array>
#include <optional>

namespace flayer {
namespace {
using namespace tun_detail;
using Receive = std::function<void(Packet)>;

Fd adapter(int inherited) {
    Fd copy(::fcntl(inherited, F_DUPFD_CLOEXEC, 3), "duplicate TUN adapter");
    int type{};
    socklen_t length = sizeof(type);
    auto unnamed = [&](auto inspect) {
        sockaddr_un address{};
        socklen_t size = sizeof(address);
        if (inspect(copy.fd, reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
            address.sun_family != AF_UNIX)
            return false;
#if defined(__linux__)
        // Even an all-zero name can designate a bound abstract socket.
        return size == offsetof(sockaddr_un, sun_path);
#else
        return size <= sizeof(address) &&
               std::ranges::all_of(address.sun_path, [](char c) { return c == 0; });
#endif
    };
    if (::getsockopt(copy.fd, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_DGRAM ||
        !unnamed(::getsockname) || !unnamed(::getpeername))
        throw std::invalid_argument(
            "TUN adapter requires a connected AF_UNIX SOCK_DGRAM socketpair");
    return copy;
}

// A weak wait also lets the owner tear down a pending read immediately.
class Channel final : public std::enable_shared_from_this<Channel> {
public:
    Channel(Loop& loop, Fd handle, bool adapter, unsigned mtu, Receive receive)
        : descriptor_(loop), packet_fd_(handle.fd), adapter_(adapter), mtu_(mtu),
          receive_(std::move(receive)) {
#if defined(__linux__)
        if (adapter_) {
            // Older Asio reactors set O_NONBLOCK even on async_wait. dup()
            // shares file status flags with the caller, so register a private
            // epoll watch and use MSG_DONTWAIT on the socket itself.
            Fd watch(::epoll_create1(EPOLL_CLOEXEC), "create TUN adapter watch");
            epoll_event event{};
            event.events = EPOLLIN;
            if (::epoll_ctl(watch.fd, EPOLL_CTL_ADD, packet_fd_, &event) != 0)
                failed("watch TUN adapter");
            adapter_socket_.emplace(std::move(handle));
            descriptor_.assign(watch.fd);
            watch.fd = -1;
            return;
        }
#endif
        descriptor_.assign(handle.fd);
        handle.fd = -1;
    }

    void listen() {
        descriptor_.async_wait(asio::posix::descriptor_base::wait_read,
                               [weak = weak_from_this()](const Error& error) {
                                   if (auto self = weak.lock()) {
                                       if (error)
                                           throw std::system_error(error, "wait for TUN packet");
                                       self->read();
                                       if (!self->stopped_)
                                           self->listen();
                                   }
                               });
    }

    // A receive callback may destroy the interface in the middle of a burst.
    void stop() noexcept { stopped_ = true; }

    bool send(Packet packet) {
        if (packet.empty() || packet.size() > mtu_)
            return false;
        const auto version = packet.front() >> 4;
        if (version != 4 && version != 6)
            return false;
        const int fd = packet_fd_;
        const auto size = static_cast<ssize_t>(packet.size());
        if (adapter_)
            return ::send(fd, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL) == size;
#if defined(__APPLE__)
        // Darwin utun expects a 32-bit address family in network byte order.
        auto family = htonl(version == 4 ? AF_INET : AF_INET6);
        iovec parts[] = {{&family, sizeof(family)},
                         { const_cast<Byte*>(packet.data()),
                           packet.size() }};
        return ::writev(fd, parts, 2) == size + static_cast<ssize_t>(sizeof(family));
#else
        return ::write(fd, packet.data(), packet.size()) == size;
#endif
    }

private:
    void read() {
        const int fd = packet_fd_;
#if defined(__linux__)
        if (adapter_) {
            epoll_event event{};
            const auto ready = ::epoll_wait(descriptor_.native_handle(), &event, 1, 0);
            if (ready < 0 && errno != EINTR)
                failed("poll TUN adapter");
            if (ready <= 0)
                return;
            if (!(event.events & EPOLLIN))
                throw std::runtime_error("TUN adapter disconnected");
        }
#endif
        for (unsigned i = 0; i < overlay_receive_burst && !stopped_; ++i)
            if (!read_one(fd))
                break;
    }

    bool read_one(int fd) {
        // Leave one byte beyond the maximum legal datagram to detect truncation.
        const auto n = adapter_ ? ::recv(fd, input_.data(), input_.size(), MSG_DONTWAIT)
                                : ::read(fd, input_.data(), input_.size());
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return false;
            failed("read TUN packet");
        }
        if (!n && !adapter_)
            throw std::runtime_error("TUN interface closed");
        Packet packet(input_.data(), static_cast<std::size_t>(n));
#if defined(__APPLE__)
        if (!adapter_) {
            std::uint32_t family{};
            if (packet.size() <= sizeof(family))
                return true;
            std::memcpy(&family, packet.data(), sizeof(family));
            packet = packet.subspan(sizeof(family));
            const auto version = packet.front() >> 4;
            if (!((version == 4 && ntohl(family) == AF_INET) ||
                  (version == 6 && ntohl(family) == AF_INET6)))
                return true;
        }
#endif
        if (!packet.empty() && packet.size() <= mtu_)
            receive_(packet);
        return true;
    }

    asio::posix::stream_descriptor descriptor_;
    int packet_fd_;
#if defined(__linux__)
    std::optional<Fd> adapter_socket_;
#endif
    bool adapter_;
    bool stopped_{};
    unsigned mtu_;
    Receive receive_;
    std::array<Byte, 1500 + sizeof(std::uint32_t) + 1> input_{};
};

class Interface final : public Tun {
public:
    Interface(std::string name, std::shared_ptr<Channel> channel, unsigned index,
              const TunSettings& settings)
        : name_(std::move(name)), channel_(std::move(channel)), index_(index),
          local_(settings.local), peers_(settings.peers), prefixes_(settings.prefixes) {
#if defined(__linux__)
        if (index_)
            exit_rules_.install(index_, settings);
#endif
    }
    ~Interface() override { channel_->stop(); }
    std::string_view name() const override { return name_; }
    bool write(Packet packet) override { return channel_->send(packet); }
    void add_peers(const std::vector<Address>& peers) override {
        if (peers.empty())
            return;
        auto next = peers_;
        next.insert(next.end(), peers.begin(), peers.end());
        checked_addresses(local_, next, prefixes_);
        if (index_) {
            if (::if_nametoindex(name_.c_str()) != index_)
                throw std::runtime_error("TUN interface changed, restart this node");
            extend_routes(index_, peers);
        }
        peers_.swap(next);
    }

private:
    std::string name_;
    std::shared_ptr<Channel> channel_;
    unsigned index_;
    std::vector<Address> local_, peers_;
    std::vector<Source> prefixes_;
#if defined(__linux__)
    ExitRules exit_rules_;
#endif
};
} // namespace

std::unique_ptr<Tun> open_tun(Loop& loop, const TunSettings& settings, int inherited_fd,
                              std::function<void(std::span<const Byte>)> on_packet) {
    if (!on_packet || settings.mtu < 1280 || settings.mtu > 1500 || inherited_fd < -1 ||
        !tun_name(settings.name))
        throw std::invalid_argument("invalid TUN parameters");
    if (inherited_fd >= 0 && (!settings.prefixes.empty() || settings.exit_v4 || settings.exit_v6))
        checked_settings(settings);
    std::string name = "socketpair";
    unsigned index = 0;
    auto handle = inherited_fd >= 0 ? adapter(inherited_fd) : native_tun(settings, name, index);
    auto state = std::make_shared<Channel>(loop, std::move(handle), inherited_fd >= 0, settings.mtu,
                                           std::move(on_packet));
    auto interface = std::make_unique<Interface>(std::move(name), state, index, settings);
    state->listen();
    return interface;
}
} // namespace flayer
