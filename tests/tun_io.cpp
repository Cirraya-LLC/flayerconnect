#include "tun.hpp"

#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <iostream>

namespace {
using namespace flayer;
using namespace std::chrono_literals;
using Packet = std::span<const Byte>;

void require(bool ok, const char* context) {
    if (!ok)
        throw std::runtime_error(context);
}

struct Pair {
    int fd[2]{};
    explicit Pair(int type = SOCK_DGRAM) {
        require(::socketpair(AF_UNIX, type, 0, fd) == 0, "socketpair");
    }
    ~Pair() {
        for (int handle : fd)
            if (handle >= 0)
                ::close(handle);
    }

    void inject(Packet packet) const {
        const auto n = ::send(fd[1], packet.data(), packet.size(), MSG_DONTWAIT);
        require(n == static_cast<ssize_t>(packet.size()), "adapter inject");
    }
    Bytes take() const {
        std::array<Byte, 2048> input{};
        const auto n = ::recv(fd[1], input.data(), input.size(), MSG_DONTWAIT);
        require(n > 0, "missing adapter datagram");
        return {input.begin(), input.begin() + n};
    }
};

void guards() {
    Loop loop;
    const auto rejected = [&](int fd, const TunSettings& settings = {}) {
        try {
            open_tun(loop, settings, fd, [](Packet) {});
        } catch (const std::invalid_argument&) {
            return;
        }
        throw std::runtime_error("accepted invalid adapter");
    };
    Pair stream(SOCK_STREAM);
    rejected(stream.fd[0]);
    const int unconnected = ::socket(AF_UNIX, SOCK_DGRAM, 0);
    require(unconnected >= 0, "create unconnected socket");
    rejected(unconnected);
    require(::close(unconnected) == 0, "rejection closed caller's descriptor");
    Pair pair;
    TunSettings settings;
    settings.name = "flayer%d";
    rejected(pair.fd[0], settings);
    settings.name = "auto";
    settings.mtu = 1279;
    rejected(pair.fd[0], settings);
    settings.mtu = 1501;
    rejected(pair.fd[0], settings);
    rejected(-2);
}

void route_updates() {
    Pair pair;
    Loop loop;
    TunSettings settings;
    const auto ip = [](auto literal) { return asio::ip::make_address(literal); };
    const auto local = ip("100.80.0.1"), peer = ip("100.80.0.2"), other = ip("100.80.0.3");
    settings.local = {local};
    auto tun = open_tun(loop, settings, pair.fd[0], [](Packet) {});
    auto reject = [&](const std::vector<Address>& hosts) {
        try {
            tun->add_peers(hosts);
        } catch (const std::invalid_argument&) {
            return;
        }
        throw std::runtime_error("accepted invalid peer addition");
    };
    tun->add_peers({});
    reject({peer, peer});
    reject({peer, local});
    reject({peer, ip("fd01::2")});
    reject({peer, ip("192.0.2.2")});
    tun->add_peers({peer});
    reject({other, peer});
    tun->add_peers({other});
    reject({peer});
    reject({other});
}

void packets() {
    Pair pair;
    Loop loop;
    const int flags = ::fcntl(pair.fd[0], F_GETFL);
    require(flags >= 0, "read original flags");
    std::vector<Bytes> received;
    auto tun = open_tun(loop, {}, pair.fd[0], [&](Packet packet) {
        received.emplace_back(packet.begin(), packet.end());
    });
    require(::fcntl(pair.fd[0], F_GETFL) == flags, "adapter changed file status flags");
    const Bytes ipv4(20, 0x45), ipv6(1280, 0x60);
    pair.inject(ipv4);
    pair.inject(ipv6);
    require(loop.run_one_for(1s) && loop.run_one_for(1s), "timed out waiting for packets");
    require(received == std::vector<Bytes>{ipv4, ipv6}, "packet framing or order changed");
    require(tun->write(ipv6) && pair.take() == ipv6, "IPv6 write changed");
    require(tun->write(ipv4) && pair.take() == ipv4, "IPv4 write changed");
    require(!tun->write({}) && !tun->write(Bytes(21, 0x55)) && !tun->write(Bytes(1281, 0x45)),
            "accepted invalid adapter write");

    for (const auto length : {0u, 1281u, 1800u}) {
        pair.inject(Bytes(length, 0x45));
        require(loop.run_one_for(1s) == 1, "invalid packet stalled adapter");
        require(received.size() == 2, "empty or truncated datagram delivered");
    }
    pair.inject(ipv4);
    require(loop.run_one_for(1s) && received.size() == 3 && received.back() == ipv4,
            "adapter failed after oversize datagram");

    pair.inject(ipv6);
    tun.reset();
    loop.run_for(1s);
    require(loop.stopped() && received.size() == 3, "stale read after adapter destruction");
    require(::fcntl(pair.fd[0], F_GETFL) == flags, "adapter took ownership of caller's fd");
}

void backpressure() {
    Pair pair;
    Loop loop;
    TunSettings settings;
    settings.mtu = 1500;
    std::unique_ptr<Tun> tun;
    tun = open_tun(loop, settings, pair.fd[0], [&](Packet) { tun.reset(); });
    // Closing the caller's fd must not cancel the driver's independent copy.
    require(::close(pair.fd[0]) == 0, "close caller's fd");
    pair.fd[0] = -1;
    const Bytes packet(1500, 0x60);
    unsigned count{};
    while (count < 16384 && tun->write(packet))
        ++count;
    require(count && count < 16384, "adapter did not signal backpressure");
    for (unsigned i = 0; i < count; ++i)
        require(pair.take() == packet, "partial write under backpressure");
    loop.poll();
    const Bytes next(20, 0x45);
    require(tun->write(next) && pair.take() == next, "stale queued write after backpressure");
    pair.inject(packet);
    loop.run_for(1s);
    require(!tun && loop.stopped(), "destruction inside callback leaked a read");
}
} // namespace

int main() {
    try {
        guards();
        route_updates();
        packets();
        backpressure();
    } catch (const std::exception& e) {
        std::cerr << "tun_io: " << e.what() << '\n';
        return 1;
    }
}
