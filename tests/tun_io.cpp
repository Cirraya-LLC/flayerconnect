#include "tun/routes.hpp"
#include "tun/tun.hpp"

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

void subnet_routes() {
    Pair pair;
    Loop loop;
    const auto ip = [](auto literal) { return asio::ip::make_address(literal); };
    TunSettings settings;
    settings.local = {ip("100.80.0.1"), ip("fd01::1")};
    settings.peers = {ip("100.80.0.2"), ip("fd01::2")};
    settings.exit_v4 = settings.exit_v6 = true;
    settings.prefixes = {parse_source("10.25.0.0/16"), parse_source("fd02:1234::/61"),
                         parse_source("172.27.5.1/32"), parse_source("fd03::1/128")};
    auto open = [&](const TunSettings& cfg) {
        return open_tun(loop, cfg, pair.fd[0], [](Packet) {});
    };
    auto tun = open(settings);
    for (auto literal : {"10.25.17.1", "fd02:1234:0:7::5", "172.27.5.1", "fd03::1"}) {
        bool rejected = false;
        try {
            tun->add_peers({ip(literal)});
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        require(rejected, "live peer displaced a subnet");
    }
    tun->add_peers({ip("10.26.0.1"), ip("fd02:1234:0:8::5")});
    auto reject = [&](const TunSettings& cfg) {
        try {
            open(cfg);
        } catch (const std::invalid_argument&) {
            return;
        }
        throw std::runtime_error("accepted ambiguous or invalid subnet");
    };
    for (auto subnet :
         {"100.80.0.0/24", "fd01::/64", "10.25.0.0/28", "10.0.0.0/8", "fd02:1234:0:6::/80",
          "192.168.0.0/14", "fc00::/6", "0.0.0.0/0", "::/0", "192.0.2.1/32", "2001:db8::/32"}) {
        auto bad = settings;
        bad.prefixes.push_back(parse_source(subnet));
        reject(bad);
    }
    auto v4 = settings;
    v4.local.pop_back();
    v4.peers.pop_back();
    v4.prefixes.clear();
    reject(v4);
    v4.exit_v6 = false;
    v4.prefixes.push_back(parse_source("fd04::/64"));
    reject(v4);
    v4.prefixes = {{asio::ip::make_network_v4("10.1.2.3/16")}};
    reject(v4);
    auto two_sources = settings;
    two_sources.local.push_back(ip("100.80.0.3"));
    reject(two_sources);

    // Exercise the shared route dump conflict policy without touching real
    // addresses or requiring native TUN privileges.
    require(tun_detail::mask_bits({}) == 0 && tun_detail::mask_bits(Bytes{0xff, 0xe0}) == 11 &&
                tun_detail::mask_bits(Bytes{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf8}) ==
                    61 &&
                tun_detail::mask_bits(Bytes(16, 0xff)) == 128,
            "incorrect route netmask length");
    const auto targets = tun_detail::checked_settings(settings);
    auto conflict = [&](const char* address, unsigned short bits, bool direct = false) {
        try {
            targets.check(ip(address), bits, direct);
        } catch (const std::runtime_error&) {
            return;
        }
        throw std::runtime_error("missed a conflicting system route");
    };
    conflict("100.80.0.2", 32);
    conflict("fd01::1", 128);
    conflict("10.25.0.0", 16);
    conflict("10.25.31.1", 32);
    conflict("10.0.0.0", 8, true);
    conflict("10.24.1.3", 15, true);
    conflict("fd02:1234::", 61);
    conflict("fd02:1234:0:5::", 64);
    conflict("fd02::", 16, true);
    conflict("fd02:1234:0:9::1", 60, true);
    targets.check(ip("0.0.0.0"), 0, true);
    targets.check(ip("::"), 0, true);
    targets.check(ip("10.0.0.0"), 8);
    targets.check(ip("fd02::"), 16);
    targets.check(ip("10.24.0.0"), 16, true);
    targets.check(ip("fd02:1234:0:8::"), 64, true);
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
    require(loop.run_one_for(1s), "timed out waiting for packet burst");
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

void bounded_reads() {
    Pair pair;
    Loop loop;
    unsigned delivered = 0;
    auto tun = open_tun(loop, {}, pair.fd[0], [&](Packet packet) {
        require(packet.back() == delivered, "burst reordered");
        ++delivered;
    });
    for (Byte sequence = 0; sequence < 10; ++sequence)
        pair.inject(Bytes{0x45, sequence});
    require(loop.run_one_for(1s) && delivered > 1 && delivered < 10,
            "burst did not yield to other callbacks");
    require(loop.run_one_for(1s) && delivered == 10, "burst tail stalled");
}

void backpressure() {
    Pair pair;
    Loop loop;
    TunSettings settings;
    settings.mtu = 1500;
    std::unique_ptr<Tun> tun;
    unsigned delivered = 0;
    tun = open_tun(loop, settings, pair.fd[0], [&](Packet) {
        ++delivered;
        tun.reset();
    });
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
    pair.inject(next);
    loop.run_for(1s);
    require(!tun && loop.stopped() && delivered == 1, "destruction inside callback leaked a read");
}
} // namespace

int main() {
    try {
        guards();
        route_updates();
        subnet_routes();
        packets();
        bounded_reads();
        backpressure();
    } catch (const std::exception& e) {
        std::cerr << "tun_io: " << e.what() << '\n';
        return 1;
    }
}
