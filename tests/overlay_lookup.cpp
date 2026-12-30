#include "overlay/lookup.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <stdexcept>

namespace {
using namespace flayer;
using asio::ip::address_v4;
using asio::ip::address_v6;

void require(bool valid, const char* detail) {
    if (!valid)
        throw std::runtime_error(detail);
}

Overlay pair() {
    Overlay net;
    net.local = {parse_ip("100.80.0.1"), parse_ip("fd42::1")};
    net.peers["west"].addresses = {parse_ip("100.80.0.2"), parse_ip("fd42::2")};
    return net;
}

void host_collisions() {
    Overlay net;
    net.local = {parse_ip("100.80.0.1"), parse_ip("fd42::1")};
    // A valid hand-written roster may use the same low byte for every host.
    for (std::size_t i = 1; i < max_network_nodes; ++i) {
        const auto number = std::to_string(i);
        net.peers["n" + number].addresses = {parse_ip("172.18." + number + ".1"),
                                             parse_ip("fd42:" + number + "::1")};
    }
    NetworkLookup table(net);
    unsigned slot = 0;
    for (const auto& [name, peer] : net.peers) {
        ++slot;
        for (unsigned family = 0; family < 2; ++family) {
            const auto& remote = peer.addresses[family];
            require(table.select(net.local[family], remote) == slot, "wrong host on collision");
            require(!table.select(remote, remote), "accepted spoofed local source");
        }
    }
    require(!table.destination(parse_ip("172.18.128.1")), "IPv4 collision miss");
    require(!table.destination(parse_ip("fd42:1000::1")), "IPv6 collision miss");
}

void masks() {
    auto net = pair();
    for (unsigned bits = 8; bits <= 32; ++bits) {
        net.routes = {parse_network_route("west", "10.0.0.0/" + std::to_string(bits), false)};
        check_network_routes(net, net.routes);
        const NetworkLookup table(net);
        const auto width = 1u << (32 - bits);
        constexpr std::uint32_t base = 0x0a000000;
        for (auto n : {0u, 1u, width / 2, width - 1, width}) {
            const bool expected = n < width && (bits >= 31 || (n && n + 1 != width));
            require(table.destination(address_v4(base + n)) == unsigned(expected), "IPv4 mask");
        }
    }
    // Toggle each bit independently, including the final bit of a /128.
    for (unsigned bits = 8; bits <= 128; ++bits) {
        net.routes = {parse_network_route("west", "fc00::/" + std::to_string(bits), false)};
        check_network_routes(net, net.routes);
        const NetworkLookup table(net);
        const auto& source = net.routes.front().prefix;
        for (unsigned bit = 0; bit < 128; ++bit) {
            address_v6::bytes_type bytes{0xfc};
            bytes[bit / 8] ^= static_cast<std::uint8_t>(0x80u >> (bit % 8));
            const Address ip = address_v6(bytes);
            require(table.destination(ip) == unsigned(source.matches(ip)), "IPv6 mask");
        }
        require(table.destination(parse_ip("fc00::")) == 1, "IPv6 network base");
    }
}

void grant_intersection() {
    auto net = pair();
    net.managed.emplace();
    net.peers["east"].addresses = {parse_ip("100.80.0.3"), parse_ip("fd42::3")};
    for (std::size_t i = 0; i < max_network_routes; ++i) {
        const auto cidr = "10.8." + std::to_string(i) + ".0/24";
        net.routes.push_back(parse_network_route(i % 2 ? "east" : "west", cidr, false));
        if (i % 3)
            net.grants.push_back(net.routes.back());
    }
    std::ranges::reverse(net.routes);
    check_network_routes(net, net.routes);
    const NetworkLookup table(net);
    for (std::size_t i = 0; i < max_network_routes; ++i) {
        const auto ip = parse_ip("10.8." + std::to_string(i) + ".42");
        const auto slot = i % 3 == 0 ? 0 : i % 2 ? 1 : 2;
        require(table.select(net.local.front(), ip) == slot, "wrong gateway or grant");
    }
    require(!table.destination(parse_ip("10.8.200.1")), "matched beyond final grant");
}
} // namespace

int main() try {
    host_collisions();
    masks();
    grant_intersection();
    std::cout << "Overlay host, prefix and grant lookup passed\n";
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
