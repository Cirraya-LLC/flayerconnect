#include "routes.hpp"
#include "overlay.hpp"

#include <algorithm>
#include <stdexcept>

namespace flayer {
namespace {
using Error = std::runtime_error;

bool conflict(const NetworkRoute& a, const NetworkRoute& b) {
    if (a.v4() != b.v4() || a.exit() != b.exit())
        return false;
    // The owner may share one LAN with several clients. Each client can
    // choose only one gateway for a given destination.
    if (a.exported && b.exported && a.peer != b.peer)
        return false;
    return a.prefix.matches(b.base()) || b.prefix.matches(a.base());
}

bool usable_prefix(const Source& prefix) {
    if (const auto* net = std::get_if<asio::ip::network_v4>(&prefix.network))
        return virtual_address(net->network()) && virtual_address(net->broadcast());
    const auto& v6 = std::get<asio::ip::network_v6>(prefix.network);
    return v6.prefix_length() >= 7 && virtual_address(v6.network());
}
} // namespace

bool NetworkRoute::exit() const {
    return std::visit([](const auto& net) { return net.prefix_length() == 0; }, prefix.network);
}

Address NetworkRoute::base() const {
    return std::visit([](const auto& net) { return Address{net.network()}; }, prefix.network);
}

std::string NetworkRoute::cidr() const {
    return std::visit([](const auto& net) { return net.to_string(); }, prefix.network);
}

NetworkRoute parse_network_route(std::string_view peer, const std::string& cidr, bool exported) {
    if (!overlay_node_name(peer) || cidr.find('/') == cidr.npos || cidr.contains('%'))
        throw Error("expected a peer and aligned network prefix");
    NetworkRoute result{std::string(peer), parse_source(cidr), exported};
    if (result.cidr() != cidr || (!result.exit() && !usable_prefix(result.prefix)))
        throw Error("use a canonical private IPv4, shared IPv4 or ULA prefix, or an explicit exit");
    return result;
}

void check_network_routes(const Overlay& network, const NetworkRoutes& routes) {
    if (routes.size() > max_network_routes)
        throw Error("too many network routes");
    for (auto current = routes.begin(); current != routes.end(); ++current) {
        const auto& route = *current;
        if (!network.peers.contains(route.peer))
            throw Error("unknown network route peer");
        if (std::none_of(network.local.begin(), network.local.end(),
                         [&](const Address& ip) { return ip.is_v4() == route.v4(); }))
            throw Error("route requires a local virtual address of the same family");
        if (std::any_of(routes.begin(), current, [&](const auto& r) { return conflict(r, route); }))
            throw Error("duplicate, overlapping or conflicting network routes");
        if (route.exit())
            continue;
        auto intersects = [&](const auto& ip) { return route.prefix.matches(ip); };
        if (std::ranges::any_of(network.local, intersects))
            throw Error("network prefix overlaps a local virtual address");
        for (const auto& [name, peer] : network.peers) {
            if (std::ranges::any_of(peer.addresses, intersects))
                throw Error("network prefix overlaps a virtual peer");
            for (const auto& link : peer.tunnel.links)
                if (intersects(link.bind.address) || intersects(link.peer.address))
                    throw Error("network prefix overlaps an underlay address");
        }
    }
}

bool route_granted(const Overlay& network, const NetworkRoute& route) {
    const auto peer = network.peers.find(route.peer);
    return peer != network.peers.end() && !peer->second.tunnel.device_revoked() &&
           (!network.managed || std::ranges::find(network.grants, route) != network.grants.end());
}
} // namespace flayer
