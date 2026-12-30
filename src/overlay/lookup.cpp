#include "lookup.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace flayer {
namespace {
// Both automatic address allocators place the device slot in the low octet.
// Manually assigned addresses are supported too: compare the complete IP on
// every hit, and search only on collisions between distinct device slots.
unsigned bucket(const Address& ip) {
    return ip.is_v4() ? ip.to_v4().to_uint() & 255u : ip.to_v6().to_bytes().back();
}
} // namespace

bool NetworkLookup::Hosts::matches(const Address& ip) const {
    return ip == (ip.is_v4() ? addresses->front() : addresses->back());
}

NetworkLookup::NetworkLookup(const Overlay& network) {
    hosts_[0].addresses = &network.local;
    Slot slot = 0;
    for (const auto& [name, peer] : network.peers) {
        if (++slot >= hosts_.size())
            throw std::runtime_error("too many overlay peers");
        hosts_[slot].addresses = &peer.addresses;
        for (const auto& ip : peer.addresses) {
            auto& prior = index_[bucket(ip)];
            prior = !prior || prior == slot ? slot : collision;
        }
    }
    if (network.routes.empty())
        return;
    gateways_ = std::make_unique<Gateways>();
    for (const auto& route : network.routes) {
        if (!route_granted(network, route))
            continue;
        const auto peer = network.peers.find(route.peer);
        const auto id = static_cast<Slot>(std::distance(network.peers.begin(), peer) + 1);
        auto& res = route.exported ? gateways_->local[id] : gateways_->remote;
        if (route.exit()) {
            res.exits[route.v4() ? 0 : 1] = id;
        } else {
            const auto length = std::visit([](const auto& net) { return net.prefix_length(); },
                                           route.prefix.network);
            res.subnets.push_back({route.base(), length, id});
        }
    }
    auto order = [](Resources& r) { std::ranges::sort(r.subnets, {}, &Range::base); };
    order(gateways_->remote);
    for (auto& item : gateways_->local)
        order(item);
}

bool NetworkLookup::Range::matches(const Address& ip) const {
    if (base.is_v4() != ip.is_v4())
        return false;
    if (ip.is_v4()) {
        // /0 exits are separate. Do not accept the directed broadcast or
        // network address of a LAN. /31 links and /32 host routes have none.
        const auto diff = base.to_v4().to_uint() ^ ip.to_v4().to_uint();
        const auto host = UINT32_MAX >> (prefix - 1) >> 1;
        return diff <= host && (prefix >= 31 || (diff != 0 && diff != host));
    }
    const auto b = base.to_v6().to_bytes();
    const auto addr = ip.to_v6().to_bytes();
    const auto n = prefix / 8, rem = prefix % 8;
    return std::memcmp(b.data(), addr.data(), n) == 0 &&
           (!rem || ((b[n] ^ addr[n]) >> (8 - rem)) == 0);
}

bool NetworkLookup::exit_address(const Address& ip) {
    if (ip.is_v6())
        return !ip.to_v6().scope_id() && (ip.to_v6().to_bytes()[0] & 0xe0) == 0x20;
    const auto b = ip.to_v4().to_bytes();
    return b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254) &&
           !virtual_address(ip);
}

NetworkLookup::Slot NetworkLookup::Resources::find(const Address& ip) const {
    // Prefixes are disjoint by construction. At most the predecessor can
    // match. No strings, memory allocation or routing-table scan per packet.
    if (!subnets.empty()) {
        const auto it =
            std::upper_bound(subnets.begin(), subnets.end(), ip,
                             [](const Address& value, const Range& r) { return value < r.base; });
        if (it != subnets.begin() && std::prev(it)->matches(ip))
            return std::prev(it)->slot;
    }
    const auto fallback = exits[ip.is_v4() ? 0 : 1];
    return fallback && exit_address(ip) ? fallback : 0;
}

NetworkLookup::Slot NetworkLookup::host(const Address& ip) const {
    const auto slot = index_[bucket(ip)];
    if (slot != collision)
        return slot && hosts_[slot].matches(ip) ? slot : 0;
    for (Slot i = 1; i < hosts_.size() && hosts_[i].addresses; ++i)
        if (hosts_[i].matches(ip))
            return i;
    return 0;
}

NetworkLookup::Slot NetworkLookup::destination(const Address& ip) const {
    const auto peer = host(ip);
    return peer || !gateways_ ? peer : gateways_->remote.find(ip);
}

NetworkLookup::Slot NetworkLookup::select(const Address& local, const Address& remote) const {
    const auto peer = destination(remote);
    if (!peer || hosts_[0].matches(local))
        return peer;
    if (!gateways_)
        return 0;
    // Neither a route for a private LAN nor an exit grant authorizes
    // arbitrary transit from another peer or between the two resources.
    if ((exit_address(local) || exit_address(remote)) && !host(remote))
        return 0;
    return gateways_->local[peer].find(local);
}
} // namespace flayer
