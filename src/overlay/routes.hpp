#pragma once

#include "config/config.hpp"

namespace flayer {
// A grant is directed. "export" means this host owns the resource and
// "route" means this host is a client. A /0 is an explicit exit grant.
struct NetworkRoute {
    std::string peer;
    Source prefix;
    bool exported{};

    bool v4() const { return prefix.network.index() == 0; }
    bool exit() const;
    Address base() const;
    std::string cidr() const;
    bool operator==(const NetworkRoute& other) const {
        return exported == other.exported && peer == other.peer &&
               prefix.network == other.prefix.network;
    }
};

using NetworkRoutes = std::vector<NetworkRoute>;
inline constexpr std::size_t max_network_routes = 128;

NetworkRoute parse_network_route(std::string_view peer, const std::string& cidr, bool exported);
void check_network_routes(const Overlay&, const NetworkRoutes&);
bool route_granted(const Overlay&, const NetworkRoute&);
} // namespace flayer
