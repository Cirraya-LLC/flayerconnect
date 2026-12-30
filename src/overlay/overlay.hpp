#pragma once

#include "config/config.hpp"
#include "control/managed.hpp"
#include "dns.hpp"
#include "routes.hpp"

namespace flayer {
inline constexpr std::size_t max_network_nodes = 32;

struct OverlayPeer {
    std::vector<Address> addresses;
    Config tunnel;
};

struct Overlay {
    std::string id, node, interface = "auto";
    unsigned mtu = 1280;
    std::vector<Address> local;
    std::map<std::string, OverlayPeer> peers;
    // Local intent and signed authority are separate. A controller cannot
    // install kernel routes, start listeners or enable a gateway remotely.
    NetworkRoutes routes, grants;
    std::optional<NetworkDnsSettings> dns;
    bool external_routes{};
    // Retain the verified local input so membership renewals cannot start
    // using partially edited routes or DNS settings on disk.
    std::shared_ptr<const std::string> local_plan;
    std::optional<ManagedLease> managed;
    const ManagedLease& membership() const;
};

void bind_overlay_peer(const Overlay&, OverlayPeer&);
bool virtual_address(const Address&);
std::string overlay_file_name(std::string_view);
bool overlay_node_name(std::string_view);
bool tun_name(std::string_view);
bool native_tun_name(std::string_view);
// An overlay is one level deep. Peer files cannot include another network.
Config load_overlay_peer(const std::filesystem::path&);
Config read_overlay(std::istream&, const std::filesystem::path& root, std::size_t line);
} // namespace flayer
