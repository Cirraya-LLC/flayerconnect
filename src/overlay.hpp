#pragma once

#include "config.hpp"
#include "managed.hpp"

namespace flayer {
struct OverlayPeer {
    std::vector<Address> addresses;
    Config tunnel;
};

struct Overlay {
    std::string id, node, interface = "auto";
    unsigned mtu = 1280;
    std::vector<Address> local;
    std::map<std::string, OverlayPeer> peers;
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
