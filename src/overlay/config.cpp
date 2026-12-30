#include "local.hpp"
#include "overlay.hpp"
#include "security/device.hpp"

#include <algorithm>
#include <charconv>
#include <set>
#include <sstream>
#include <stdexcept>

namespace flayer {
bool virtual_address(const Address& ip) {
    if (ip.is_v6())
        return !ip.to_v6().scope_id() && (ip.to_v6().to_bytes()[0] & 0xfe) == 0xfc;
    const auto b = ip.to_v4().to_bytes();
    return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
           (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
}

bool tun_name(std::string_view name) {
    if (name == "auto")
        return true;
    if (name.starts_with("flayer"))
        name.remove_prefix(6);
    else if (name.starts_with("utun") && name.size() > 4)
        name.remove_prefix(4);
    else
        return false;
    return name.size() <= 9 && name.find_first_not_of("0123456789") == name.npos;
}

// Portable plans may be checked on another OS. Only runtime and local
// diagnostics require an interface name suitable for this host.
bool native_tun_name(std::string_view name) {
#if defined(__APPLE__)
    return name == "auto" || (name.starts_with("utun") && tun_name(name));
#elif defined(__linux__)
    return name == "auto" || (name.starts_with("flayer") && tun_name(name));
#else
    (void)name;
    return false;
#endif
}

std::string overlay_file_name(std::string_view name) {
    std::string folded(name);
    for (auto& c : folded)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    return folded;
}

bool overlay_node_name(std::string_view name) {
    return !name.empty() && name.size() <= 40 && std::ranges::all_of(name, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '-';
    });
}

namespace {
using Error = std::runtime_error;
void address(std::vector<Address>& list, std::string_view text, std::set<Address>& seen) {
    const auto ip = parse_ip(text);
    if (text.contains('%') || !virtual_address(ip))
        throw Error("expected a private IPv4, shared 100.64/10 or IPv6 ULA address");
    if (!seen.insert(ip).second)
        throw Error("duplicate virtual address");
    if (std::ranges::any_of(list, [&](const auto& other) { return other.is_v4() == ip.is_v4(); }))
        throw Error("only one virtual address per family is supported");
    list.insert(ip.is_v4() ? list.begin() : list.end(), ip);
}

std::string addresses(const std::vector<Address>& list) {
    std::string text;
    for (const auto& ip : list)
        text += " " + ip.to_string();
    return text;
}

// The virtual network and both host assignments are authenticated in role
// order. Local interface names, paths and peer aliases remain local choices.
void bind_peers(Overlay& network, const std::filesystem::path& root,
                const std::set<Address>& seen) {
    std::set<PortKey> listeners;
    std::set<std::string> pins;
    std::set<std::string> names{overlay_file_name(network.node)};
    for (auto& [name, peer] : network.peers) {
        try {
            if (!names.insert(overlay_file_name(name)).second)
                throw Error("node names must be distinct even ignoring ASCII case");
            if (peer.addresses.size() != network.local.size() ||
                peer.addresses.front().is_v4() != network.local.front().is_v4())
                throw Error("virtual address families must match the local host");
            const auto path = root / (name + ".conf");
            if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path)))
                throw Error("expected a regular peer config in the node directory");
            auto& cfg = peer.tunnel;
            cfg = load_overlay_peer(path);
            if (!cfg.device_revoked() && !pins.insert(cfg.peer_key).second)
                throw Error("duplicate peer public key");
            for (const auto& link : cfg.links) {
                if (link.bind.address.is_unspecified() || seen.contains(link.bind.address) ||
                    seen.contains(link.peer.address))
                    throw Error("use specific underlay addresses outside the virtual hosts");
                if (link.bind.port && !listeners.emplace(cfg.outer(), link.bind).second)
                    throw Error("network peers cannot share a local listening socket");
            }
            bind_overlay_peer(network, peer);
        } catch (const std::exception& e) {
            throw Error("peer " + name + ": " + e.what());
        }
    }
    for (const auto& [name, peer] : network.peers)
        for (const auto& link : peer.tunnel.links)
            if (listeners.contains({peer.tunnel.outer(), link.peer}))
                throw Error("peer " + name + " points to a local network listener");
}
} // namespace

void bind_overlay_peer(const Overlay& network, OverlayPeer& peer) {
    auto& cfg = peer.tunnel;
    const auto& entry = cfg.role == Role::entry ? network.local : peer.addresses;
    const auto& exit = cfg.role == Role::exit ? network.local : peer.addresses;
    cfg.ip_context = "FLIP01 " + network.id + " " + std::to_string(network.mtu) + addresses(entry) +
                     " /" + addresses(exit);
}

Config read_overlay(std::istream& input, const std::filesystem::path& root, std::size_t line) {
    auto network = std::make_shared<Overlay>();
    std::set<Address> seen;
    std::set<std::string> fields;
    for (std::string text; std::getline(input, text);) {
        ++line;
        std::istringstream row(text.substr(0, text.find('#')));
        std::string key, arg, ips, file, extra;
        if (!(row >> key))
            continue;
        try {
            if (text.size() > 4096 || text.contains('\0') || !(row >> arg))
                throw Error("invalid network option");
            if (key != "address" && key != "peer" && !fields.insert(key).second)
                throw Error("repeated network option");
            if (key == "network-id") {
                if (arg.size() != 32 || arg.find_first_not_of("0123456789abcdef") != arg.npos ||
                    arg.find_first_not_of('0') == arg.npos)
                    throw Error("expected a nonzero network-id of 32 lowercase hex digits");
                network->id = arg;
            } else if (key == "node" && overlay_node_name(arg)) {
                network->node = arg;
            } else if (key == "interface" && tun_name(arg)) {
                network->interface = arg;
            } else if (key == "mtu") {
                const auto [end, ec] =
                    std::from_chars(arg.data(), arg.data() + arg.size(), network->mtu);
                if (ec != std::errc{} || end != arg.data() + arg.size() || network->mtu < 1280 ||
                    network->mtu > 1500)
                    throw Error("expected mtu 1280..1500");
            } else if (key == "address") {
                address(network->local, arg, seen);
            } else if (key == "peer") {
                if (!overlay_node_name(arg) || !(row >> ips >> file) || file != arg + ".conf")
                    throw Error("expected peer NAME IP[,IP] NAME.conf");
                if (network->peers.size() >= max_network_nodes - 1 || network->peers.contains(arg))
                    throw Error("expected at most 31 distinct peers");
                auto& peer = network->peers[arg];
                const auto comma = ips.find(',');
                address(peer.addresses, ips.substr(0, comma), seen);
                if (comma != ips.npos)
                    address(peer.addresses, ips.substr(comma + 1), seen);
            } else {
                throw Error("unknown or invalid network option");
            }
            if (row >> extra)
                throw Error("unexpected network option argument");
        } catch (const std::exception& e) {
            throw Error("network line " + std::to_string(line) + ": " + e.what());
        }
    }
    if (input.bad())
        throw Error("reading network config failed");
    if (network->id.empty() || network->node.empty() || network->local.empty() ||
        network->peers.empty() || network->peers.contains(network->node))
        throw Error("network requires network-id, node, address and at least one other peer");
    bind_peers(*network, root, seen);
    load_network_local(*network, root);
    Config config;
    config.role = Role::network;
    config.overlay = std::move(network);
    return config;
}
} // namespace flayer
