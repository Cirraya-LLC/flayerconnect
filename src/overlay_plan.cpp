#include "overlay_plan.hpp"
#include "device.hpp"
#include "doctor.hpp"
#include "overlay.hpp"

#if defined(__linux__)
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <optional>
#include <set>
#include <sstream>
#include <system_error>
#include <vector>

namespace flayer {
namespace {
namespace fs = std::filesystem;
using Error = std::runtime_error;

struct Node {
    unsigned slot{};
    std::map<unsigned, Endpoint> links;
    std::vector<std::string> addresses;
};

struct Plan {
    std::map<std::string, Node> nodes;
    std::optional<asio::ip::network_v4> v4;
    std::optional<asio::ip::network_v6> v6;
    unsigned max_slot = 254;
    unsigned mtu = 1280;
    std::string transport = "udp", mode = "best";
    std::map<std::string, std::string> settings;
};

unsigned number(std::string_view text, unsigned low, unsigned high) {
    unsigned value{};
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || end != text.data() + text.size() || value < low || value > high)
        throw Error("expected an integer in " + std::to_string(low) + ".." + std::to_string(high));
    return value;
}

void subnet(Plan& plan, bool v4, const std::string& cidr) {
    const auto slash = cidr.find('/');
    if (slash == cidr.npos || cidr.contains('%'))
        throw Error("expected an unscoped virtual subnet in CIDR notation");
    const auto ip = parse_ip(cidr.substr(0, slash));
    if (v4 != ip.is_v4() || !virtual_address(ip))
        throw Error("expected a private virtual subnet of the specified family");
    const auto prefix =
        static_cast<unsigned short>(number(cidr.substr(slash + 1), 7, v4 ? 30 : 126));
    if (v4) {
        plan.v4.emplace(ip.to_v4(), prefix);
        if (plan.v4->network() != ip || !virtual_address(plan.v4->broadcast()))
            throw Error("ipv4 requires an aligned private subnet");
    } else {
        plan.v6.emplace(ip.to_v6(), prefix);
        if (plan.v6->network() != ip)
            throw Error("ipv6 requires an aligned ULA subnet");
    }

    // Slot zero is reserved for the network. IPv4 also reserves its broadcast.
    const unsigned bits = (v4 ? 32u : 128u) - prefix;
    if (bits < 8)
        plan.max_slot = std::min(plan.max_slot, (1u << bits) - (v4 ? 2u : 1u));
}

void add_link(Plan& plan, bool primary, const std::vector<std::string>& args) {
    const auto& name = args[0];
    if (!overlay_node_name(name))
        throw Error("node names require 1..40 letters, digits, underscores or hyphens");
    auto& node = plan.nodes[name];
    if (plan.nodes.size() > 32)
        throw Error("a network supports at most 32 nodes");
    if (primary && args.size() == 3)
        node.slot = number(args[2], 1, 254);
    const auto id = primary ? 1u : number(args[1], 2, max_paths);
    const auto base = parse_endpoint(args[primary ? 1 : 2]);
    if (!base.port || base.address.is_unspecified())
        throw Error("expected a specific underlay IP and nonzero base port");
    if (!node.links.emplace(id, base).second)
        throw Error("duplicate node or link");
}

Plan read_plan(const fs::path& file) {
    std::ifstream in(file);
    if (!in)
        throw Error("cannot open network plan");
    Plan plan;
    std::set<std::string> seen;
    // Bound each read too, so a missing newline cannot bypass the size limit.
    std::array<char, 4098> buffer;
    std::size_t line_no = 0, bytes = 0;
    while (in.getline(buffer.data(), buffer.size())) {
        ++line_no;
        const auto count_read = static_cast<std::size_t>(in.gcount());
        bytes += count_read;
        const std::string line(buffer.data(), count_read - (in.eof() ? 0u : 1u));
        if (bytes > 256 * 1024 || line.size() > 4096 || line.contains('\0'))
            throw Error("network plan too large or contains a NUL byte");
        std::istringstream row(line.substr(0, line.find('#')));
        std::string key;
        if (!(row >> key))
            continue;
        std::vector<std::string> args;
        for (std::string value; row >> value;)
            args.push_back(value);
        try {
            const auto count = args.size();
            if ((key == "node" && (count == 2 || count == 3)) || (key == "link" && count == 3)) {
                add_link(plan, key == "node", args);
                continue;
            }
            if (count == 2 &&
                (key == "weight" || key == "capacity" || key == "cost" || key == "limit"))
                key += " " + std::to_string(number(args[0], 1, max_paths));
            else if (count != 1)
                throw Error("unexpected directive or argument count");
            if (!seen.insert(key).second)
                throw Error("duplicate network setting");
            if (key == "ipv4" || key == "ipv6")
                subnet(plan, key == "ipv4", args[0]);
            else if (key == "mtu")
                plan.mtu = number(args[0], 1280, 1500);
            else if (key == "transport" && (args[0] == "udp" || args[0] == "tcp"))
                plan.transport = args[0];
            else if (key == "mode")
                plan.mode = args[0];
            else if (count == 2 || key == "probe-ms" || key == "idle-probe-ms" ||
                     key == "rekey-seconds" || key == "path-mtu" || key == "cipher" ||
                     key == "standby")
                plan.settings.emplace(key, args.back());
            else
                throw Error("unexpected network directive or value");
        } catch (const std::exception& e) {
            throw Error("network plan line " + std::to_string(line_no) + ": " + e.what());
        }
    }
    if (in.bad() || !in.eof())
        throw Error("cannot read network plan or line exceeds 4096 bytes");
    return plan;
}

Endpoint binding(const Endpoint& base, unsigned peer_slot, bool dial) {
    const auto port = dial ? 0u : base.port + peer_slot - 1;
    if (port > 65535)
        throw Error("network path port exceeds 65535");
    return {base.address, static_cast<unsigned short>(port)};
}

void allocate(Plan& plan, bool managed = false) {
    if (!plan.v4 && !plan.v6)
        throw Error("network requires ipv4 or ipv6");
    if (plan.nodes.size() < (managed ? 1u : 2u) || plan.nodes.size() > plan.max_slot)
        throw Error("network requires enough nodes and virtual addresses");
    std::set<unsigned> reserved;
    std::set<Endpoint> bases, listeners;
    std::set<std::string> names;
    const auto& first = plan.nodes.begin()->second.links;
    for (const auto& [name, node] : plan.nodes) {
        if (!names.insert(overlay_file_name(name)).second)
            throw Error("node names must be unique on case-insensitive filesystems");
        if (!node.links.contains(1) || node.links.size() != first.size())
            throw Error("every node needs a primary endpoint and the same link IDs");
        if (node.slot && (node.slot > plan.max_slot || !reserved.insert(node.slot).second))
            throw Error("duplicate or unavailable virtual address slot");
        for (const auto& [id, base] : node.links) {
            if (!first.contains(id) || first.at(id).address.is_v4() != base.address.is_v4())
                throw Error("link IDs and address families must agree across nodes");
            if ((plan.v4 && Source{*plan.v4}.matches(base.address)) ||
                (plan.v6 && Source{*plan.v6}.matches(base.address)))
                throw Error("underlay address falls inside the virtual network");
            if (!bases.insert(base).second)
                throw Error("duplicate underlay endpoint");
        }
    }

    // Reserve every explicit slot first. Map order then makes both the automatic
    // addresses and the TCP dial direction independent of manifest line order.
    unsigned next = 1;
    for (auto& [name, node] : plan.nodes) {
        if (!node.slot) {
            while (reserved.contains(next))
                ++next;
            node.slot = next++;
        }
        if (plan.v4)
            node.addresses.push_back(
                asio::ip::address_v4(plan.v4->network().to_uint() + node.slot).to_string());
        if (plan.v6) {
            auto bytes = plan.v6->network().to_bytes();
            bytes.back() |= static_cast<unsigned char>(node.slot);
            node.addresses.push_back(asio::ip::address_v6(bytes).to_string());
        }
    }
    for (const auto& [name, node] : plan.nodes) {
        for (const auto& [peer, other] : plan.nodes) {
            if (peer == name || (plan.transport == "tcp" && name < peer))
                continue;
            for (const auto& [id, base] : node.links)
                if (!listeners.insert(binding(base, other.slot, false)).second)
                    throw Error("network listener port collision");
        }
    }
}

std::string endpoint(const Endpoint& e) {
    const auto host = e.address.to_string();
    return (e.address.is_v4() ? host : "[" + host + "]") + ":" + std::to_string(e.port);
}

void write_file(const fs::path& path, const std::string& text) {
    create_private_file(path, {reinterpret_cast<const unsigned char*>(text.data()), text.size()});
}

std::string network_id() {
    std::array<unsigned char, 16> id{};
    std::array<char, 33> hex{};
    do {
        randombytes_buf(id.data(), id.size());
    } while (sodium_is_zero(id.data(), id.size()));
    sodium_bin2hex(hex.data(), hex.size(), id.data(), id.size());
    return hex.data();
}

std::string peer_config(const Plan& plan, const std::string& local, const std::string& remote,
                        const std::string& pin, const std::string& key_file) {
    const bool entry = local < remote;
    const auto& node = plan.nodes.at(local);
    const auto& other = plan.nodes.at(remote);
    std::ostringstream config;
    config << "role " << (entry ? "entry" : "exit") << "\nprotocol ip\ntransport " << plan.transport
           << "\ndevice-key " << key_file << "\npeer-key " << pin << "\nip-policy " << plan.mode
           << " all\n";
    for (const auto& [key, value] : plan.settings)
        config << key << ' ' << value << '\n';
    for (const auto& [id, base] : node.links) {
        const auto bind = binding(base, other.slot, entry && plan.transport == "tcp");
        const auto peer = binding(other.links.at(id), node.slot, !entry && plan.transport == "tcp");
        config << "path " << id << " leg-" << id << ' ' << endpoint(bind) << ' ' << endpoint(peer)
               << '\n';
    }
    return config.str();
}

void build(const Plan& plan, const fs::path& root) {
    const auto network = network_id();
    for (const auto& [name, node] : plan.nodes) {
        const auto dir = root / name;
        if (::mkdir(dir.c_str(), 0700) != 0)
            throw std::system_error(errno, std::generic_category(), "create network node");
        // A node directory is distributed as a unit and can be copied
        // outside this project. Keep its credentials and endpoints out of Git.
        write_file(dir / ".gitignore", "*\n");
        std::ostringstream config;
        config << "role network\nnetwork-id " << network << "\nnode " << name
               << "\ninterface auto\nmtu " << plan.mtu << '\n';
        for (const auto& address : node.addresses)
            config << "address " << address << '\n';
        for (const auto& [peer, other] : plan.nodes) {
            if (name == peer)
                continue;
            config << "peer " << peer << ' ' << other.addresses.front();
            if (other.addresses.size() == 2)
                config << ',' << other.addresses.back();
            config << ' ' << peer << ".conf\n";
        }
        write_file(dir / "flayer.local.conf", config.str());
    }

    // Each directed edge has its own private key. Pin only the public half in
    // the opposite node's bundle, with both path lists built from one pair.
    for (const auto& [name, node] : plan.nodes) {
        for (const auto& [peer, other] : plan.nodes) {
            if (name >= peer)
                continue;
            const auto entry = generate_device_key(root / name / (peer + ".key"));
            const auto exit = generate_device_key(root / peer / (name + ".key"));
            write_file(root / name / (peer + ".conf"),
                       peer_config(plan, name, peer, exit, peer + ".key"));
            write_file(root / peer / (name + ".conf"),
                       peer_config(plan, peer, name, entry, name + ".key"));
        }
    }
    for (const auto& [name, node] : plan.nodes)
        validate_config(load_config(root / name / "flayer.local.conf"));
}

// A plain rename can replace an empty directory created concurrently.
void publish(const fs::path& from, const fs::path& to) {
#if defined(__APPLE__)
    const auto result = ::renamex_np(from.c_str(), to.c_str(), RENAME_EXCL);
#elif defined(__linux__) && defined(SYS_renameat2)
    const auto result =
        ::syscall(SYS_renameat2, AT_FDCWD, from.c_str(), AT_FDCWD, to.c_str(), RENAME_NOREPLACE);
#else
    (void)from;
    (void)to;
    errno = ENOTSUP;
    const auto result = -1;
#endif
    if (result != 0)
        throw std::system_error(errno, std::generic_category(), "publish network");
}
} // namespace

Config managed_overlay(ManagedLease lease, std::string_view body) {
    auto network = std::make_shared<Overlay>();
    network->id = lease.identity.network;
    network->node = lease.identity.node;
    Config result;
    result.role = Role::network;
    result.overlay = network;
    if (lease.revoked) {
        network->managed = std::move(lease);
        return result;
    }

    // Only typed host assignments are accepted from a controller. File paths,
    // config directives, routes and the local key are never supplied by a peer.
    Plan plan;
    std::istringstream lines{std::string(body)};
    std::string line, directive, v4, v6, mtu, extra;
    std::getline(lines, line);
    std::istringstream settings(line);
    if (!(settings >> directive >> v4 >> v6 >> mtu >> plan.transport >> plan.mode) ||
        (settings >> extra) || directive != "settings" ||
        (plan.transport != "udp" && plan.transport != "tcp"))
        throw Error("invalid membership settings");
    mode_for(plan.mode);
    plan.mtu = number(mtu, 1280, 1500);
    if (v4 != "-")
        subnet(plan, true, v4);
    if (v6 != "-")
        subnet(plan, false, v6);
    std::map<std::string, std::string> keys;
    std::set<std::string> pins;
    while (std::getline(lines, line)) {
        std::istringstream fields(line);
        std::string name, slot, key;
        if (!(fields >> directive >> name >> slot >> key) || directive != "node" ||
            !overlay_node_name(name) || !keys.emplace(name, key).second || keys.size() > 32)
            throw Error("invalid membership node");
        if (key != "revoked") {
            parse_device_peer(key);
            if (key == lease.identity.owner || !pins.insert(key).second)
                throw Error("duplicate membership key");
        }
        auto& node = plan.nodes[name];
        node.slot = number(slot, 1, 254);
        unsigned id = 0;
        for (std::string value; fields >> value;) {
            if (++id > max_paths || value.contains('%'))
                throw Error("invalid membership path");
            const auto base = parse_endpoint(value);
            if (!base.port || base.address.is_unspecified())
                throw Error("expected a specific underlay endpoint");
            node.links.emplace(id, base);
        }
    }
    const auto local = keys.find(network->node);
    if (local == keys.end() || local->second != lease.identity.device)
        throw Error("membership does not include this device");
    allocate(plan, true);
    network->mtu = plan.mtu;
    for (const auto& ip : plan.nodes.at(network->node).addresses)
        network->local.push_back(parse_ip(ip));
    for (const auto& [name, key] : keys) {
        if (name == network->node)
            continue;
        auto& peer = network->peers[name];
        for (const auto& ip : plan.nodes.at(name).addresses)
            peer.addresses.push_back(parse_ip(ip));
        std::istringstream config(peer_config(plan, network->node, name, key, "device.key"));
        peer.tunnel = read_config(config);
        peer.tunnel.device_key = lease.root / "device.key";
        peer.tunnel.managed_gate = lease.gate;
        bind_overlay_peer(*network, peer);
    }
    network->managed = std::move(lease);
    return result;
}

void init_overlay(const std::filesystem::path& plan, const std::filesystem::path& output) {
#ifndef FLAYER_HAVE_DEVICE_TLS
    throw Error("network init requires a build with device TLS support");
#endif
    auto network = read_plan(plan);
    allocate(network);
    const auto dest = output.has_filename() ? output : output.parent_path();
    auto stage = (dest.parent_path() / ".flayer-network.XXXXXX").string();
    if (!::mkdtemp(stage.data()))
        throw std::system_error(errno, std::generic_category(), "stage network");
    try {
        build(network, stage);
        publish(stage, dest);
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(stage, ignored);
        throw;
    }
}
} // namespace flayer
