#include "protect.hpp"
#include "wire.hpp"

#include <sys/stat.h>

#include <charconv>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>

namespace flayer {
namespace {
namespace fs = std::filesystem;
using Error = std::runtime_error;
using Lines = std::pair<std::string, std::string>;
struct Gateway {
    unsigned id;
    std::string domain;
    Endpoint ingress, egress;
    unsigned port;
    std::string cost;
};
struct Plan {
    std::optional<Address> access, origin;
    std::string protocol, probes, policy, paths, cipher;
    Lines services, addresses;
    std::string pool, target_source;
    std::vector<Gateway> gateways;
};

unsigned integer(const std::string& s, unsigned high) {
    unsigned value{};
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || p != s.data() + s.size() || !value || value > high)
        throw Error("invalid gateway ID or port");
    return value;
}

std::string endpoint(const Address& ip, unsigned port) {
    auto host = ip.to_string();
    if (ip.is_v6())
        host = "[" + host + "]";
    return host + ":" + std::to_string(port);
}

void parse_line(Plan& p, const std::string& line, Deployment layout) {
    std::istringstream in(line);
    std::string key;
    if (!(in >> key))
        return;
    std::vector<std::string> v;
    for (std::string arg; in >> arg;)
        v.push_back(arg);
    const bool paired = layout == Deployment::pair;
    if (paired && key == "path" && (v.size() == 4 || v.size() == 5) && valid_label(v[1])) {
        const auto prefix = "path " + v[0] + " " + v[1] + " ";
        const auto suffix = (v.size() == 5 ? " " + v[4] : "") + "\n";
        p.addresses.first += prefix + v[2] + " " + v[3] + suffix;
        p.addresses.second += prefix + v[3] + " " + v[2] + suffix;
    } else if (paired && key == "ip-pool" && p.pool.empty() && v.size() == 1)
        p.pool = "ip-pool " + v[0] + "\n";
    else if (paired && key == "target-source" && v.size() == 1 && p.target_source.empty())
        p.target_source = line + "\n";
    else if (paired && (key == "pin" || key == "transport"))
        p.paths += line + "\n";
    else if (!paired && key == "access-ip" && v.size() == 1 && !p.access)
        p.access = parse_ip(v[0]);
    else if (!paired && key == "origin-ip" && v.size() == 1 && !p.origin)
        p.origin = parse_ip(v[0]);
    else if (key == "protocol" && v.size() == 1 && p.protocol.empty())
        p.protocol = v[0];
    else if (key == "cipher" && v.size() == 1 && p.cipher.empty())
        p.cipher = "cipher " + std::string(cipher_name(parse_cipher(v[0]))) + "\n";
    else if (key == "service" && (v.size() == 2 || v.size() == 3)) {
        const auto prefix = v.size() == 3 ? "service " + v[0] + " " : std::string("service ");
        p.services.first += prefix + v[v.size() - 2] + "\n";
        p.services.second += prefix + v.back() + "\n";
    } else if (key == "probe-ms" || key == "idle-probe-ms")
        p.probes += line + "\n";
    else if (key == "rule" || key == "client-rtt-ms")
        p.policy += line + "\n";
    else if (key == "standby" || key == "weight" || key == "limit" || key == "capacity" ||
             key == "cost")
        p.paths += line + "\n";
    else if (!paired && key == "gateway" && (v.size() == 5 || v.size() == 6)) {
        if (p.gateways.size() >= max_paths || !valid_label(v[1]))
            throw Error("invalid gateway count or domain");
        auto ingress = parse_endpoint(v[2]), egress = parse_endpoint(v[3]);
        if (ingress.address.is_unspecified() || egress.address.is_unspecified() || !ingress.port ||
            !egress.port)
            throw Error("each gateway requires concrete ingress and egress addresses");
        p.gateways.push_back({integer(v[0], max_paths), v[1], ingress, egress, integer(v[4], 65535),
                              v.size() == 6 ? v[5] : "0"});
    } else
        throw Error("invalid or repeated deployment directive");
}

struct Pair {
    std::string entry, exit;
    Lines files;
};

std::vector<Pair> compile_pair(const Plan& p) {
    if (p.protocol.empty() || p.addresses.first.empty())
        throw Error("pair requires protocol and at least one path");
    const auto common = "protocol " + p.protocol + "\nkey-file tunnel.key\n" +
                        (p.cipher.empty() ? "cipher xchacha20-poly1305\n" : p.cipher) +
                        (p.pool.empty() ? "ip-pool all\n" : p.pool) + p.probes + p.paths;
    Lines result{"role entry\n" + common + p.services.first + p.policy + p.addresses.first,
                 "role exit\n" + common + p.services.second + p.target_source + p.addresses.second};
    std::istringstream inbound(result.first), outbound(result.second);
    const auto entry = read_config(inbound);
    const auto exit = read_config(outbound);
    // If both ends share a concrete transport address these processes must
    // be able to coexist on that host. Check for a path back to a listener.
    std::set<Endpoint> sockets;
    bool local = false;
    for (const auto& l : entry.links) {
        local |= l.bind.address == l.peer.address;
        if (l.bind.port)
            sockets.insert(l.bind);
    }
    for (const auto& l : exit.links)
        if (l.bind.port && !sockets.insert(l.bind).second)
            throw Error("tunnel paths overlap between endpoints");
    if (local) {
        std::set<Endpoint> listeners;
        for (const auto& [id, address] : entry.services)
            listeners.insert(address);
        for (const auto& [id, address] : exit.services)
            if (listeners.contains(address))
                throw Error("target points back to a local listener");
    }
    std::vector<Pair> out;
    out.push_back({"entry", "exit", std::move(result)});
    return out;
}

// The persistent anchors speak the inner protocol. Each branch carries a
// single framed TCP connection through a completely independent gateway pair.
std::vector<Pair> compile(const Plan& p) {
    if (!p.access || !p.origin || p.protocol.empty() || p.gateways.size() < 2)
        throw Error("protect requires access-ip, origin-ip, protocol and at least two gateways");
    const std::string header = "protocol " + p.protocol + "\ntransport tcp\nkey-file tunnel.key\n" +
                               p.cipher + p.probes + p.paths;
    std::string access = "role entry\n" + header + p.services.first + p.policy;
    std::string origin = "role exit\n" + header + p.services.second;
    const std::string outer = "protocol tcp\nkey-file tunnel.key\n" + p.cipher + p.probes;
    std::set<Endpoint> listeners;
    std::set<std::string> domains;
    std::vector<Pair> out;
    auto add_listener = [&listeners](const Endpoint& address) {
        if (!listeners.insert(address).second)
            throw Error("protected TCP listeners overlap");
    };
    for (const auto& g : p.gateways) {
        domains.insert(g.domain);
        add_listener(g.ingress);
        add_listener(g.egress);
        add_listener({*p.origin, static_cast<unsigned short>(g.port)});
        const auto id = std::to_string(g.id);
        const auto front = endpoint(g.ingress.address, g.ingress.port);
        const auto back = endpoint(g.egress.address, g.egress.port);
        const auto end = endpoint(*p.origin, g.port);
        const auto path = "path " + id + " " + g.domain + " ";
        access += path + endpoint(*p.access, 0) + " " + front + " " + g.cost + "\n";
        origin += path + end + " " + endpoint(g.egress.address, 0) + " " + g.cost + "\n";
        const auto prefix = p.access->is_v4() ? "/32" : "/128";
        const auto ingress = "role entry\n" + outer + "service " + front + "\nrule " +
                             p.access->to_string() + prefix + " best 1\npath 1 " + g.domain + " " +
                             endpoint(g.ingress.address, 0) + " " + back + "\n";
        const auto egress = "role exit\n" + outer + "service " + end + "\ntarget-source " +
                            g.egress.address.to_string() + "\npath 1 " + g.domain + " " + back +
                            " " + endpoint(g.ingress.address, 0) + "\n";
        out.push_back({"in-" + id, "out-" + id, {ingress, egress}});
    }
    if (domains.size() < 2)
        throw Error("protect needs two different failure domains");
    out.push_back({"access", "origin", {access, origin}});
    for (const auto& pair : out) {
        std::istringstream inbound(pair.files.first), outbound(pair.files.second);
        const auto entry = read_config(inbound);
        const auto exit = read_config(outbound);
        if (pair.entry != "access" || entry.protocol != Protocol::tcp)
            continue;
        for (const auto& [id, address] : entry.services)
            add_listener(address);
        for (const auto& [id, address] : exit.services) {
            // Two separate machines may both use the same loopback service.
            if (address.address.is_loopback() && p.access != p.origin)
                continue;
            if (listeners.contains(address))
                throw Error("target points back to a protected listener");
        }
    }
    return out;
}

void make_folder(const fs::path& dir) {
    if (::mkdir(dir.c_str(), 0700) != 0)
        throw std::system_error(errno, std::generic_category(),
                                "create private deployment directory");
}

void write_node(const fs::path& dir, const std::string& config, const Secret<32>& key) {
    make_folder(dir);
    create_private_file(dir / "tunnel.key", key.bytes);
    create_private_file(dir / "flayer.local.conf",
                        {reinterpret_cast<const Byte*>(config.data()), config.size()});
}
} // namespace

void deploy(Deployment layout, const fs::path& manifest, const fs::path& destination) {
    std::ifstream in(manifest);
    if (!in)
        throw Error("cannot open deployment manifest");
    Plan plan;
    std::size_t n = 0;
    for (std::string line; std::getline(in, line);) {
        ++n;
        try {
            parse_line(plan, line.substr(0, line.find('#')), layout);
        } catch (const std::exception& e) {
            throw Error("manifest line " + std::to_string(n) + ": " + e.what());
        }
    }
    if (in.bad())
        throw Error("reading deployment manifest failed");
    const auto pairs = layout == Deployment::pair ? compile_pair(plan) : compile(plan);
    make_folder(destination);
    try {
        for (const auto& pair : pairs) {
            Secret<32> key;
            crypto_aead_xchacha20poly1305_ietf_keygen(key.bytes.data());
            write_node(destination / pair.entry, pair.files.first, key);
            write_node(destination / pair.exit, pair.files.second, key);
        }
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(destination, ignored);
        throw;
    }
}
} // namespace flayer
