#include "protect.hpp"
#include "security/device.hpp"
#include "security/wire.hpp"

#if defined(__linux__)
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
#include <sys/stat.h>

#include <charconv>
#include <cstdio>
#include <cstdlib>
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
    std::string protocol, settings, paths, cipher, pool;
    bool device = false;
    DeploymentServices services;
    Lines addresses;
    std::vector<Gateway> gateways;
};

unsigned integer(std::string_view s, unsigned high) {
    unsigned value{};
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || p != s.data() + s.size() || !value || value > high)
        throw Error("expected a positive integer up to " + std::to_string(high));
    return value;
}

std::string endpoint(const Address& ip, unsigned port) {
    auto host = ip.to_string();
    if (ip.is_v6())
        host = "[" + host + "]";
    return host + ":" + std::to_string(port);
}

// Expand only in the manifest. The wire format and the generated configs
// keep explicit, stable IDs even if a range is later split or reordered.
void add_ports(DeploymentServices& services, const std::vector<std::string>& args, bool backup) {
    const bool numbered = args.size() == (backup ? 2u : 3u);
    const unsigned first = numbered ? integer(args.front(), 65535) : 0;
    const auto targets = parse_range(args.back());
    const auto listeners = backup ? targets : parse_range(args[args.size() - 2]);
    if (listeners.size() != targets.size())
        throw Error("service listener and target ranges must have equal length");
    if (!numbered && targets.size() > 1)
        throw Error("port ranges require a starting service ID");
    if (first + targets.size() - 1 > 65535)
        throw Error("service ID range exceeds 65535");
    for (unsigned i = 0; i < targets.size(); ++i) {
        const auto id = numbered ? std::to_string(first + i) + " " : std::string{};
        if (!backup)
            services.entry +=
                "service " + id + endpoint(listeners.first.address, listeners.at(i).port) + "\n";
        services.exit += (backup ? "backend " : "service ") + id +
                         endpoint(targets.first.address, targets.at(i).port) + "\n";
    }
}

std::string expand_ids(const std::string& key, const std::vector<std::string>& args,
                       const std::string& line) {
    const auto count = key == "rule" ? 4u : key == "rate" ? 3u : 2u;
    if (args.size() != count || !args[0].contains('-'))
        return line + "\n";
    const std::string_view ids = args.front();
    const auto dash = ids.find('-');
    const auto first = integer(ids.substr(0, dash), 65535);
    const auto last = integer(ids.substr(dash + 1), 65535);
    if (last < first || last - first >= 256)
        throw Error("ID range must be ascending and cover at most 256 services");
    std::string suffix, result;
    for (std::size_t i = 1; i < args.size(); ++i)
        suffix.append(" ").append(args[i]);
    if (suffix.size() > 4096)
        throw Error("service range directive too long");
    for (auto id = first; id <= last; ++id)
        result.append(key).append(" ").append(std::to_string(id)).append(suffix).append("\n");
    return result;
}

// A reverse path still has an entry and an exit. Only the outer TCP
// connection changes direction. With NAT, each side can see a different peer.
void add_reverse_path(Lines& paths, const std::vector<std::string>& args) {
    const auto prefix = "reverse-path " + args[0] + " " + args[1] + " ";
    const auto source = args.size() >= 5 ? endpoint(parse_ip(args[4]), 0) : args[3];
    const auto& destination = args.size() == 6 ? args[5] : args[2];
    paths.first += prefix + args[2] + " " + source + "\n";
    paths.second += prefix + args[3] + " " + destination + "\n";
}

void parse_line(Plan& p, const std::string& line, Deployment layout) {
    std::istringstream in(line);
    std::string key;
    if (!(in >> key))
        return;
    std::vector<std::string> v;
    for (std::string arg; in >> arg;)
        v.push_back(arg);
    if (p.services.add(key, v, line))
        return;
    const bool paired = layout == Deployment::pair;
    if (paired && key == "path" && (v.size() == 4 || v.size() == 5) && valid_label(v[1])) {
        const auto prefix = "path " + v[0] + " " + v[1] + " ";
        const auto suffix = (v.size() == 5 ? " " + v[4] : "") + "\n";
        p.addresses.first += prefix + v[2] + " " + v[3] + suffix;
        p.addresses.second += prefix + v[3] + " " + v[2] + suffix;
    } else if (paired && key == "reverse-path" && v.size() >= 4 && v.size() <= 6 &&
               valid_label(v[1]))
        add_reverse_path(p.addresses, v);
    else if (paired && key == "ip-pool" && p.pool.empty() && v.size() == 1)
        p.pool = "ip-pool " + v[0] + "\n";
    else if (key == "auth" && !p.device && v.size() == 1 && v[0] == "device") {
#ifdef FLAYER_HAVE_DEVICE_TLS
        p.device = true;
#else
        throw Error("auth device requires a build with device TLS support");
#endif
    } else if (paired && (key == "pin" || key == "transport" || key == "path-mtu"))
        p.paths += line + "\n";
    else if (!paired && key == "access-ip" && v.size() == 1 && !p.access)
        p.access = parse_ip(v[0]);
    else if (!paired && key == "origin-ip" && v.size() == 1 && !p.origin)
        p.origin = parse_ip(v[0]);
    else if (key == "protocol" && v.size() == 1 && p.protocol.empty())
        p.protocol = v[0];
    else if (key == "cipher" && v.size() == 1 && p.cipher.empty())
        p.cipher = "cipher " + std::string(cipher_name(parse_cipher(v[0]))) + "\n";
    else if (key == "probe-ms" || key == "idle-probe-ms" || key == "tcp-window" ||
             key == "rekey-seconds")
        p.settings += line + "\n";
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

void make_folder(const fs::path& dir) {
    if (::mkdir(dir.c_str(), 0700) != 0)
        throw std::system_error(errno, std::generic_category(),
                                "create private deployment directory");
}

// Device keys live only in the private staging tree. Each side gets its own
// private key and only the peer's public key, even in a multi-gateway plan.
struct Credentials {
    fs::path stage;
    std::set<std::string> issued{};

    std::string generate_peer_pin(const std::string& peer) {
        const auto directory = stage / peer;
        make_folder(directory);
        const auto pub = generate_device_key(directory / "device.key");
        if (!issued.insert(pub).second)
            throw Error("duplicate device identity in deployment");
        return "device-key device.key\npeer-key " + pub + "\n";
    }

    Lines pair(const std::string& entry, const std::string& exit) {
        if (stage.empty())
            return {"key-file tunnel.key\n", "key-file tunnel.key\n"};
        return {generate_peer_pin(exit), generate_peer_pin(entry)};
    }
};

Pair compile_pair(const Plan& p, Credentials& keys) {
    if (p.protocol.empty() || p.addresses.first.empty())
        throw Error("pair requires protocol and at least one path");
    const auto auth = keys.pair("entry", "exit");
    const auto protocol = "protocol " + p.protocol + "\n";
    const auto common = (p.cipher.empty() ? "cipher xchacha20-poly1305\n" : p.cipher) +
                        (p.pool.empty() ? "ip-pool all\n" : p.pool) + p.settings + p.paths;
    Lines result{
        "role entry\n" + protocol + auth.first + common + p.services.entry + p.addresses.first,
        "role exit\n" + protocol + auth.second + common + p.services.exit + p.addresses.second};
    std::istringstream inbound(result.first), outbound(result.second);
    const auto entry = read_config(inbound);
    const auto exit = read_config(outbound);
    // If both ends share a concrete transport address these processes must
    // be able to coexist on that host. Check for a path back to a listener.
    std::set<Endpoint> sockets;
    bool local = false;
    for (std::size_t i = 0; i < entry.links.size(); ++i) {
        const auto& bind = entry.links[i].bind;
        local |= bind.address == exit.links[i].bind.address;
        if (bind.port)
            sockets.insert(bind);
    }
    for (const auto& l : exit.links)
        if (l.bind.port && !sockets.insert(l.bind).second)
            throw Error("tunnel paths overlap between endpoints");
    if (local) {
        std::set<Endpoint> listeners;
        if (entry.protocol == entry.outer())
            listeners = std::move(sockets);
        for (const auto& [id, address] : entry.services)
            listeners.insert(address);
        exit.visit_services([&](ServiceId, const Endpoint& address) {
            if (listeners.contains(address))
                throw Error("target points back to a local listener");
        });
    }
    return {"entry", "exit", std::move(result)};
}

// The persistent anchors speak the inner protocol. Each branch carries a
// single framed TCP connection through a completely independent gateway pair.
std::vector<Pair> compile_protect(const Plan& p, Credentials& keys) {
    if (!p.access || !p.origin || p.protocol.empty() || p.gateways.size() < 2)
        throw Error("protect requires access-ip, origin-ip, protocol and at least two gateways");
    const auto anchors = keys.pair("access", "origin");
    const auto header = "protocol " + p.protocol + "\ntransport tcp\n";
    const auto settings = p.cipher + p.settings;
    std::string access =
        "role entry\n" + header + anchors.first + settings + p.paths + p.services.entry;
    std::string origin =
        "role exit\n" + header + anchors.second + settings + p.paths + p.services.exit;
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
        const auto branch = keys.pair("in-" + id, "out-" + id);
        const auto front = endpoint(g.ingress.address, g.ingress.port);
        const auto back = endpoint(g.egress.address, g.egress.port);
        const auto end = endpoint(*p.origin, g.port);
        const auto path = "path " + id + " " + g.domain + " ";
        const auto tail = " " + g.cost + "\n";
        access.append(path).append(endpoint(*p.access, 0)).append(" ").append(front).append(tail);
        origin.append(path)
            .append(end)
            .append(" ")
            .append(endpoint(g.egress.address, 0))
            .append(tail);
        const auto prefix = p.access->is_v4() ? "/32" : "/128";
        const auto source = endpoint(g.ingress.address, 0);
        std::ostringstream ingress, egress;
        ingress << "role entry\nprotocol tcp\n"
                << branch.first << settings << "service " << front << "\nrule "
                << p.access->to_string() << prefix << " best 1\npath 1 " << g.domain << " "
                << source << " " << back << "\n";
        egress << "role exit\nprotocol tcp\n"
               << branch.second << settings << "service " << end << "\ntarget-source "
               << g.egress.address.to_string() << "\npath 1 " << g.domain << " " << back << " "
               << source << "\n";
        out.push_back(
            {"in-" + id, "out-" + id, {std::move(ingress).str(), std::move(egress).str()}});
    }
    if (domains.size() < 2)
        throw Error("protect needs two different failure domains");
    out.push_back({"access", "origin", {access, origin}});
    for (const auto& pair : out) {
        std::istringstream inbound(pair.files.first), outbound(pair.files.second);
        const auto entry = read_config(inbound);
        const auto exit = read_config(outbound);
        if (pair.entry != "access")
            continue;
        if (entry.protocol != Protocol::tcp)
            listeners.clear();
        for (const auto& [id, address] : entry.services)
            add_listener(address);
        exit.visit_services([&](ServiceId, const Endpoint& address) {
            // Two separate machines may both use the same loopback service.
            if (address.address.is_loopback() && p.access != p.origin)
                return;
            if (listeners.contains(address))
                throw Error("target points back to a protected listener");
        });
    }
    return out;
}

std::vector<Pair> compile(Deployment layout, const Plan& plan, const fs::path& stage = {}) {
    const bool staging_devices = !stage.empty();
    if (plan.device != staging_devices)
        throw Error("device credentials require a private staging directory");
    Credentials keys{stage};
    if (layout == Deployment::pair)
        return {compile_pair(plan, keys)};
    return compile_protect(plan, keys);
}

void write_config(const fs::path& dir, const std::string& config) {
    create_private_file(dir / "flayer.local.conf",
                        {reinterpret_cast<const Byte*>(config.data()), config.size()});
}

void write_node(const fs::path& dir, const std::string& config, const Secret<32>& key) {
    make_folder(dir);
    create_private_file(dir / "tunnel.key", key.bytes);
    write_config(dir, config);
}

// Publish every pair at once. A plain rename could replace a directory
// another process created between checking the destination and publishing.
void publish_devices(const fs::path& from, const fs::path& to) {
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
        throw std::system_error(errno, std::generic_category(), "publish device deployment");
}

void deploy_devices(Deployment layout, const Plan& plan, const fs::path& destination) {
    const auto dest = destination.has_filename() ? destination : destination.parent_path();
    auto temp = (dest.parent_path() / ".flayer-pair.XXXXXX").string();
    if (!::mkdtemp(temp.data()))
        throw std::system_error(errno, std::generic_category(), "stage device deployment");
    try {
        for (const auto& pair : compile(layout, plan, temp)) {
            const auto entry = fs::path(temp) / pair.entry;
            const auto exit = fs::path(temp) / pair.exit;
            write_config(entry, pair.files.first);
            write_config(exit, pair.files.second);
            if (endpoint_id(load_config(entry)) != endpoint_id(load_config(exit)))
                throw Error("generated device pair does not match");
        }
        publish_devices(temp, dest);
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(temp, ignored);
        throw;
    }
}
} // namespace

bool DeploymentServices::add(const std::string& key, const std::vector<std::string>& args,
                             const std::string& line) {
    if (key == "service" && (args.size() == 2 || args.size() == 3))
        add_ports(*this, args, false);
    else if (key == "backend" && (args.size() == 1 || args.size() == 2))
        add_ports(*this, args, true);
    else if (key == "target-source" || key == "connect-ms" || key == "backend-cooldown-ms" ||
             key == "udp-pool")
        exit += line + "\n";
    else if (key == "client-rtt-ms")
        entry += line + "\n";
    else if (key == "rule" || key == "source-rate")
        entry += expand_ids(key, args, line);
    else if (key == "rate") {
        const auto limits = expand_ids(key, args, line);
        entry += limits;
        exit += limits;
    } else
        return false;
    return true;
}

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
    if (plan.device)
        return deploy_devices(layout, plan, destination);
    const auto pairs = compile(layout, plan);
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
