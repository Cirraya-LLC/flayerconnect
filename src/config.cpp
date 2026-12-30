#include "config.hpp"
#include "addresses.hpp"
#include "device.hpp"
#include "doctor.hpp"
#include "health_snapshot.hpp"
#include "keys.hpp"
#include "mesh.hpp"
#include "overlay.hpp"
#include "permit.hpp"
#include "tcp_window.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <type_traits>

namespace flayer {
namespace {
using Error = std::runtime_error;

template <class UInt = unsigned>
UInt number(std::string_view text, std::type_identity_t<UInt> low,
            std::type_identity_t<UInt> high) {
    UInt n = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
    if (ec != std::errc{} || end != text.data() + text.size() || n < low || n > high)
        throw Error("integer missing or out of range");
    return n;
}

} // namespace
std::string_view role_name(Role role) {
    switch (role) {
    case Role::entry:
        return "entry";
    case Role::exit:
        return "exit";
    case Role::relay:
        return "relay";
    case Role::forward:
        return "forward";
    case Role::transit:
        return "transit";
    case Role::rendezvous:
        return "rendezvous";
    case Role::network:
        return "network";
    }
    throw std::logic_error("unknown role");
}

std::string_view cipher_name(Cipher cipher) {
    switch (cipher) {
    case Cipher::xchacha20:
        return "xchacha20-poly1305";
    case Cipher::xsalsa20:
        return "xsalsa20-poly1305";
    case Cipher::aes256gcm:
        return "aes-256-gcm";
    case Cipher::none:
        return "none";
    }
    throw Error("invalid cipher");
}

Cipher parse_cipher(std::string_view text) {
    for (auto c : {Cipher::xchacha20, Cipher::xsalsa20, Cipher::aes256gcm, Cipher::none})
        if (text == cipher_name(c))
            return c;
    throw Error("cipher must be xchacha20-poly1305, xsalsa20-poly1305, aes-256-gcm or none");
}

Address parse_ip(std::string_view text) {
    const auto ip = asio::ip::make_address(text);
    if (ip.is_unspecified() || ip.is_multicast() || (ip.is_v6() && ip.to_v6().is_v4_mapped()) ||
        (ip.is_v4() && ip.to_v4() == asio::ip::address_v4::broadcast()))
        throw Error("expected a specific unicast IP address");
    return ip;
}

Endpoint parse_endpoint(std::string_view text) {
    auto colon = text.rfind(':');
    if (colon == std::string_view::npos)
        throw Error("expected IP:port or [IPv6]:port");
    const auto host = text.substr(0, colon);
    const bool brackets = host.starts_with('[') && host.ends_with(']');
    const auto ip = asio::ip::make_address(brackets ? host.substr(1, host.size() - 2) : host);
    if (ip.is_v6() != brackets || ip.is_multicast() || (ip.is_v6() && ip.to_v6().is_v4_mapped()) ||
        (ip.is_v4() && ip.to_v4() == asio::ip::address_v4::broadcast()))
        throw Error("expected a unicast IP with brackets for IPv6");
    // A numeric zone on e.g. ::1 can compare unequal in Asio but resolve to
    // the very same listener in the kernel, bypassing loop detection.
    if (brackets && host.contains('%') && (!ip.to_v6().is_link_local() || !ip.to_v6().scope_id()))
        throw Error("an IPv6 zone requires a link-local address and a valid interface scope");
    return {ip, static_cast<unsigned short>(number(text.substr(colon + 1), 0, 65535))};
}

Source parse_source(const std::string& network) {
    if (network.find(':') != std::string::npos)
        return {asio::ip::make_network_v6(network).canonical()};
    return {asio::ip::make_network_v4(network).canonical()};
}

Mode mode_for(std::string_view mode) {
    for (const auto m : {Mode::best, Mode::duplicate, Mode::adaptive, Mode::stripe, Mode::economy,
                         Mode::automatic, Mode::game, Mode::bandwidth, Mode::stable, Mode::cost})
        if (mode == mode_name(m))
            return m;
    throw Error("rule mode must be auto, game, bandwidth, stable, cost, best, economy, duplicate, "
                "adaptive or stripe");
}

namespace {
bool points_to_self(const Endpoint& local, const Endpoint& other) {
    if (!local.port || local.port != other.port || local.address.is_v4() != other.address.is_v4())
        return false;
    return local.address == other.address ||
           (local.address.is_unspecified() && other.address.is_loopback());
}

} // namespace

PortRange parse_range(std::string_view text) {
    const auto colon = text.rfind(':');
    const auto dash = colon == text.npos ? text.npos : text.find('-', colon + 1);
    const auto start = parse_endpoint(text.substr(0, dash));
    const unsigned end = dash == text.npos ? start.port : number(text.substr(dash + 1), 1, 65535);
    if (end < start.port || end - start.port >= 256)
        throw Error("map ranges must be ascending and contain at most 256 ports");
    return {start, end};
}

namespace {
void add_map(DirectConfig& c, std::string_view protocol, std::string_view local,
             std::string_view target, std::string_view cidrs) {
    const auto from = parse_range(local);
    const auto to = parse_range(target);
    const auto& listen = from.first;
    Mapping mapping{to.first, {}};
    if (!listen.port || !mapping.target.port || listen.address.is_unspecified() ||
        mapping.target.address.is_unspecified())
        throw Error("map requires specific listener and target addresses and ports");
    if (listen == mapping.target)
        throw Error("map points to its own listener");
    if (from.size() != to.size())
        throw Error("map listener and target ranges must have equal length");
    if (listen.address == to.first.address && listen.port <= to.last && to.first.port <= from.last)
        throw Error("map listener and target ranges overlap");
    if (cidrs.empty() && !listen.address.is_loopback())
        throw Error("provide allowed source CIDRs for a network listener");
    while (!cidrs.empty()) {
        const auto end = cidrs.find(',');
        auto source = parse_source(std::string(cidrs.substr(0, end)));
        if (std::holds_alternative<asio::ip::network_v4>(source.network) != listen.address.is_v4())
            throw Error("source network must match listener address family");
        mapping.sources.push_back(std::move(source));
        if (end == std::string_view::npos)
            break;
        cidrs.remove_prefix(end + 1);
        if (cidrs.empty())
            throw Error("missing source network");
    }
    const auto add = [&](Protocol p) {
        for (unsigned i = 0; i < from.size(); ++i) {
            mapping.target = to.at(i);
            if (!c.mappings.emplace(PortKey{p, from.at(i)}, mapping).second)
                throw Error("duplicate map listener for this protocol");
        }
    };
    if (protocol == "tcp" || protocol == "both")
        add(Protocol::tcp);
    if (protocol == "udp" || protocol == "both")
        add(Protocol::udp);
    if (protocol != "tcp" && protocol != "udp" && protocol != "both")
        throw Error("expected tcp, udp or both");
}

void add_backup(std::vector<Endpoint>& backups, const Endpoint& target) {
    if (!target.port || target.address.is_unspecified())
        throw Error("backend requires a specific target address and port");
    if (backups.size() >= 7)
        throw Error("at most eight targets including the primary");
    if (std::ranges::find(backups, target) != backups.end())
        throw Error("duplicate backend target");
    backups.push_back(target);
}

void parse_udp_pool(UdpPools& pools, const std::filesystem::path& root,
                    std::span<const std::string> args) {
    UdpPoolKey key = ServiceId{};
    if (!args.empty() && args[0].contains(':')) {
        key = parse_endpoint(args[0]);
        args = args.subspan(1);
    } else if (!args.empty() && args[0].find_first_not_of("0123456789") == std::string::npos) {
        key = number<ServiceId>(args[0], 1, 65535);
        args = args.subspan(1);
    }
    if (args.size() < 2 || args.size() > 9 || !valid_health_id(args[1]))
        throw Error(
            "expected udp-pool [ID|LISTEN] FILE PRIMARY [NAME=TARGET ...], up to eight targets");
    const std::filesystem::path file = args[0];
    if (!file.has_filename() || file.filename() == "." || file.filename() == ".." ||
        args[0].size() > 2048 || args[0].contains(':') ||
        std::ranges::any_of(args[0], [](unsigned char c) { return c < 32 || c == 127; }))
        throw Error("udp-pool requires a local health file");
    // A relative spelling or a directory alias must not create a second
    // identity for the same health file. Never resolve the final component,
    // since the snapshot reader rejects symlinks there.
    const auto parent = std::filesystem::absolute(root / file).parent_path();
    UdpPool pool{std::filesystem::weakly_canonical(parent) / file.filename(), {{args[1], {}}}};
    std::set<std::string> names{args[1]};
    for (const auto& field : args.subspan(2)) {
        const auto sep = field.find('=');
        const auto name = field.substr(0, sep);
        if (sep == std::string::npos || !valid_health_id(name) || !names.insert(name).second)
            throw Error("invalid or duplicate udp-pool target name");
        pool.targets.emplace_back(name, parse_endpoint(std::string_view(field).substr(sep + 1)));
    }
    if (pools.size() >= 256 || !pools.emplace(key, std::move(pool)).second)
        throw Error("duplicate udp-pool or more than 256 pools");
}

void check_udp_pools(Config& c, UdpPools pools) {
    std::map<std::filesystem::path, std::map<std::string, Endpoint>> files;
    for (auto& [key, pool] : pools) {
        auto& primary = pool.targets.front().second;
        // Populate the same alternatives as TCP so every target participates in
        // map cycles, mesh overlap, target-source and bundle validation.
        auto& backups = [&]() -> std::vector<Endpoint>& {
            if (const auto* listener = std::get_if<Endpoint>(&key)) {
                const auto map = c.direct.mappings.find({Protocol::udp, *listener});
                if (c.role != Role::forward || map == c.direct.mappings.end())
                    throw Error("udp-pool LISTEN requires an existing UDP map");
                primary = map->second.target;
                return map->second.backups;
            }
            const auto id = std::get<ServiceId>(key);
            if (c.role != Role::exit || c.protocol != Protocol::udp || !c.services.contains(id))
                throw Error("udp-pool [ID] requires an existing UDP exit service");
            primary = c.services.at(id);
            return c.backups[id];
        }();
        auto& names = files[pool.file];
        if (files.size() > 16)
            throw Error("at most sixteen udp-pool health files");
        for (const auto& [name, target] : pool.targets) {
            const auto [it, inserted] = names.emplace(name, target);
            if (!inserted && it->second != target)
                throw Error("a udp-pool health name cannot represent different targets");
            if (name != pool.targets.front().first) {
                if (target == primary)
                    throw Error("udp-pool duplicates the primary target");
                add_backup(backups, target);
            }
        }
    }
    (c.role == Role::forward ? c.direct.udp_pools : c.udp_pools) = std::move(pools);
}

void check_maps(const DirectConfig& c) {
    if (c.mappings.empty())
        throw Error("forward requires at least one map");

    // Include every possible failover edge. Remove roots iteratively so even a
    // long acyclic chain of mapped ports cannot exhaust the call stack.
    std::map<PortKey, std::size_t> incoming;
    for (const auto& [key, mapping] : c.mappings)
        incoming.emplace(key, 0);
    const auto edges = [&](const PortKey& key, auto visit) {
        const auto& mapping = c.mappings.at(key);
        const auto follow = [&](const Endpoint& address) {
            const auto it = incoming.find({key.first, address});
            if (it != incoming.end())
                visit(*it);
        };
        follow(mapping.target);
        for (const auto& backup : mapping.backups)
            follow(backup);
    };
    for (const auto& [key, count] : incoming)
        edges(key, [](auto& next) { ++next.second; });
    std::vector<PortKey> roots;
    for (const auto& [key, count] : incoming)
        if (!count)
            roots.push_back(key);
    for (std::size_t i = 0; i < roots.size(); ++i) {
        const auto key = roots[i];
        edges(key, [&](auto& next) {
            if (!--next.second)
                roots.push_back(next.first);
        });
    }
    if (roots.size() != incoming.size())
        throw Error("cycle in port mappings");
}
} // namespace

Config single_mapping(std::string_view protocol, std::string_view local, std::string_view target,
                      std::string_view cidrs) {
    Config c;
    c.role = Role::forward;
    add_map(c.direct, protocol, local, target, cidrs);
    return c;
}

bool Mapping::allows(const Address& address) const {
    if (sources.empty())
        return address.is_loopback();
    return std::ranges::any_of(sources, [&](const Source& s) { return s.matches(address); });
}

bool Config::overlaps_service(const Endpoint& base, unsigned slots) const {
    if (!base.port)
        return false;
    const auto matches = [&](const Endpoint& target) {
        return target.address == base.address && target.port >= base.port &&
               target.port <= base.port + slots;
    };
    for (const auto& [id, primary] : services)
        if (matches(primary) || std::ranges::any_of(backups_for(id), matches))
            return true;
    return false;
}

Mask parse_paths(std::string_view list) {
    Mask allowed = 0;
    for (;;) {
        const auto comma = list.find(',');
        const auto mask = bit(static_cast<PathId>(number(list.substr(0, comma), 1, max_paths)));
        if (allowed & mask)
            throw Error("repeated path");
        allowed |= mask;
        if (comma == std::string_view::npos)
            break;
        list.remove_prefix(comma + 1);
    }
    return allowed;
}

bool Source::matches(const Address& ip) const {
    if (const auto* net = std::get_if<asio::ip::network_v4>(&network)) {
        return ip.is_v4() &&
               asio::ip::network_v4(ip.to_v4(), net->prefix_length()).network() == net->network();
    }
    const auto& net = std::get<asio::ip::network_v6>(network);
    return ip.is_v6() &&
           asio::ip::network_v6(ip.to_v6(), net.prefix_length()).network() == net.network();
}

std::optional<Policy> Config::policy_for(const Address& source, ServiceId service) const {
    if (!services.contains(service))
        return {};
    for (const auto& rule : rules) {
        if ((rule.policy.service && rule.policy.service != service) || !rule.source.matches(source))
            continue;
        Policy p{rule.policy.mode, rule.policy.allowed, service};
        // Classify only after matching the source ACL. A zero intersection
        // cannot fall through to a later, broader source rule.
        if (!carriers.empty()) {
            const auto match = carriers.find(carrier_for(source));
            if (match != carriers.end()) {
                p.allowed &= match->second.allowed;
                p.mode = match->second.mode;
                if (!p.allowed)
                    return {};
            }
        }
        return p;
    }
    return {};
}

Mask Config::mask() const {
    Mask result = 0;
    for (const auto& link : links)
        result |= bit(link.path.id);
    return result;
}

static Config read_config_impl(std::istream& input, const std::filesystem::path& root,
                               bool allow_network) {
    Config c;
    bool ip = false, first = true;
    std::map<Endpoint, std::vector<Endpoint>> map_backups;
    UdpPools udp_pools;
    Mask standby = 0;
    std::map<PathId, unsigned> weights, capacities, costs;
    std::map<PathId, std::uint64_t> limits;
    PoolTrust pool;
    std::set<std::string> fields;
    std::size_t n = 0;
    for (std::string line; std::getline(input, line);) {
        ++n;
        std::istringstream parts(line.substr(0, line.find('#')));
        std::string key;
        if (!(parts >> key))
            continue;
        std::vector<std::string> args;
        for (std::string s; parts >> s;)
            args.push_back(s);
        if (first && allow_network && key == "role" && args.size() == 1 && args[0] == "network")
            return read_overlay(input, root, n);
        if (first && allow_network && key == "role" && args.size() == 1 && args[0] == "managed") {
            std::string extra;
            if (std::getline(input, extra) || !input.eof())
                throw Error("role managed uses the pinned node directory only");
            return load_membership(root.empty() ? std::filesystem::path(".") : root);
        }
        first = false;
        try {
            const auto count = args.size();
            if (key != "path" && key != "reverse-path" && key != "via" && key != "punch" &&
                key != "limit" && key != "uplink" && key != "quota" && key != "weight" &&
                key != "carrier" && key != "capacity" && key != "cost" && key != "carrier-file" &&
                key != "rule" && key != "service" && key != "map" && key != "backend" &&
                key != "rate" && key != "source-rate" && key != "pool-source" &&
                key != "udp-pool" && !fields.insert(key).second)
                throw Error("repeated option");
            if (key == "kernel" && count == 1) {
                if (args[0] == "auto")
                    c.kernel = KernelMode::automatic;
                else if (args[0] == "required")
                    c.kernel = KernelMode::required;
                else if (args[0] != "off")
                    throw Error("expected kernel off, auto or required");
            } else if (key == "xdp" && count == 2) {
                if ((args[0] != "auto" && args[0] != "native") || !valid_label(args[1]) ||
                    args[1].size() > 15)
                    throw Error("expected xdp auto|native DEVICE");
                c.xdp = args[0] == "native" ? KernelMode::required : KernelMode::automatic;
                c.xdp_device = args[1];
            } else if (key == "kernel-headers" && count == 1) {
                c.kernel_headers = parse_paths(args[0]);
            } else if (key == "access-key" && count == 1) {
                c.access_key = (root / args[0]).lexically_normal();
            } else if (key == "measure-key" && count == 1) {
                c.measure_key = (root / args[0]).lexically_normal();
            } else if (key == "measure-ms" && count == 1) {
                c.measure_interval = Millis{number(args[0], 250, 60000)};
            } else if (key == "uplink" && count == 3) {
                const auto mask = parse_paths(args[0]);
                const auto address = parse_ip(args[2]);
                if (!usable_pool_ip(address) || !valid_label(args[1]) || args[1].size() > 15)
                    throw Error("expected uplink IDS DEVICE SOURCE_IP");
                for (PathId i = 1; i <= max_paths; ++i)
                    if ((mask & bit(i)) && !c.uplinks.emplace(i, Uplink{args[1], address}).second)
                        throw Error("duplicate uplink");
            } else if (key == "access-bind" && count == 1) {
                c.access_bind = parse_ip(args[0]);
            } else if (key == "pool-trust" && count == 2) {
                pool.group = args[0];
                pool.issuer = args[1];
            } else if (key == "pool-source" && count == 1) {
                if (pool.sources.size() >= 4)
                    throw Error("up to four pool sources");
                if (args[0].starts_with("https://")) {
                    if (args[0].size() > 2048 || args[0].find('@') != std::string::npos)
                        throw Error("invalid HTTPS source");
                    pool.sources.push_back(args[0]);
                } else {
                    if (args[0].contains("://") || args[0].size() > 2048)
                        throw Error("pool sources require HTTPS or a local file");
                    pool.sources.push_back((root / args[0]).lexically_normal().string());
                }
            } else if (key == "pool-interval" && count == 1) {
                pool.interval = number(args[0], 1, 86400);
            } else if (key == "pool-ca" && count == 1) {
                pool.ca = (root / args[0]).lexically_normal();
            } else if (key == "map" && (count == 3 || count == 4)) {
                add_map(c.direct, args[0], args[1], args[2], count == 4 ? args[3] : "");
            } else if (key == "udp-pool") {
                parse_udp_pool(udp_pools, root, args);
            } else if (key == "backend" && (count == 1 || count == 2)) {
                const auto target = parse_endpoint(args.back());
                if (count == 2 && args[0].contains(':'))
                    add_backup(map_backups[parse_endpoint(args[0])], target);
                else {
                    const ServiceId id = count == 1 ? 0 : number<ServiceId>(args[0], 1, 65535);
                    add_backup(c.backups[id], target);
                }
            } else if (key == "carrier-file" && count == 1) {
                c.carrier_files.emplace_back(args[0]);
            } else if (key == "carrier" && count == 3) {
                if (!valid_label(args[0]) ||
                    !c.carriers.emplace(args[0], Policy{mode_for(args[1]), parse_paths(args[2])})
                         .second)
                    throw Error("invalid or duplicate carrier");
            } else if (key == "quota" && count == 2) {
                const auto paths = args[0] == "all" ? Mask{} : parse_paths(args[0]);
                c.quotas.push_back({paths, (root / args[1]).lexically_normal()});
            } else if (key == "limit" && count == 2) {
                if (!limits
                         .emplace(number<PathId>(args[0], 1, max_paths),
                                  number<std::uint64_t>(args[1], 0, UINT64_MAX))
                         .second)
                    throw Error("duplicate limit");
            } else if (key == "via" && (count == 2 || count == 3)) {
                const auto id = number<PathId>(args[0], 1, max_paths);
                PunchConfig registration{args[1], {}};
                if (count == 3)
                    registration.refresh = Millis{number(args[2], 250, 30000)};
                if (!c.punches.emplace(id, std::move(registration)).second)
                    throw Error("repeated registration for path");
            } else if (key == "punch" && (count == 3 || count == 4)) {
                const auto id = number<PathId>(args[0], 1, max_paths);
                PunchConfig punch{args[1], args[2]};
                if (count == 4)
                    punch.refresh = Millis{number(args[3], 250, 30000)};
                if (!c.punches.emplace(id, std::move(punch)).second)
                    throw Error("duplicate punch");
            } else if ((key == "weight" || key == "capacity" || key == "cost") && count == 2) {
                auto& values = key == "weight" ? weights : key == "capacity" ? capacities : costs;
                const auto high = key == "weight"     ? 1000u
                                  : key == "capacity" ? 1000000000u
                                                      : 1000000u;
                const auto value = number<unsigned>(args[1], key == "cost" ? 0u : 1u, high);
                if (!values.emplace(number<PathId>(args[0], 1, max_paths), value).second)
                    throw Error("duplicate " + key);
            } else if ((key == "path" || key == "reverse-path") && count >= 4 && count <= 6) {
                const auto id = static_cast<PathId>(number(args[0], 1, max_paths));
                if (bit(id) & c.mask())
                    throw Error("duplicate path id");
                const unsigned cost = count >= 5 ? number(args[4], 0, 60000) : 0;
                Link link{{id, args[1], cost}, parse_endpoint(args[2]), parse_endpoint(args[3])};
                link.reverse = key == "reverse-path";
                if (count == 6)
                    link.tx_limit = number<std::uint64_t>(args[5], 0, UINT64_MAX);
                c.links.push_back(std::move(link));
            } else if (key == "service" && (count == 1 || count == 2)) {
                const ServiceId id = count == 1 ? 0 : number<ServiceId>(args[0], 1, 65535);
                const auto address = parse_endpoint(args.back());
                if (!address.port || address.address.is_unspecified())
                    throw Error("expected a specific service address and port");
                if (!c.services.emplace(id, address).second)
                    throw Error("repeated service id");
            } else if (key == "rate" && (count == 2 || count == 3)) {
                const ServiceId id = count == 2 ? 0 : number<ServiceId>(args[0], 1, 65535);
                auto& rate = c.rates[id];
                if (rate.upload || rate.download)
                    throw Error("duplicate rate for service");
                rate.upload = number(args[count - 2], 0, 1000000000);
                rate.download = number(args.back(), 0, 1000000000);
                if (!rate.upload && !rate.download)
                    throw Error("rate needs a nonzero upload or download limit in KiB/s");
            } else if (key == "source-rate" && (count == 1 || count == 2)) {
                const ServiceId id = count == 1 ? 0 : number<ServiceId>(args[0], 1, 65535);
                auto& rate = c.rates[id];
                if (rate.per_source)
                    throw Error("duplicate source-rate for service");
                rate.per_source = number(args.back(), 1, 1000000000);
            } else if (key == "rule" && (count == 3 || count == 4)) {
                const auto start = count - 3;
                Rule rule{parse_source(args[start]),
                          {mode_for(args[start + 1]),
                           args.back() == "all" ? Mask{} : parse_paths(args.back())},
                          args.back() == "all"};
                if (start)
                    rule.policy.service = number<ServiceId>(args[0], 1, 65535);
                c.rules.push_back(rule);
            } else if (key == "ip-policy" && count == 2) {
                c.ip_policy =
                    Policy{mode_for(args[0]), args[1] == "all" ? Mask{} : parse_paths(args[1])};
            } else if (key == "permit" && count == 2) {
                c.permit = PermitFile{args[0], args[1], {}};
            } else if (count != 1)
                throw Error("wrong number of arguments");
            else if (key == "role" && args[0] == "entry")
                c.role = Role::entry;
            else if (key == "role" && args[0] == "exit")
                c.role = Role::exit;
            else if (key == "role" && args[0] == "relay")
                c.role = Role::relay;
            else if (key == "role" && args[0] == "rendezvous")
                c.role = Role::rendezvous;
            else if (key == "role" && args[0] == "transit")
                c.role = Role::transit;
            else if (key == "mesh-file")
                c.mesh_file = args[0];
            else if (key == "self")
                c.self = args[0];
            else if (key == "identity-file")
                c.identity = args[0];
            else if (key == "role" && args[0] == "forward")
                c.role = Role::forward;
            else if (key == "connect-ms")
                c.connect_timeout = Millis{number(args[0], 50, 60000)};
            else if (key == "backend-cooldown-ms")
                c.backend_cooldown = Millis{number(args[0], 50, 600000)};
            else if (key == "udp-idle-ms")
                c.direct.udp_idle = Millis{number(args[0], 100, 86400000)};
            else if (key == "max-flows")
                c.direct.max_flows = number(args[0], 1, 65535);
            else if (key == "protocol" && args[0] == "tcp")
                c.protocol = Protocol::tcp;
            else if (key == "protocol" && args[0] == "udp")
                c.protocol = Protocol::udp;
            else if (key == "protocol" && args[0] == "ip") {
                c.protocol = Protocol::udp;
                ip = true;
            } else if (key == "transport" && args[0] == "udp")
                c.transport = Protocol::udp;
            else if (key == "transport" && args[0] == "tcp")
                c.transport = Protocol::tcp;
            else if (key == "target-source")
                c.target_source = parse_ip(args[0]);
            else if (key == "key-file")
                c.key = args[0];
            else if (key == "device-key")
                c.device_key = args[0];
            else if (key == "peer-key") {
                c.peer_key = args[0];
                if (c.peer_key != "revoked")
                    parse_device_peer(c.peer_key);
            } else if (key == "rekey-seconds")
                c.rekey_seconds = number(args[0], 5, 86400);
            else if (key == "cipher")
                c.cipher = parse_cipher(args[0]);
            else if (key == "listen")
                c.listen = parse_endpoint(args[0]);
            else if (key == "left")
                c.left = parse_endpoint(args[0]);
            else if (key == "right")
                c.right = parse_endpoint(args[0]);
            else if (key == "probe-ms")
                c.interval = Millis{number(args[0], 50, 5000)};
            else if (key == "tcp-window")
                c.tcp_window = number<std::size_t>(args[0], TcpWindow::initial, TcpWindow::maximum);
            else if (key == "path-mtu")
                c.path_mtu = number<std::size_t>(args[0], Config::min_path_mtu, 65535);
            else if (key == "client-rtt-ms")
                c.client_rtt_ms = number(args[0], 1, 60000);
            else if (key == "idle-probe-ms")
                c.idle_interval = Millis{number(args[0], 50, 60000)};
            else if (key == "relay-paths")
                c.relay_paths = parse_paths(args[0]);
            else if (key == "relay-limit")
                c.relay_limit = number<std::uint64_t>(args[0], 0, UINT64_MAX);
            else if (key == "standby")
                standby = parse_paths(args[0]);
            else if (key == "ip-pool")
                c.ip_pool = args[0] == "all" ? Mask{} : parse_paths(args[0]);
            else if (key == "pin")
                c.pinned_ip = number<PathId>(args[0], 1, max_paths);
            else
                throw Error("unknown directive or invalid value");
        } catch (const std::exception& e) {
            throw Error("config line " + std::to_string(n) + ": " + e.what());
        }
    }
    if (input.bad())
        throw Error("reading config failed");
    if (ip != c.ip_policy.has_value())
        throw Error("protocol ip and ip-policy MODE all|PATHS must be used together");
    if (ip) {
        if (!c.device_mode() || !c.services.empty() || !c.rules.empty() || c.target_source ||
            !c.carrier_files.empty() || !c.mesh_file.empty() || c.kernel != KernelMode::off ||
            c.ip_pool || c.xdp != KernelMode::off)
            throw Error("protocol ip requires device keys and dedicated paths without services");
        if (!c.ip_policy->allowed)
            c.ip_policy->allowed = c.mask();
        if (c.ip_policy->allowed & ~c.mask())
            throw Error("ip-policy refers to an unknown path");
    }
    for (const auto& [id, rate] : c.rates) {
        if ((c.role != Role::entry && c.role != Role::exit) || !c.services.contains(id))
            throw Error("rate requires an existing endpoint service");
        if (rate.per_source && c.role != Role::entry)
            throw Error("source-rate requires an entry");
    }
    if (fields.contains("backend-cooldown-ms") && c.backups.empty() && map_backups.empty())
        throw Error("backend-cooldown-ms requires a backend");
    if (!map_backups.empty() && c.role != Role::forward)
        throw Error("backend LISTEN TARGET requires role forward");
    for (auto& [listener, backups] : map_backups) {
        const auto it = c.direct.mappings.find({Protocol::tcp, listener});
        if (it == c.direct.mappings.end())
            throw Error("backend requires an existing TCP map listener");
        if (std::ranges::find(backups, it->second.target) != backups.end())
            throw Error("backend duplicates the primary target");
        it->second.backups = std::move(backups);
    }
    if (!c.backups.empty() && (c.role != Role::exit || c.protocol != Protocol::tcp))
        throw Error("backend [ID] TARGET requires a TCP exit");
    for (const auto& [id, backups] : c.backups) {
        const auto it = c.services.find(id);
        if (it == c.services.end())
            throw Error("backend refers to an unknown service");
        if (std::ranges::find(backups, it->second) != backups.end())
            throw Error("backend duplicates the primary target");
    }
    if (c.role == Role::exit && c.protocol == Protocol::tcp) {
        if (c.connect_timeout > Millis{30000})
            throw Error("TCP exit connect-ms cannot exceed the 30000 ms stall limit");
        if (!fields.erase("connect-ms") && !c.backups.empty())
            c.connect_timeout = Millis{10000};
    }
    check_udp_pools(c, std::move(udp_pools));
    c.standby_mask = standby;
    if (c.pinned_ip && !c.ip_pool)
        throw Error("pin requires an ip-pool");
    if (c.ip_pool) {
        if (!c.mesh_file.empty() || !c.punches.empty() ||
            (c.role != Role::entry && c.role != Role::exit))
            throw Error("ip-pool requires fixed endpoint paths");
        if (!*c.ip_pool)
            c.ip_pool = c.mask();
        if (!*c.ip_pool || (*c.ip_pool & ~c.mask()))
            throw Error("ip-pool refers to an unknown path");
        if (c.pinned_ip && !(bit(c.pinned_ip) & *c.ip_pool))
            throw Error("pin must be a member of ip-pool");
        for (const auto& l : c.links)
            if (!usable_pool_ip(l.bind.address) || !usable_pool_ip(l.peer.address))
                throw Error("ip-pool requires explicit unicast IPs without IPv6 scopes");
    }
    fields.erase("xdp");
    if (c.xdp != KernelMode::off &&
        (c.role != Role::relay || c.protocol != Protocol::udp || !c.listen.address.is_v4() ||
         c.listen.address.is_unspecified()))
        throw Error("xdp requires a fixed IPv4 UDP relay with a specific listening address");
    if (c.xdp == KernelMode::required && !c.quotas.empty())
        throw Error("native xdp cannot enforce quotas, use xdp auto for socket fallback");
    fields.erase("kernel");
    fields.erase("kernel-headers");
    if (c.kernel_headers &&
        (c.kernel != KernelMode::required || (c.role != Role::entry && c.role != Role::exit)))
        throw Error("kernel-headers requires kernel required and endpoint quotas");
    if (fields.contains("cipher") && c.role != Role::entry && c.role != Role::exit)
        throw Error("cipher applies only to tunnel endpoints");
    const bool tunnel = c.role == Role::entry || c.role == Role::exit;
    if (c.device_mode() || !c.peer_key.empty() || fields.contains("rekey-seconds")) {
#ifndef FLAYER_HAVE_DEVICE_TLS
        throw Error("device mode requires a build with device TLS support");
#endif
        if (!tunnel || !c.device_mode() || c.peer_key.empty() || !c.key.empty())
            throw Error("device mode requires entry or exit with device-key and peer-key "
                        "instead of key-file");
        if (c.cipher == Cipher::none)
            throw Error("device mode requires an encrypted cipher");
    }
    if (fields.contains("tcp-window") && (!tunnel || c.protocol != Protocol::tcp))
        throw Error("tcp-window requires a TCP service on a tunnel endpoint");
    if (c.target_source && c.role != Role::exit &&
        !(c.role == Role::relay && c.protocol == Protocol::tcp))
        throw Error("target-source only applies to an exit or TCP relay");
    if ((c.relay_paths || c.relay_limit) &&
        (c.role != Role::rendezvous || !c.relay_paths || !c.relay_limit))
        throw Error("relay-paths and relay-limit must be used together on rendezvous");
    if ((c.transport || !c.punches.empty()) &&
        (!c.mesh_file.empty() || (c.role != Role::entry && c.role != Role::exit)))
        throw Error("transport and punch require manual endpoint paths");
    if (!c.punches.empty() && (c.outer() != Protocol::udp || c.permit))
        throw Error("punch requires UDP transport without a fixed path permit");
    for (const auto& [id, options] : c.punches) {
        const auto path =
            std::ranges::find_if(c.links, [id](const auto& l) { return l.path.id == id; });
        if (path == c.links.end())
            throw Error("punch refers to an unknown path");
        if (options.relayed())
            continue;
        const auto scope = parse_source(options.scope);
        if (path->bind.address.is_v4() !=
            std::holds_alternative<asio::ip::network_v4>(scope.network))
            throw Error("punch scope address family must match path");
    }
    if (fields.contains("pool-trust") || fields.contains("pool-interval") || !pool.ca.empty() ||
        !pool.sources.empty()) {
        if (!valid_label(pool.group) || pool.issuer.size() != 64 || c.mesh_file.empty())
            throw Error("pool updates require mesh-file and pool-trust GROUP PUBLIC_KEY");
        c.pool = std::move(pool);
    }
    if (!c.access_key.empty() && c.mesh_file.empty())
        throw Error("access-key requires a client mesh");
    if ((!c.measure_key.empty() && c.mesh_file.empty()) ||
        (fields.contains("measure-ms") && c.measure_key.empty()))
        throw Error("segment measurement requires mesh-file and a dedicated measure-key");
    if (c.access_bind &&
        (c.role != Role::entry || c.mesh_file.empty() || !usable_pool_ip(*c.access_bind)))
        throw Error("access-bind requires a mesh entry");
    if (!c.uplinks.empty() && (c.role != Role::entry || !c.punches.empty() || c.permit))
        throw Error("uplinks require entry paths without rendezvous or a fixed permit");
    if (!c.mesh_file.empty()) {
        if (!fields.contains("role") || !fields.contains("protocol") ||
            (c.role != Role::entry && c.role != Role::exit && c.role != Role::transit) ||
            !c.links.empty() || c.permit)
            throw Error(
                "mesh-file requires entry, exit or transit without manual paths or permits");
        if (c.role == Role::transit) {
            for (const auto& name : fields)
                if (name != "role" && name != "protocol" && name != "self" && name != "mesh-file" &&
                    name != "listen" && name != "identity-file" && name != "pool-trust" &&
                    name != "pool-interval" && name != "pool-ca" && name != "measure-key" &&
                    name != "measure-ms" && name != "access-key")
                    throw Error("invalid transit directive");
            if (c.self.empty() || !limits.empty() || !weights.empty() || !costs.empty() ||
                !capacities.empty() || !c.carriers.empty() || !c.carrier_files.empty() ||
                !c.rules.empty() || !c.services.empty() || !c.direct.mappings.empty())
                throw Error("transit expects only its mesh and local identity");
        } else if (!c.self.empty() || !c.identity.empty())
            throw Error("only a transit node may declare self and identity-file");
        configure_mesh(c, root);
    } else if (!c.self.empty() || !c.identity.empty() || c.role == Role::transit)
        throw Error("transit identity requires mesh-file");
    // Roaming meshes select the UDP carrier when the topology is loaded.
    if (fields.contains("path-mtu") && (!tunnel || c.outer() != Protocol::udp))
        throw Error("path-mtu requires UDP transport on a tunnel endpoint");
    for (const auto& [id, uplink] : c.uplinks) {
        for (const auto& [other, peer] : c.uplinks)
            if (other != id && uplink.source == peer.source && uplink.device != peer.device)
                throw Error("one source IP cannot be pinned to multiple devices");
        auto it = std::ranges::find_if(c.links, [id](const Link& l) { return l.path.id == id; });
        if (it == c.links.end() || it->reverse ||
            it->bind.address.is_v4() != uplink.source.is_v4() ||
            (!c.mesh && it->bind.address != uplink.source))
            throw Error("uplink must match a configured path and local source");
        it->device = uplink.device;
        it->bind.address = uplink.source;
    }
    if (c.kernel_headers && c.quotas.empty())
        throw Error("kernel-headers requires a quota");
    if (!c.quotas.empty()) {
        if (c.role == Role::forward)
            throw Error("quota requires a tunnel or relay");
        const bool endpoint = c.role == Role::entry || c.role == Role::exit;
        Mask seen = 0;
        std::set<std::filesystem::path> files;
        for (auto& binding : c.quotas) {
            if (!endpoint && binding.paths)
                throw Error("server quota requires all");
            if (!binding.paths)
                binding.paths = endpoint ? c.mask() : ~Mask{};
            if (!binding.paths || (endpoint && (binding.paths & ~c.mask())))
                throw Error("quota refers to an unknown path");
            if ((binding.paths & seen) || !files.insert(binding.file).second)
                throw Error("overlapping quota or duplicate quota file, group paths with commas");
            seen |= binding.paths;
        }
        if (c.kernel_headers & ~seen)
            throw Error("kernel-headers refers to a path without a quota");
    }
    if (c.role == Role::transit)
        return c;
    for (auto& rule : c.rules)
        if (rule.all)
            rule.policy.allowed = c.mask();
    for (auto& link : c.links) {
        if (auto limit = limits.extract(link.path.id); !limit.empty()) {
            if (link.tx_limit)
                throw Error("duplicate limit");
            link.tx_limit = limit.mapped();
        }
        if (auto weight = weights.extract(link.path.id); !weight.empty())
            link.path.weight = weight.mapped();
        if (auto value = capacities.extract(link.path.id); !value.empty())
            link.path.capacity_kbps = value.mapped();
        if (auto value = costs.extract(link.path.id); !value.empty())
            link.path.cost = value.mapped();
    }
    if (!weights.empty() || !limits.empty())
        throw Error("weight or limit refers to an unknown path");
    if (!capacities.empty() || !costs.empty())
        throw Error("capacity or cost refers to an unknown path");
    if ((!c.carriers.empty() || !c.carrier_files.empty() || c.client_rtt_ms) &&
        c.role != Role::entry)
        throw Error("carrier rules and client measurements require an entry");
    if (!c.carriers.empty() && c.carrier_files.empty())
        throw Error("carrier rules require a carrier-file");
    if (c.client_rtt_ms && c.protocol != Protocol::tcp)
        throw Error("client-rtt-ms requires TCP");
    for (const auto& [name, p] : c.carriers)
        if (p.allowed & ~c.mask())
            throw Error("carrier refers to an unknown path");
    const auto direct_fields =
        fields.count("connect-ms") + fields.count("udp-idle-ms") + fields.count("max-flows");
    if (c.role == Role::forward) {
        if (fields.size() != direct_fields + fields.count("backend-cooldown-ms") + 1 ||
            !c.services.empty() || !c.links.empty() || !c.rules.empty())
            throw Error(
                "forward accepts only map, backend, udp-pool, backend-cooldown-ms, connect-ms, "
                "udp-idle-ms and max-flows");
        if (fields.contains("connect-ms"))
            c.direct.connect_timeout = c.connect_timeout;
        c.direct.backend_cooldown = c.backend_cooldown;
        check_maps(c.direct);
        return c;
    }
    if (direct_fields || !c.direct.mappings.empty())
        throw Error("map and its options require role forward");
    if (!fields.contains("role") || !fields.contains("protocol"))
        throw Error("role and protocol required");
    if (fields.contains("idle-probe-ms") && c.idle_interval < c.interval)
        throw Error("idle-probe-ms must be at least probe-ms");
    const bool tcp = c.outer() == Protocol::tcp;
    if (c.role == Role::rendezvous) {
        if (fields.size() != (c.relay_paths ? 6u : 4u) || tcp || !c.listen.port || c.key.empty() ||
            !c.links.empty() || !c.services.empty() || !c.rules.empty())
            throw Error("rendezvous requires protocol udp, listen, key-file and optional "
                        "relay-paths with relay-limit");
        return c;
    }
    if (c.role == Role::relay) {
        if (!c.services.empty() || !c.links.empty() || !c.rules.empty() ||
            fields.size() != (c.target_source ? 6u : 5u) || !fields.contains("left") ||
            !c.listen.port || !c.right.port || c.left.address.is_unspecified() ||
            c.right.address.is_unspecified() ||
            c.listen.address.is_v4() != c.left.address.is_v4() ||
            (tcp ? c.left.port != 0
                 : (!c.left.port || c.left == c.right ||
                    c.left.address.is_v4() != c.right.address.is_v4())))
            throw Error("relay requires listen, left (TCP port 0) and right");
        if (c.target_source && c.target_source->is_v4() != c.right.address.is_v4())
            throw Error("target-source must match the relay target address family");
        if (points_to_self(c.listen, c.left) || points_to_self(c.listen, c.right))
            throw Error("relay peer points back to its own listener");
        return c;
    }
    if (fields.contains("listen") || fields.contains("left") || fields.contains("right") ||
        (!ip && c.services.empty()) || c.links.empty() || (c.key.empty() && !c.device_mode()))
        throw Error("endpoint requires a specific service address and port, paths and either "
                    "key-file or device-key with peer-key");
    if (c.services.contains(0) && c.services.size() != 1)
        throw Error("use either one unnumbered service or consistently numbered services");
    const bool entry = c.role == Role::entry;
    std::set<Endpoint> listeners;
    c.visit_services([&](ServiceId, const Endpoint& address) {
        if (c.target_source && c.target_source->is_v4() != address.address.is_v4())
            throw Error("target-source must match every target address family");
        if (entry && !listeners.insert(address).second)
            throw Error("services cannot share an entry listener");
        for (const auto& l : c.links)
            if (c.outer() == c.protocol &&
                (points_to_self(l.bind, address) ||
                 ((entry || l.reverse) && points_to_self(address, l.peer))))
                throw Error("a path conflicts with a service");
    });
    if (!ip &&
        ((c.role == Role::entry && c.rules.empty()) || (c.role == Role::exit && !c.rules.empty())))
        throw Error("rules are required on entry and forbidden on exit");
    if (standby & ~c.mask())
        throw Error("standby refers to an unknown path");
    // Every doubling of a pool weight gives that candidate a 10 ms advantage.
    // Compute this on reload, never in the per-packet scheduler. Standby
    // candidates compete with other standbys only.
    unsigned regular_weight = 1, spare_weight = 1;
    if (c.ip_pool)
        for (const auto& l : c.links) {
            if (!(*c.ip_pool & bit(l.path.id)))
                continue;
            auto& high = (standby & bit(l.path.id)) ? spare_weight : regular_weight;
            high = std::max(high, l.path.weight);
        }
    for (auto& l : c.links) {
        l.path.standby = l.path.standby || (standby & bit(l.path.id)) != 0;
        if (c.ip_pool && (*c.ip_pool & bit(l.path.id))) {
            const double high = l.path.standby ? spare_weight : regular_weight;
            l.path.preference_ms = 10.0 * std::log2(high / l.path.weight);
        }
        if (!l.available)
            continue;
        if (points_to_self(l.bind, l.peer))
            throw Error("a path points to itself");
        for (const auto& other : c.links)
            if (l.path.id != other.path.id && l.bind.port && l.bind.port == other.bind.port &&
                l.bind.address.is_v4() == other.bind.address.is_v4() &&
                (l.bind.address == other.bind.address || l.bind.address.is_unspecified()))
                throw Error("paths cannot share a local listening socket");
        if (l.reverse && (!tcp || l.bind.address.is_unspecified()))
            throw Error("reverse-path requires TCP transport and an explicit local IP");
        const bool dial = l.dials_tcp(c.role);
        if (l.bind.address.is_v4() != l.peer.address.is_v4() || l.peer.address.is_unspecified() ||
            (l.bind.port == 0) != (tcp && dial) || (l.peer.port == 0) != (tcp && !dial))
            throw Error("bad path endpoints: only the TCP dialer uses port 0");
    }
    for (const auto& r : c.rules) {
        if (r.policy.service && !c.services.contains(r.policy.service))
            throw Error("rule refers to an unknown service");
        if (r.policy.allowed & ~c.mask())
            throw Error("rule refers to an unknown path");
    }
    return c;
}

Config read_config(std::istream& input, const std::filesystem::path& root) {
    return read_config_impl(input, root, true);
}

static Config load_config_impl(const std::filesystem::path& source, bool allow_network) {
    const auto path = std::filesystem::is_directory(source) ? source / "flayer.local.conf" : source;
    std::ifstream input(path);
    if (!input)
        throw Error("cannot open config");
    auto c = read_config_impl(input, path.parent_path(), allow_network);
    if (!c.quotas.empty()) {
        // Validate without sampling or changing the accounting period.
        const Quotas check(c.quotas);
    }
    if (!c.carrier_files.empty()) {
        for (auto& file : c.carrier_files)
            if (file.is_relative())
                file = path.parent_path() / file;
        c.prefixes = std::make_shared<CarrierMap>(c.carrier_files);
    }
    if (!c.key.empty() && c.key.is_relative())
        c.key = path.parent_path() / c.key;
    if (c.device_mode() && c.device_key.is_relative())
        c.device_key = path.parent_path() / c.device_key;
    if (!c.access_key.empty()) {
        Secret<32> access;
        read_key(c.access_key, access.bytes);
        c.access_key_id = key_id(access.bytes);
        for (const auto& file : {c.key, c.measure_key}) {
            if (file.empty())
                continue;
            Secret<32> other;
            read_key(file, other.bytes);
            if (!sodium_memcmp(access.bytes.data(), other.bytes.data(), 32))
                throw Error("access-key must be distinct from the other keys");
        }
    }
    if (!c.measure_key.empty()) {
        Secret<32> measurement;
        read_key(c.measure_key, measurement.bytes);
        if (!c.key.empty()) {
            Secret<32> service;
            read_key(c.key, service.bytes);
            if (!sodium_memcmp(measurement.bytes.data(), service.bytes.data(), 32))
                throw Error("measure-key must be distinct from the service key");
        }
    }
    if (c.role == Role::rendezvous || !c.punches.empty()) {
        Secret<32> main_key;
        if (!c.device_mode())
            read_key(c.key, main_key.bytes);
        for (auto& [id, options] : c.punches) {
            if (options.key.is_relative())
                options.key = path.parent_path() / options.key;
            Secret<32> registration;
            read_key(options.key, registration.bytes);
            if (!c.device_mode() && sodium_memcmp(registration.bytes.data(), main_key.bytes.data(),
                                                  main_key.bytes.size()) == 0)
                throw Error("punch requires a separate rendezvous key");
            options.key_id = key_id(registration.bytes);
        }
    }
    if (c.permit) {
        if (c.permit->file.is_relative())
            c.permit->file = path.parent_path() / c.permit->file;
        c.permit->state = path.string() + ".permit-state";
        if (c.permit->file.lexically_normal() == c.permit->state.lexically_normal())
            throw Error("permit and local state must use separate files");
    }
    return c;
}

Config load_config(const std::filesystem::path& source) {
    return load_config_impl(source, true);
}

Config load_overlay_peer(const std::filesystem::path& source) {
    auto peer = load_config_impl(source, false);
    if (!peer.ip_policy)
        throw Error("network peers require protocol ip");
    return peer;
}

Mask validate_config(const Config& cfg) {
    if (cfg.overlay) {
        for (const auto& [name, peer] : cfg.overlay->peers)
            validate_config(peer.tunnel);
        return 0;
    }
    if (cfg.device_revoked())
        return 0;
    auto allowed = cfg.eligible();
    if (cfg.role == Role::entry || cfg.role == Role::exit) {
        const auto id = endpoint_id(cfg);
        if (cfg.permit)
            allowed &= verify_permit(cfg, id, 0, PermitUse::check).allowed;
    }
    return allowed;
}
} // namespace flayer
