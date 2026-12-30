#include "reader.hpp"
#include "transport/health_snapshot.hpp"

#include <algorithm>
#include <functional>

namespace flayer {
namespace config_detail {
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
} // namespace config_detail

Config single_mapping(std::string_view protocol, std::string_view local, std::string_view target,
                      std::string_view cidrs) {
    Config c;
    c.role = Role::forward;
    config_detail::add_map(c.direct, protocol, local, target, cidrs);
    return c;
}

bool Mapping::allows(const Address& address) const {
    if (sources.empty())
        return address.is_loopback();
    return std::ranges::any_of(sources, [&](const Source& s) { return s.matches(address); });
}

} // namespace flayer
