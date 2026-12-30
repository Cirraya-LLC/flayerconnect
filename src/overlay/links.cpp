#include "links.hpp"
#include "security/keys.hpp"

#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace flayer {
namespace {
using Error = std::runtime_error;
using Words = std::vector<std::string>;
namespace fs = std::filesystem;

template <typename T> T number(const std::string& s, T lo, T hi) {
    T n{};
    const auto [last, ec] = std::from_chars(s.data(), s.data() + s.size(), n);
    if (ec != std::errc{} || last != s.data() + s.size() || n < lo || n > hi)
        throw Error("path setting is out of range");
    return n;
}

fs::path local_file(const fs::path& root, const std::string& name) {
    if (name.empty() || name.size() > 128 || name.front() == '.' ||
        name.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != name.npos)
        throw Error("expected a file name within the node directory");
    return root / name;
}

void registration(Config& cfg, Link& link, const fs::path& root, const Words& args) {
    const bool punch = args.front() == "punch";
    const auto count = punch ? 6u : 5u;
    if (cfg.outer() != Protocol::udp || cfg.permit || args.size() < count ||
        args.size() > count + 1)
        throw Error(
            "expected UDP, server, key file, optional refresh and an address scope for punch");
    PunchConfig config{local_file(root, args[4]), punch ? args[5] : ""};
    if (punch) {
        const auto scope = parse_source(config.scope);
        if (scope.network.index() != (link.bind.address.is_v4() ? 0u : 1u) ||
            config.scope.contains('%'))
            throw Error("punch scope must match the bound address family");
    }
    if (args.size() > count)
        config.refresh = Millis{number(args.back(), 250u, 30000u)};
    Secret<32> secret;
    read_key(config.key, secret.bytes);
    config.key_id = key_id(secret.bytes);
    if (!cfg.punches.emplace(link.path.id, std::move(config)).second)
        throw Error("path already uses a registration server");
}

void redirect(Config& cfg, Link& link, const fs::path& root, const Words& args) {
    if (cfg.permit || cfg.punches.contains(link.path.id))
        throw Error("a pinned or registered resource cannot be redirected");
    const auto endpoint = parse_endpoint(args[3]);
    const bool accepts = cfg.outer() == Protocol::tcp && !link.dials_tcp(cfg.role);
    if (endpoint.address.is_unspecified() ||
        endpoint.address.is_v4() != link.bind.address.is_v4() || (endpoint.port == 0) != accepts)
        throw Error("invalid relay address, family or port");
    if (args.front() != "relay")
        registration(cfg, link, root, args);
    else if (args.size() != 4)
        throw Error("expected relay PEER ID ENDPOINT");
    link.peer = endpoint;
}

void quota(Config& cfg, const fs::path& root, const Words& args) {
    if (args.size() != 4)
        throw Error("expected quota PEER IDS FILE");
    auto mask = args[2] == "all" ? cfg.mask() : parse_paths(args[2]);
    const auto path = local_file(root, args[3]);
    if (!mask || (mask & ~cfg.mask()))
        throw Error("unknown quota path");
    for (const auto& existing : cfg.quotas)
        if ((mask & existing.paths) || existing.file == path)
            throw Error("repeated quota binding for this peer");
    cfg.quotas.push_back({mask, path});
}
} // namespace

void LocalLinks::parse(Overlay& network, const fs::path& root,
                       const std::vector<std::string>& args) {
    if (args.front() == "idle-probe-ms") {
        if (idle_set_ || args.size() != 2)
            throw Error("expected idle-probe-ms once per node");
        const auto interval = parse_idle_interval(args[1]);
        // The first managed member may have no peers yet. Validate against
        // the same active interval that future signed peers will inherit.
        if (network.peers.empty() && interval < Config::default_interval)
            throw Error("idle-probe-ms must be at least probe-ms");
        for (auto& [name, peer] : network.peers) {
            if (interval < peer.tunnel.interval)
                throw Error("idle-probe-ms must be at least probe-ms");
            peer.tunnel.idle_interval = interval;
        }
        idle_set_ = true;
        return;
    }
    if (args.size() < 3 || !network.peers.contains(args[1]))
        throw Error("expected a known network peer and path");
    auto& cfg = network.peers.at(args[1]).tunnel;
    const auto& op = args[0];
    if (op == "quota")
        return quota(cfg, root, args);
    const auto id = number<PathId>(args[2], 1, max_paths);
    const auto pos =
        std::ranges::find_if(cfg.links, [&](const auto& link) { return link.path.id == id; });
    if (pos == cfg.links.end())
        throw Error("unknown network path");
    auto& link = *pos;
    auto& path = link.path;
    const bool redirected = op == "relay" || op == "via" || op == "punch";
    if (!seen_.emplace(args[1], id, redirected ? "relay" : op).second)
        throw Error("repeated setting on this path");
    if (op == "standby" && args.size() == 3) {
        cfg.standby_mask |= bit(id);
        path.standby = true;
    } else if (args.size() < 4) {
        throw Error("missing network path setting");
    } else if (redirected) {
        redirect(cfg, link, root, args);
    } else if (args.size() != 4) {
        throw Error("unexpected network path arguments");
    } else if (op == "weight") {
        path.weight = number(args[3], 1u, 1000u);
    } else if (op == "cost") {
        path.cost = number(args[3], 0u, 1000000u);
    } else if (op == "capacity") {
        path.capacity_kbps = number(args[3], 1u, 1000000000u);
    } else if (op == "limit" && !link.tx_limit) {
        link.tx_limit = number<std::uint64_t>(args[3], 0, UINT64_MAX);
    } else if (op == "domain" && overlay_node_name(args[3])) {
        path.domain = args[3];
    } else {
        throw Error("invalid or repeated network path option");
    }
}

void LocalLinks::check(Overlay& network) {
    std::set<PortKey> listeners;
    std::set<std::pair<Endpoint, PathId>> registrations;
    std::set<Address> hosts(network.local.begin(), network.local.end());
    for (const auto& [name, peer] : network.peers) {
        hosts.insert(peer.addresses.begin(), peer.addresses.end());
        for (const auto& link : peer.tunnel.links)
            if (link.bind.port)
                listeners.emplace(peer.tunnel.outer(), link.bind);
    }
    if (network.dns)
        for (const auto protocol : {Protocol::tcp, Protocol::udp})
            if (!listeners.emplace(protocol, network.dns->listen).second)
                throw Error("local DNS overlaps an underlay listener");
    for (auto& [name, peer] : network.peers) {
        auto& cfg = peer.tunnel;
        if (!cfg.quotas.empty()) {
            const Quotas validate(cfg.quotas);
        }
        for (const auto& link : cfg.links) {
            if (hosts.contains(link.peer.address) || listeners.contains({cfg.outer(), link.peer}))
                throw Error("underlay points to a virtual host or local listener");
            if (cfg.punches.contains(link.path.id) &&
                !registrations.emplace(link.peer, link.path.id).second)
                throw Error("each device pair needs distinct registration slots");
        }
        if (cfg.punches.empty())
            continue;
        for (const auto& ip : hosts) {
            if (ip.is_v4())
                cfg.underlay_exclusions.push_back({asio::ip::network_v4(ip.to_v4(), 32)});
            else
                cfg.underlay_exclusions.push_back({asio::ip::network_v6(ip.to_v6(), 128)});
        }
        for (const auto& route : network.routes)
            if (!route.exit() && !route.exported)
                cfg.underlay_exclusions.push_back(route.prefix);
    }
}
} // namespace flayer
