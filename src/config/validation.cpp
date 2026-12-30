#include "platform/addresses.hpp"
#include "reader.hpp"
#include "topology/mesh.hpp"

#include <algorithm>
#include <cmath>

namespace flayer::config_detail {
namespace {
bool points_to_self(const Endpoint& local, const Endpoint& other) {
    if (!local.port || local.port != other.port || local.address.is_v4() != other.address.is_v4())
        return false;
    return local.address == other.address ||
           (local.address.is_unspecified() && other.address.is_loopback());
}

} // namespace

void Draft::finish(const std::filesystem::path& root) {
    bind_services();
    check_transport(root);
    if (c.role != Role::transit) {
        bind_paths();
        check_role();
    }
}

void Draft::bind_services() {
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
}

void Draft::check_transport(const std::filesystem::path& root) {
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
}

void Draft::bind_paths() {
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
}

void Draft::check_role() {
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
        return;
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
        return;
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
        return;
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
}
} // namespace flayer::config_detail
