#include "platform/addresses.hpp"
#include "reader.hpp"
#include "security/device.hpp"
#include "transport/tcp_window.hpp"

#include <algorithm>
#include <cmath>

namespace flayer::config_detail {
void Draft::parse(const std::string& key, const std::vector<std::string>& args,
                  const std::filesystem::path& root) {
    const auto count = args.size();
    if (key != "path" && key != "reverse-path" && key != "via" && key != "punch" &&
        key != "limit" && key != "uplink" && key != "quota" && key != "weight" &&
        key != "carrier" && key != "capacity" && key != "cost" && key != "carrier-file" &&
        key != "rule" && key != "service" && key != "map" && key != "backend" && key != "rate" &&
        key != "source-rate" && key != "pool-source" && key != "udp-pool" &&
        !fields.insert(key).second)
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
            !c.carriers.emplace(args[0], Policy{mode_for(args[1]), parse_paths(args[2])}).second)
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
        const auto high = key == "weight" ? 1000u : key == "capacity" ? 1000000000u : 1000000u;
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
        Rule rule{
            parse_source(args[start]),
            {mode_for(args[start + 1]), args.back() == "all" ? Mask{} : parse_paths(args.back())},
            args.back() == "all"};
        if (start)
            rule.policy.service = number<ServiceId>(args[0], 1, 65535);
        c.rules.push_back(rule);
    } else if (key == "ip-policy" && count == 2) {
        c.ip_policy = Policy{mode_for(args[0]), args[1] == "all" ? Mask{} : parse_paths(args[1])};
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
}
} // namespace flayer::config_detail
