#include "doctor.hpp"
#include "overlay/overlay.hpp"
#include "platform/addresses.hpp"
#include "security/permit.hpp"
#include "topology/mesh.hpp"
#include "topology/pool.hpp"

#include <sodium.h>
#include <sys/resource.h>

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <set>

namespace flayer {
namespace {
constexpr std::string_view usage = "Usage: flayer doctor [--json] [CONFIG]";
#ifdef FLAYER_HAVE_BPF
constexpr bool bpf = true;
#else
constexpr bool bpf = false;
#endif

struct Check {
    std::string_view level, code, message;
};

// Only static diagnostics and role names go into either format. In particular,
// parser exceptions can include filenames, configuration values or credentials.
struct Report {
    std::string_view role;
    std::optional<rlim_t> fd_limit;
    std::vector<Check> checks;

    int print(bool json) const {
        const auto ok =
            std::ranges::none_of(checks, [](const Check& c) { return c.level == "error"; });
        if (json) {
            std::cout << R"({"schema_version":1,"ok":)" << std::boolalpha << ok << R"(,"role":)";
            if (role.empty())
                std::cout << "null";
            else
                std::cout << std::quoted(role);
            std::cout << R"(,"fd_limit":)";
            if (fd_limit)
                std::cout << *fd_limit;
            else
                std::cout << "null";
            std::cout << R"(,"checks":[)";
            bool first = true;
            for (const auto& c : checks) {
                if (!first)
                    std::cout << ',';
                first = false;
                std::cout << R"({"level":)" << std::quoted(c.level) << R"(,"code":)"
                          << std::quoted(c.code) << R"(,"message":)" << std::quoted(c.message)
                          << '}';
            }
            std::cout << "]}\n";
        } else {
            std::cout << "Offline preflight";
            if (!role.empty())
                std::cout << " role=" << role;
            if (fd_limit)
                std::cout << " fd_limit=" << *fd_limit;
            std::cout << '\n';
            for (const auto& c : checks)
                std::cout << '[' << c.level << "] " << c.code << "  " << c.message << '\n';
        }
        return ok ? 0 : 1;
    }
};

void descriptors(Report& out, const Config* cfg) {
    rlimit limit{};
    if (::getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        out.checks.push_back(
            {"warning", "fd_unknown", "Inspect the open file limit with ulimit -n."});
        return;
    }
    if (limit.rlim_cur != RLIM_INFINITY)
        out.fd_limit = limit.rlim_cur;
    if (cfg && cfg->overlay) {
        // Lower bounds. A TCP listener stays open alongside the stream it
        // accepts. A dialer only needs the stream when its path is enabled.
        std::size_t fixed = 4, streams = 0; // standard streams and TUN
        if (cfg->overlay->dns) {
            fixed += 2; // One UDP and one TCP listener.
            streams += max_dns_clients;
        }
        for (const auto& [name, peer] : cfg->overlay->peers) {
            const auto& tunnel = peer.tunnel;
            for (const auto& link : tunnel.links) {
                if (tunnel.outer() == Protocol::udp || !link.dials_tcp(tunnel.role))
                    ++fixed;
                if (tunnel.outer() == Protocol::tcp && !tunnel.device_revoked() &&
                    (tunnel.eligible() & bit(link.path.id)))
                    ++streams;
            }
        }
        if (limit.rlim_cur < fixed) {
            out.checks.push_back(
                {"error", "fd_network", "Raise the open file limit for the TUN and peer paths."});
            return;
        }
        if (limit.rlim_cur < fixed + streams) {
            out.checks.push_back(
                {"warning", "fd_network_capacity",
                 "Raise the open file limit for concurrent TCP paths and DNS clients."});
            return;
        }
    }
    if (cfg && cfg->role == Role::forward) {
        const auto& maps = cfg->direct.mappings;
        const bool tcp = std::ranges::any_of(
            maps, [](const auto& item) { return item.first.first == Protocol::tcp; });
        // Lower bounds only. Each TCP flow owns two sockets, UDP uses one
        // upstream socket in addition to the shared listener.
        const std::size_t sockets = tcp ? 2 : 1;
        if (limit.rlim_cur < maps.size() + sockets) {
            out.checks.push_back({"error", "fd_listeners",
                                  "Raise the open file limit or reduce map ranges to allow "
                                  "listeners and one flow."});
            return;
        }
        if (limit.rlim_cur < maps.size() + sockets * cfg->direct.max_flows) {
            out.checks.push_back(
                {"warning", "fd_capacity",
                 "Raise the open file limit or lower max-flows for peak socket use."});
            return;
        }
    }
    out.checks.push_back({"ok", "fd_limit", "Read the process open file limit."});
}

void capabilities(Report& out, const Config* cfg) {
    const auto kernel = cfg ? cfg->kernel : KernelMode::off;
    const auto xdp = cfg ? cfg->xdp : KernelMode::off;
    if (!cfg || kernel != KernelMode::off || xdp != KernelMode::off) {
        const bool required = kernel == KernelMode::required || xdp == KernelMode::required;
        if (bpf)
            out.checks.push_back(
                {"ok", "bpf", "Built with BPF support. Runtime attachment is untested."});
        else
            out.checks.push_back(
                {required ? "error" : "warning", "bpf_unavailable",
                 "Use portable sockets or build on Linux with libbpf and a BPF-capable Clang."});
    }
    if (!cfg || (cfg->pool && std::ranges::any_of(cfg->pool->sources, [](const auto& source) {
                     return source.starts_with("https://");
                 }))) {
        if (pool_https_supported())
            out.checks.push_back({"ok", "pool_https", "Built with HTTPS pool update support."});
        else
            out.checks.push_back(
                {"warning", "pool_https_unavailable",
                 "Use a local pool source or rebuild with libcurl for HTTPS updates."});
        std::error_code ec;
        if (cfg && cfg->pool && !cfg->pool->ca.empty() &&
            !std::filesystem::is_regular_file(cfg->pool->ca, ec))
            out.checks.push_back({"warning", "pool_ca_missing",
                                  "Provide the local CA file configured for HTTPS pool updates."});
    }
    if (!cfg || cfg->cipher == Cipher::aes256gcm) {
        if (crypto_aead_aes256gcm_is_available())
            out.checks.push_back({"ok", "aes256gcm", "AES-256-GCM is available on this host."});
        else
            out.checks.push_back({cfg ? "error" : "warning", "aes256gcm_unavailable",
                                  "Select xchacha20-poly1305 on both endpoints to use this host."});
    }
}

void addresses(Report& out, const Config* cfg, Mask allowed) {
    const auto local = local_addresses();
    if (!cfg) {
        if (local.empty())
            out.checks.push_back({"warning", "no_addresses",
                                  "Bring up a local unicast interface and check flayer ips."});
        else
            out.checks.push_back({"ok", "addresses", "Found local unicast addresses."});
        return;
    }
    bool skipped = false;
    const auto present = [&](const Address& ip, std::string_view device = {}) {
        if (ip.is_unspecified())
            return true;
        // The address inventory deliberately omits scoped IPv6 addresses.
        if (!usable_pool_ip(ip)) {
            skipped = true;
            return true;
        }
        return std::ranges::any_of(local, [&](const auto& item) {
            return item.address == ip && (device.empty() || item.device == device);
        });
    };
    bool missing = false;
    if (cfg->overlay) {
        bool conflict = false;
        for (const auto& address : cfg->overlay->local)
            conflict |= present(address);
        for (const auto& [name, peer] : cfg->overlay->peers) {
            for (const auto& address : peer.addresses)
                conflict |= present(address);
            for (const auto& link : peer.tunnel.links)
                missing |= !present(link.bind.address, link.device);
        }
        if (conflict)
            out.checks.push_back({"warning", "virtual_address_present",
                                  "A virtual host address is already local. Check for a running "
                                  "network or choose a different private range."});
    }
    for (const auto& [key, mapping] : cfg->direct.mappings)
        missing |= !present(key.second.address);
    if (cfg->role == Role::entry)
        for (const auto& [id, endpoint] : cfg->services)
            missing |= !present(endpoint.address);
    if (cfg->target_source)
        missing |= !present(*cfg->target_source);
    if (cfg->listen.port)
        missing |= !present(cfg->listen.address);
    if (cfg->xdp != KernelMode::off &&
        (cfg->listen.address.is_loopback() || !present(cfg->listen.address, cfg->xdp_device)))
        out.checks.push_back(
            {cfg->xdp == KernelMode::required ? "error" : "warning", "xdp_address",
             "Use a non-loopback IPv4 listener on the selected XDP device or disable XDP."});
    if (cfg->mesh && cfg->role != Role::transit) {
        missing |= !present(cfg->access_bind.value_or(cfg->mesh->nodes.at(cfg->self).base.address));
        Mask planned = 0;
        for (const auto& route : cfg->mesh->routes)
            planned |= bit(route.path.id);
        allowed &= planned;
    }
    if (!cfg->links.empty()) {
        Mask assigned = 0;
        for (const auto& link : cfg->links) {
            if (present(link.bind.address, link.device))
                assigned |= bit(link.path.id);
            else if (!cfg->ip_pool && link.device.empty() &&
                     (cfg->outer() == Protocol::udp || cfg->role == Role::exit))
                missing = true; // Fixed listeners bind even when a path is disabled.
        }
        Mask rules = cfg->rules.empty() ? cfg->mask() : Mask{};
        for (const auto& rule : cfg->rules)
            rules |= rule.policy.allowed;
        allowed &= rules;
        if (!allowed)
            out.checks.push_back(
                {"error", "no_eligible_paths",
                 "Check the pool, pin, permit, planned routes and entry rules for a common path."});
        else if (!(assigned & allowed))
            out.checks.push_back({"error", "no_local_paths",
                                  "No eligible path has its local address and device. Compare the "
                                  "selection with flayer ips."});
        else if (allowed & ~assigned)
            out.checks.push_back({"warning", "partial_paths",
                                  "Some eligible local addresses or devices are absent. Check "
                                  "flayer ips and fallback coverage."});
        else if (!skipped)
            out.checks.push_back({"ok", "local_paths",
                                  "Eligible path addresses are present in the local inventory."});
        if ((assigned & allowed) && std::ranges::any_of(cfg->rules, [&](const Rule& rule) {
                return !(rule.policy.allowed & assigned & allowed);
            }))
            out.checks.push_back({"warning", "rule_paths_unavailable",
                                  "Some entry rules lack a local candidate. Review their path "
                                  "lists, pool, pin and permit."});
    }
    if (skipped)
        out.checks.push_back(
            {"warning", "scoped_address", "Check scoped and link-local addresses separately."});
    if (missing)
        out.checks.push_back(
            {"error", "local_address_missing",
             "Check required local listener and source addresses against flayer ips."});
    else if (!skipped)
        out.checks.push_back({"ok", "local_addresses",
                              "Required local listener and source addresses passed inspection."});
}

void network_checks(Report& out, const Overlay& network) {
    std::set<std::string_view> peers;
    for (const auto& [name, peer] : network.peers)
        if (validate_config(peer.tunnel))
            peers.insert(name);
    if (peers.empty())
        out.checks.push_back(
            {"warning", "network_no_peers", "No peer currently has an authorized path."});
    else
        out.checks.push_back(
            {"ok", "network_credentials", "Checked network device keys and route permissions."});
    if (!native_tun_name(network.interface))
        out.checks.push_back(
            {"error", "tun_interface", "Use interface auto or a TUN name for this platform."});
    out.checks.push_back({"warning", "tun_permissions",
                          "Native TUN needs OS permission and unused routes. "
                          "Offline checks do not open an interface or change routes."});
    if (network.dns)
        out.checks.push_back({"ok", "network_dns",
                              "Checked the local DNS configuration. Verify both UDP and TCP "
                              "listeners after startup."});
    if (network.routes.empty())
        return;
    if (std::ranges::any_of(network.routes, [&](const NetworkRoute& route) {
            return !route_granted(network, route) || !peers.contains(route.peer);
        }))
        out.checks.push_back({"warning", "route_inactive",
                              "Some requested routes have no current authorization. Compare "
                              "network show NODE --json on both nodes."});
    if (network.external_routes)
        out.checks.push_back({"warning", "external_routes",
                              "Verify the operator-managed subnet and exit routes separately."});
    if (std::ranges::any_of(network.routes, &NetworkRoute::exported))
        out.checks.push_back(
            {"warning", "gateway_forwarding",
             "Verify gateway forwarding, firewall rules and return routes or NAT."});
    if (!network.external_routes &&
        std::ranges::any_of(network.routes, [](const NetworkRoute& route) {
            return !route.exported && route.exit();
        })) {
#if defined(__linux__)
        out.checks.push_back({"warning", "exit_source",
                              "Only applications using the virtual source address select the "
                              "automatic exit. Check policy rule priority 32000."});
#else
        out.checks.push_back({"error", "exit_platform",
                              "Native exit clients on this platform need external-routes and "
                              "operator-managed policy routing."});
#endif
    }
}

void inspect(Report& out, const std::filesystem::path& file) {
    std::optional<Config> config;
    if (!file.empty()) {
        try {
            const auto path =
                std::filesystem::is_directory(file) ? file / "flayer.local.conf" : file;
            if (!std::filesystem::is_regular_file(path)) {
                out.checks.push_back({"error", "config_file",
                                      "Provide a regular configuration file or a bundle containing "
                                      "flayer.local.conf."});
                return;
            }
            config.emplace(load_config(path));
        } catch (const std::exception&) {
            out.checks.push_back(
                {"error", "config_invalid",
                 "Run flayer check CONFIG privately to inspect syntax and referenced files."});
            return;
        }
        out.role = role_name(config->role);
        out.checks.push_back({"ok", "config", "Parsed the configuration and its local resources."});
    }
    const auto* cfg = config ? &*config : nullptr;
    descriptors(out, cfg);
    capabilities(out, cfg);
    Mask allowed = 0;
    if (cfg) {
        if (cfg->pool && cfg->mesh->expires <= unix_seconds())
            out.checks.push_back({"error", "pool_expired",
                                  "Install a current signed pool before forwarding traffic."});
        if (cfg->role == Role::forward)
            out.checks.push_back({"warning", "direct_plaintext",
                                  "Direct forwarding adds no encryption. Protect the application "
                                  "traffic separately."});
        if (cfg->cipher == Cipher::none)
            out.checks.push_back({"warning", "authenticated_plaintext",
                                  "Authentication leaves payloads readable. Select encryption on "
                                  "both endpoints for confidentiality."});
        if (cfg->cipher == Cipher::aes256gcm && !crypto_aead_aes256gcm_is_available())
            return;
        try {
            if (cfg->overlay) {
                network_checks(out, *cfg->overlay);
            } else {
                allowed = validate_config(*cfg);
                if (cfg->ip_policy)
                    out.checks.push_back(
                        {"warning", "network_peer",
                         "This is an IP peer file. Run the containing node directory."});
            }
        } catch (const std::exception&) {
            out.checks.push_back({"error", "endpoint_credentials",
                                  cfg->device_mode() || cfg->overlay
                                      ? "Check the private device key (mode 0600), pinned peer key "
                                        "and any permit signature, revision and expiry."
                                      : "Check the private 32-byte key (mode 0600) and any permit "
                                        "signature, revision and expiry."});
            return;
        }
        if (cfg->device_revoked()) {
            out.checks.push_back(
                {"error", "peer_revoked", "The peer is revoked. No device traffic is authorized."});
            return;
        }
        if (cfg->role == Role::entry || cfg->role == Role::exit)
            out.checks.push_back({"ok", "endpoint_credentials",
                                  "Validated the endpoint key and any configured permit."});
    }
    try {
        addresses(out, cfg, allowed);
    } catch (const std::system_error&) {
        out.checks.push_back(
            {"warning", "addresses_unknown",
             "Could not read local interfaces. Check the network namespace and flayer ips."});
    }
}
} // namespace

int doctor_command(int argc, char** argv) {
    bool json = false, invalid = false;
    std::string_view file;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--json" && !json)
            json = true;
        else if (arg == "--help" && argc == 3) {
            std::cout << usage << '\n';
            return 0;
        } else if (arg.empty() || arg.starts_with('-') || !file.empty())
            invalid = true;
        else
            file = arg;
    }
    Report out;
    if (invalid) {
        out.checks.push_back({"error", "usage", usage});
        out.print(json);
        return 2;
    }
    try {
        inspect(out, file);
    } catch (const std::exception&) {
        out.checks.push_back({"error", "inspection_failed",
                              "Check local file access and available host resources."});
    }
    return out.print(json);
}
} // namespace flayer
