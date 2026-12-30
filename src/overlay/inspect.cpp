#include "doctor.hpp"
#include "lookup.hpp"
#include "overlay_plan.hpp"
#include "overlay_service.hpp"
#include "relay_plan.hpp"
#include <algorithm>
#include <iostream>
#include <set>
#include <sstream>

namespace flayer {
namespace {
std::string list(const std::vector<Address>& group, bool json) {
    std::string result;
    for (const auto& address : group) {
        if (!result.empty())
            result += ',';
        const auto ip = address.to_string();
        result += json ? "\"" + ip + "\"" : ip;
    }
    return result;
}

void show_resources(std::ostream& out, const Overlay& network, const std::set<std::string>& allowed,
                    bool json) {
    const auto zone = network.dns ? network.dns->zone : "";
    if (json)
        out << "],\"external_routes\":" << std::boolalpha << network.external_routes
            << ",\"dns_zone\":\"" << zone << "\",\"routes\":[";
    else if (network.external_routes || network.dns)
        out << "external_routes=" << network.external_routes
            << " dns_zone=" << (zone.empty() ? "-" : zone) << '\n';

    bool first = true;
    auto print = [&](const NetworkRoute& route, bool requested) {
        const bool granted = route_granted(network, route);
        const bool effective = requested && granted && allowed.contains(route.peer);
        if (json) {
            out << (first ? "" : ",") << "{\"peer\":\"" << route.peer << "\",\"cidr\":\""
                << route.cidr() << "\",\"export\":" << route.exported
                << ",\"requested\":" << requested << ",\"granted\":" << granted
                << ",\"effective\":" << effective << "}";
        } else {
            out << (route.exported ? "export=" : "route=") << route.cidr() << " peer=" << route.peer
                << " requested=" << requested << " granted=" << granted
                << " effective=" << effective << '\n';
        }
        first = false;
    };
    for (const auto& route : network.routes)
        print(route, true);
    for (const auto& grant : network.grants)
        if (std::ranges::find(network.routes, grant) == network.routes.end())
            print(grant, false);
    if (json)
        out << "]}\n";
}

void show(const Overlay& network, bool json) {
    // Only names from the restricted ASCII alphabet, normalized IPs and
    // enum values are displayed. Never show keys, file paths or underlays.
    std::ostringstream out;
    if (json)
        out << "{\"schema_version\":1,\"node\":\"" << network.node << "\",\"interface\":\""
            << network.interface << "\",\"mtu\":" << network.mtu << ",\"addresses\":["
            << list(network.local, true) << "],\"peers\":[";
    else
        out << "node=" << network.node
            << " interface=" << network.interface << " mtu=" << network.mtu
            << " addresses=" << list(network.local, false) << '\n';
    std::set<std::string> active;
    bool first = true;
    for (const auto& [name, peer] : network.peers) {
        const auto& cfg = peer.tunnel;
        const auto allowed = validate_config(cfg);
        if (allowed)
            active.insert(name);
        if (!cfg.ip_policy)
            throw std::runtime_error("expected an IP peer policy");
        const auto mode = mode_name(cfg.ip_policy->mode);
        const auto transport = cfg.outer() == Protocol::udp ? "udp" : "tcp";
        if (json) {
            out << (first ? "" : ",") << "{\"name\":\"" << name << "\",\"addresses\":["
                << list(peer.addresses, true) << "],\"mode\":\"" << mode << "\",\"transport\":\""
                << transport << "\",\"cipher\":\"" << cipher_name(cfg.cipher)
                << "\",\"allowed\":" << allowed << ",\"revoked\":" << std::boolalpha
                << cfg.device_revoked() << "}";
        } else {
            out << "peer=" << name << " addresses=" << list(peer.addresses, false)
                << " mode=" << mode << " transport=" << transport
                << " cipher=" << cipher_name(cfg.cipher) << " allowed=" << allowed
                << " revoked=" << cfg.device_revoked() << '\n';
        }
        first = false;
    }
    show_resources(out, network, active, json);
    std::cout << out.str();
}
} // namespace

int overlay_command(int argc, char** argv) {
    constexpr auto usage = "Usage: flayer network init PLAN DIRECTORY | relay-plan PLAN DIRECTORY "
                           "| show NODE [--json] | route "
                           "NODE DESTINATION_IP";
    if (argc == 3 && std::string_view(argv[2]) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    if (argc < 4 || argc > 5)
        throw std::runtime_error(usage);
    const std::string_view action(argv[2]);
    if (action == "relay-plan" && argc == 5) {
        init_relay_plan(argv[3], argv[4]);
        std::cout << "Relay plan prepared. Keep registration keys private.\n";
        return 0;
    }
    if (action == "init" && argc == 5) {
        init_overlay(argv[3], argv[4]);
        std::cout << "Network initialized. Keep each node directory private.\n";
        return 0;
    }
    const bool route = action == "route" && argc == 5;
    if (!route && (action != "show" || (argc == 5 && std::string_view(argv[4]) != "--json")))
        throw std::runtime_error(usage);
    const auto network = load_config(argv[3]).overlay;
    if (!network)
        throw std::runtime_error("expected role network");
    if (route) {
        const auto ip = parse_ip(argv[4]);
        const auto selected = NetworkLookup(*network).destination(ip);
        NetworkLookup::Slot slot = 0;
        for (const auto& [name, peer] : network->peers)
            if (++slot == selected) {
                const auto allowed = validate_config(peer.tunnel);
                if (!allowed || !peer.tunnel.ip_policy)
                    break;
                std::cout << "peer=" << name << " mode=" << mode_name(peer.tunnel.ip_policy->mode)
                          << " allowed=" << allowed << '\n';
                return 0;
            }
        throw std::runtime_error("no authorized network route");
    }
    show(*network, argc == 5);
    return 0;
}
} // namespace flayer
