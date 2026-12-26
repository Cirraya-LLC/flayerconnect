#include "overlay_service.hpp"
#include "doctor.hpp"
#include "forward.hpp"
#include "overlay.hpp"
#include "overlay_packet.hpp"
#include "overlay_plan.hpp"
#include "tun.hpp"

#include <algorithm>
#include <iostream>
#include <sstream>

namespace flayer {
namespace {
bool contains(const std::vector<Address>& group, const Address& ip) {
    return std::ranges::find(group, ip) != group.end();
}

class Network final : public Service {
public:
    Network(Loop& io, const Config& cfg, int fd) : io_(io), network_(cfg.overlay) {
        validate_config(cfg);
        TunSettings settings{network_->interface, network_->mtu, network_->local, {}};
        for (const auto& [name, peer] : network_->peers) {
            auto& tunnel = tunnels_[name];
            tunnel = stage(peer);
            for (const auto& address : peer.addresses) {
                routes_.emplace(address, tunnel.get());
                settings.peers.push_back(address);
            }
        }
        // Create host routes only after validating all identities and opening
        // every underlying socket. No endpoint owns a system-wide route.
        tun_ = open_tun(io, settings, fd, [this](auto bytes) { outbound(bytes); });
        for (const auto& [name, tunnel] : tunnels_)
            tunnel->start_io();
        std::cout << "network interface=" << tun_->name() << " mtu=" << settings.mtu
                  << " peers=" << tunnels_.size() << '\n';
    }

    void report() const override {
        std::size_t online = 0;
        for (const auto& [name, tunnel] : tunnels_)
            online += tunnel->report_peer(name);
        std::cout << "summary peers=" << tunnels_.size() << " online=" << online
                  << " tx_packets=" << tx_packets_ << " rx_packets=" << rx_packets_
                  << " tx_bytes=" << tx_bytes_ << " rx_bytes=" << rx_bytes_
                  << " dropped=" << dropped_ << " invalid_ip=" << invalid_
                  << " unavailable=" << unavailable_ << " tun_errors=" << tun_errors_ << '\n';
    }

    void reconfigure(Config&& config) override {
        const auto& next = config.overlay;
        if (!next || next->id != network_->id || next->node != network_->node ||
            next->interface != network_->interface || next->mtu != network_->mtu ||
            next->local != network_->local ||
            next->managed.has_value() != network_->managed.has_value() ||
            (next->managed && next->managed->identity != network_->managed->identity) ||
            (!next->managed && next->peers.size() != tunnels_.size()))
            throw std::runtime_error("network identity and host routes require a restart");
        // A removed device retains a revoked pin and its host routes. Accept
        // additions only from the verified managed roster, never a local edit.
        std::vector<std::pair<DatagramTunnel*, Forwarder::Update>> updates;
        for (const auto& [name, peer] : network_->peers) {
            const auto it = next->peers.find(name);
            if (it == next->peers.end() || it->second.addresses != peer.addresses)
                throw std::runtime_error("network peers and host routes require a restart");
            auto* tunnel = tunnels_.at(name).get();
            updates.emplace_back(tunnel, tunnel->prepare(it->second.tunnel));
        }

        // Reserve every new socket before adding routes. These peers have
        // no pending Asio operations, even if a later bind or route fails.
        decltype(tunnels_) additions;
        decltype(routes_) destinations;
        std::vector<Address> hosts;
        for (const auto& [name, peer] : next->peers) {
            if (network_->peers.contains(name))
                continue;
            validate_config(peer.tunnel);
            auto& tunnel = additions[name];
            tunnel = stage(peer);
            for (const auto& ip : peer.addresses) {
                if (routes_.contains(ip) || !destinations.emplace(ip, tunnel.get()).second)
                    throw std::runtime_error("duplicate peer route");
                hosts.push_back(ip);
            }
        }
        for (auto& [tunnel, update] : updates)
            update.stage_permit();
        if (!hosts.empty())
            tun_->add_peers(hosts);
        try {
            for (auto& [tunnel, update] : updates)
                tunnel->commit(std::move(update));
            // Keep ownership in the live map before any callback can be queued.
            tunnels_.merge(additions);
            routes_.merge(destinations);
            for (const auto& [name, peer] : next->peers)
                if (!network_->peers.contains(name))
                    tunnels_.at(name)->start_io();
            network_ = next;
        } catch (...) {
            // All expected errors (binding, conflicting routes, credentials)
            // fail before commit. Never run a partially activated roster if
            // allocating or arming a callback fails after publication.
            if (next->managed)
                io_.stop();
            throw;
        }
    }

    void reload() override {
        bool found = false, failed = false;
        for (const auto& [name, peer] : network_->peers) {
            if (!peer.tunnel.permit || peer.tunnel.device_revoked())
                continue;
            found = true;
            try {
                const bool changed = tunnels_.at(name)->reload_network_permit();
                std::cout << "network-permit peer=" << name
                          << " status=" << (changed ? "applied" : "unchanged") << '\n';
            } catch (const std::exception& e) {
                failed = true;
                std::cerr << "network-permit peer=" << name << " status=rejected " << e.what()
                          << '\n';
            }
        }
        if (!found)
            throw std::runtime_error("no active network peers with a permit");
        if (failed)
            throw std::runtime_error(
                "some network permits failed, successful updates remain active");
    }

private:
    std::unique_ptr<DatagramTunnel> stage(const OverlayPeer& peer) {
        return make_ip_forwarder(io_, peer.tunnel,
                                 [this, sources = peer.addresses](std::span<const Byte> packet) {
                                     return inbound(sources, packet);
                                 });
    }

    bool authorized() const { return !network_->managed || network_->managed->active(); }

    bool inbound(const std::vector<Address>& sources, std::span<const Byte> packet) {
        if (!authorized()) {
            ++unavailable_;
            ++dropped_;
            return false;
        }
        const auto hosts = ip_hosts(packet, network_->mtu);
        if (!hosts || !contains(sources, hosts->source) ||
            !contains(network_->local, hosts->destination)) {
            ++invalid_;
        } else if (!tun_->write(packet)) {
            ++tun_errors_;
        } else {
            ++rx_packets_;
            rx_bytes_ += packet.size();
            return true;
        }
        ++dropped_;
        return false;
    }

    void outbound(std::span<const Byte> packet) {
        if (!authorized()) {
            ++unavailable_;
            ++dropped_;
            return;
        }
        const auto hosts = ip_hosts(packet, network_->mtu);
        if (hosts && contains(network_->local, hosts->source)) {
            const auto route = routes_.find(hosts->destination);
            if (route != routes_.end()) {
                if (route->second->inject(packet)) {
                    ++tx_packets_;
                    tx_bytes_ += packet.size();
                    return;
                }
                ++unavailable_;
                ++dropped_;
                return;
            }
        }
        ++invalid_;
        ++dropped_;
    }

    Loop& io_;
    std::shared_ptr<const Overlay> network_;
    std::map<std::string, std::unique_ptr<DatagramTunnel>> tunnels_;
    std::map<Address, DatagramTunnel*> routes_;
    std::unique_ptr<Tun> tun_;
    std::uint64_t tx_packets_{}, rx_packets_{}, tx_bytes_{}, rx_bytes_{}, dropped_{};
    std::uint64_t invalid_{}, unavailable_{}, tun_errors_{};
};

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
    bool first = true;
    for (const auto& [name, peer] : network.peers) {
        const auto& cfg = peer.tunnel;
        const auto allowed = validate_config(cfg);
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
    if (json)
        out << "]}\n";
    std::cout << out.str();
}
} // namespace

std::unique_ptr<Service> make_overlay(Loop& io, const Config& cfg, int fd) {
    return std::make_unique<Network>(io, cfg, fd);
}

int overlay_command(int argc, char** argv) {
    constexpr auto usage = "Usage: flayer network init PLAN DIRECTORY | show NODE [--json] | route "
                           "NODE DESTINATION_IP";
    if (argc == 3 && std::string_view(argv[2]) == "--help") {
        std::cout << usage << '\n';
        return 0;
    }
    if (argc < 4 || argc > 5)
        throw std::runtime_error(usage);
    const std::string_view action(argv[2]);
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
        for (const auto& [name, peer] : network->peers)
            if (contains(peer.addresses, ip)) {
                const auto allowed = validate_config(peer.tunnel);
                if (!allowed || !peer.tunnel.ip_policy)
                    break;
                std::cout << "peer=" << name << " mode=" << mode_name(peer.tunnel.ip_policy->mode)
                          << " allowed=" << allowed << '\n';
                return 0;
            }
        throw std::runtime_error("no authorized host route");
    }
    show(*network, argc == 5);
    return 0;
}
} // namespace flayer
