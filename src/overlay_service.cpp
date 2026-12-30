#include "overlay_service.hpp"
#include "doctor.hpp"
#include "forward.hpp"
#include "overlay/lookup.hpp"
#include "overlay_packet.hpp"
#include "tun.hpp"
#include <iostream>

namespace flayer {
namespace {
struct ActivePeer {
    std::unique_ptr<DatagramTunnel> tunnel;
    NetworkLookup::Slot id{};
};

TunSettings tun_settings(const Overlay& network) {
    TunSettings settings{network.interface, network.mtu, network.local, {}};
    for (const auto& [name, peer] : network.peers)
        settings.peers.insert(settings.peers.end(), peer.addresses.begin(), peer.addresses.end());
    // Even when a grant is absent the requested destination stays on the
    // interface. Sending it via the machine's normal default would leak it.
    if (!network.external_routes) {
        for (const auto& route : network.routes) {
            if (route.exported)
                continue;
            if (!route.exit())
                settings.prefixes.push_back(route.prefix);
            else if (route.v4())
                settings.exit_v4 = true;
            else
                settings.exit_v6 = true;
        }
    }
    return settings;
}

class Network final : public Service {
public:
    Network(Loop& io, const Config& cfg, int fd)
        : io_(io), network_(cfg.overlay), lookup_(*network_) {
        validate_config(cfg);
        for (const auto& [name, peer] : network_->peers)
            stage(tunnels_[name], peer);
        bind_slots();
        if (network_->dns) {
            directory_ = std::make_unique<NetworkDnsDirectory>(*network_);
            dns_ = start_network_dns(io, *network_->dns,
                                     [this](const auto& name) { return dns_lookup(name); });
        }
        // Configure the interface only after all listener binds have succeeded.
        auto settings = tun_settings(*network_);
        tun_ = open_tun(io, settings, fd, [this](auto bytes) { outbound(bytes); });
        for (const auto& [name, peer] : tunnels_)
            peer.tunnel->start_io();
        std::cout << "network interface=" << tun_->name() << " mtu=" << settings.mtu
                  << " peers=" << tunnels_.size() << '\n';
    }

    void report() const override {
        std::size_t online = 0;
        for (const auto& [name, active] : tunnels_)
            online += active.tunnel->report_peer(name);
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
            next->local != network_->local || next->routes != network_->routes ||
            next->dns != network_->dns || next->external_routes != network_->external_routes ||
            next->managed.has_value() != network_->managed.has_value() ||
            (next->managed && next->managed->identity != network_->managed->identity) ||
            (!next->managed && next->peers.size() != tunnels_.size()))
            throw std::runtime_error("network identity, routes and DNS require a restart");
        NetworkLookup candidate(*next);
        auto directory = dns_ ? std::make_unique<NetworkDnsDirectory>(*next) : nullptr;
        // A removed device retains a revoked pin and its host routes. Accept
        // additions only from the verified managed roster, never a local edit.
        std::vector<std::pair<DatagramTunnel*, Forwarder::Update>> updates;
        for (const auto& [name, peer] : network_->peers) {
            const auto it = next->peers.find(name);
            if (it == next->peers.end() || it->second.addresses != peer.addresses)
                throw std::runtime_error("network peers and host routes require a restart");
            auto* tunnel = tunnels_.at(name).tunnel.get();
            updates.emplace_back(tunnel, tunnel->prepare(it->second.tunnel));
        }

        // Never carry queued retransmissions or partial IP datagrams across
        // a grant boundary. Other peers keep their queues and sessions.
        std::array<bool, 32> changed{};
        for (const auto& route : network_->routes)
            if (route_granted(*network_, route) != route_granted(*next, route))
                changed[tunnels_.at(route.peer).id] = true;

        // Reserve every new socket before adding routes. These peers have
        // no pending Asio operations, even if a later bind or route fails.
        decltype(tunnels_) additions;
        std::vector<Address> hosts;
        for (const auto& [name, peer] : next->peers) {
            if (network_->peers.contains(name))
                continue;
            validate_config(peer.tunnel);
            stage(additions[name], peer);
            hosts.insert(hosts.end(), peer.addresses.begin(), peer.addresses.end());
        }
        for (auto& [tunnel, update] : updates)
            update.stage_permit();
        if (!hosts.empty())
            tun_->add_peers(hosts);
        try {
            for (std::size_t i = 1; i <= tunnels_.size(); ++i)
                if (changed[i])
                    slots_[i]->withdraw_routes();
            for (auto& [tunnel, update] : updates)
                tunnel->commit(std::move(update));
            // Keep ownership in the live map before any callback can be queued.
            tunnels_.merge(additions);
            const auto previous = std::exchange(network_, next);
            lookup_ = std::move(candidate);
            directory_ = std::move(directory);
            bind_slots();
            for (const auto& [name, peer] : next->peers)
                if (!previous->peers.contains(name))
                    tunnels_.at(name).tunnel->start_io();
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
                const bool changed = tunnels_.at(name).tunnel->reload_network_permit();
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
    void stage(ActivePeer& active, const OverlayPeer& peer) {
        // Node references stay valid when map::merge publishes additions.
        // The event loop never consults the name map for data packets.
        active.tunnel = make_ip_forwarder(
            io_, peer.tunnel, [this, &active](auto packet) { return inbound(active.id, packet); });
    }

    void bind_slots() noexcept {
        NetworkLookup::Slot slot = 0;
        for (auto& [name, active] : tunnels_) {
            active.id = ++slot;
            slots_[slot] = active.tunnel.get();
        }
    }

    NetworkDnsResult dns_lookup(const std::string& name) const {
        if (!authorized())
            return {};
        const auto* host = directory_->find(name);
        if (host && host->slot && !slots_[host->slot]->network_authorized())
            host = nullptr;
        return {true, host};
    }

    bool authorized() const { return !network_->managed || network_->managed->active(); }

    bool inbound(NetworkLookup::Slot sender, std::span<const Byte> packet) {
        if (!authorized()) {
            ++unavailable_;
            ++dropped_;
            return false;
        }
        const auto hosts = ip_hosts(packet, network_->mtu);
        if (!hosts || lookup_.select(hosts->destination, hosts->source) != sender) {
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
        if (hosts) {
            const auto slot = lookup_.select(hosts->source, hosts->destination);
            if (slot) {
                if (slots_[slot]->inject(packet)) {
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
    NetworkLookup lookup_;
    std::map<std::string, ActivePeer> tunnels_;
    std::array<DatagramTunnel*, 32> slots_{};
    std::unique_ptr<NetworkDnsDirectory> directory_;
    std::unique_ptr<NetworkDns> dns_;
    std::unique_ptr<Tun> tun_;
    std::uint64_t tx_packets_{}, rx_packets_{}, tx_bytes_{}, rx_bytes_{}, dropped_{};
    std::uint64_t invalid_{}, unavailable_{}, tun_errors_{};
};

} // namespace

std::unique_ptr<Service> make_overlay(Loop& io, const Config& cfg, int fd) {
    return std::make_unique<Network>(io, cfg, fd);
}

} // namespace flayer
