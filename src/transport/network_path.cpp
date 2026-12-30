#include "control/managed.hpp"
#include "forward.hpp"

#include <iostream>
#include <sstream>

namespace flayer {
namespace {
// Direct means a fixed socket peer. A user-managed relay chain can also
// terminate there, so the label makes no claim about physical hop count.
std::string_view path_kind(const Config& cfg, PathId id) {
    const auto it = cfg.punches.find(id);
    if (it == cfg.punches.end())
        return "direct";
    return it->second.relayed() ? "via" : "punch";
}
} // namespace

void Forwarder::discard_queued_output() {
    if (cfg_.outer() == Protocol::tcp)
        for (const auto& link : links_)
            link->discard_queued();
}

bool Forwarder::network_authorized() const {
    if (!cfg_.ip_policy || cfg_.device_revoked() ||
        (cfg_.managed_gate && !cfg_.managed_gate->active()))
        return false;
    const auto paths = enabled_ & cfg_.ip_policy->allowed;
    if (!cfg_.permit)
        return paths != 0;
    return permit_ && unix_seconds() < permit_->expires && (paths & permit_->allowed);
}

bool Forwarder::report_peer(std::string_view name) const {
    const auto enabled = network_authorized() ? enabled_ : Mask{};
    Mask live = 0;
    for (const auto& path : paths_)
        if (enabled && eligible(path.id))
            live |= bit(path.id);
    const bool online = peer_v2() && keys_->sender() && live;
    std::ostringstream out;
    out << "network_peer peer=" << name << " live=" << live << " enabled=" << enabled
        << " online=" << online << " duplicates=" << duplicates_ << " rejected=" << rejected_
        << " invalid=" << invalid_ << " retries=" << retries_;
    keys_->report(out, "");

    // Keep network_peer compatible with existing snapshot consumers. Never
    // include learned addresses, registration secrets or local file names.
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const auto& path = paths_[i];
        const auto& usage = usage_[i];
        const auto mask = bit(path.id);
        out << "network_path peer=" << name << " id=" << +path.id
            << " kind=" << path_kind(cfg_, path.id)
            << " transport=" << (cfg_.outer() == Protocol::udp ? "udp" : "tcp")
            << " enabled=" << bool(enabled & mask) << " live=" << bool(live & mask)
            << " standby=" << path.standby << " paused=" << bool(paused_ & mask)
            << " peer_paused=" << bool(peer_paused_ & mask) << " exhausted=" << usage.exhausted
            << " cost=" << path.cost << " weight=" << path.weight
            << " capacity_kbps=" << path.capacity_kbps << " tx_bytes=" << usage.tx
            << " rx_bytes=" << usage.rx << " tx_payload_bytes=" << usage.payload
            << " tx_punch_bytes=" << usage.controls << " rx_punch_bytes=" << usage.control_rx
            << " tx_handshake_bytes=" << usage.handshake_tx
            << " rx_handshake_bytes=" << usage.handshake_rx
            << " queued_bytes=" << links_[i]->queued_bytes() << '\n';
    }
    std::cout << out.str();
    return online;
}
} // namespace flayer
