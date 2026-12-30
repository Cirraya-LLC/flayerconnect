#include "forward.hpp"
#include "platform/kernel.hpp"
#include "tcp_window.hpp"

#include <algorithm>
#include <bit>
#include <iostream>

namespace flayer {
void Forwarder::report_route(const Route& r, const Address& client) const {
    std::cout << "session flow=" << r.id << " service=" << r.policy.service
              << " mode=" << mode_name(r.policy.mode) << " main_path=" << +r.choice.primary
              << " copy_path=" << +r.choice.backup << " selected_mask=" << r.choice.mask();
    std::cout << " allowed_mask=" << (r.policy.allowed & enabled_ & ~paused_ & ~peer_paused_);
    if (smart(r.policy.mode))
        std::cout << " class=" << demand_name(r.demand) << " class_reason="
                  << (r.policy.mode != Mode::automatic ? "manual"
                      : r.tracker                      ? r.tracker->reason(Clock::now())
                                                       : "startup")
                  << " class_changes=" << r.class_changes;
    if (r.previous)
        std::cout << " from_path=" << +r.previous << " reason=" << r.reason
                  << " switches=" << r.switches;
    if (uses_feedback(r.policy.mode)) {
        std::cout << " reserve_path=" << +r.choice.reserve
                  << " recovery_ms=" << recovery_wait(r, r.choice.primary).count();
        if (auto remaining = r.selector.cooldown(Clock::now()); remaining.count() > 0)
            std::cout << " deferred_path=" << +r.selector.deferred()
                      << " cooldown_ms=" << remaining.count();
        if (r.choice.reserve) {
            const auto shared = paths_[table_.index(r.choice.primary)].shared_count(
                paths_[table_.index(r.choice.reserve)]);
            std::cout << " independent=" << (shared == 0) << " shared_domains=" << shared;
        }
    }
    if (entry())
        std::cout << " carrier=" << cfg_.carrier_for(client);
}

void Forwarder::report() const {
    report_flows();
    keys_->report(std::cout);
    std::cout << "transport peer_transport="
              << (peer_v2()                   ? 2
                  : peer_capabilities_known() ? 1
                                              : 0)
              << " record_payload=" << record_payload();
    if (cfg_.outer() == Protocol::udp)
        std::cout << " path_mtu=" << cfg_.path_mtu;
    if (cfg_.protocol == Protocol::tcp)
        std::cout << " tcp_window_limit=" << (peer_v2() ? cfg_.tcp_window : TcpWindow::initial);
    std::cout << '\n';
    rates_.report(std::cout);
    for (const auto mask : domains_)
        std::cout << "risk paths=" << mask << '\n';
    quotas_.report(std::cout);
    for (const auto& [id, stats] : ports_)
        std::cout << "service id=" << id << " active=" << stats.active << " opened=" << stats.opened
                  << " input_bytes=" << stats.sent << " delivered_bytes=" << stats.delivered
                  << '\n';
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const auto& path = paths_[i];
        const auto& usage = usage_[i];
        // Ranking samples the writer on each heartbeat. A snapshot should
        // show current user-space pressure without advancing that sample.
        const auto queued = links_[i]->queued_bytes();
        std::cout << "health id=" << +path.id << " enabled=" << bool(enabled_ & bit(path.id))
                  << " live=" << path.live << " standby=" << path.standby
                  << " rtt_ms=" << path.rtt_ms << " loss=" << path.loss
                  << " penalty_ms=" << path.penalty_ms << " score=" << path.score()
                  << " weight=" << path.weight << " available=" << cfg_.links[i].available
                  << " capacity_kbps=" << path.capacity_kbps
                  << " goodput_kbps=" << path.goodput_kbps << " cost=" << path.cost
                  << " jitter_ms=" << path.jitter_ms << " queue_bytes=" << queued;
        if (cfg_.ip_pool)
            std::cout << " in_pool=" << ((*cfg_.ip_pool & bit(path.id)) != 0)
                      << " pinned=" << (cfg_.pinned_ip == path.id)
                      << " preference_ms=" << path.preference_ms;
        if (!path.chain.empty())
            std::cout << " chain=" << path.chain;
        if (!cfg_.measure_key.empty())
            std::cout << " segment_penalty_ms=" << path.segment_penalty_ms
                      << " segment_loss=" << path.segment_loss;
        if (!cfg_.links[i].device.empty())
            std::cout << " uplink=" << cfg_.links[i].device;
        if (const auto sample = Kernel::path_sample(path.id))
            std::cout << " kernel_rtt_ms=" << sample->rtt_ms
                      << " kernel_retransmits=" << sample->retransmits
                      << " kernel_timeouts=" << sample->timeouts
                      << " kernel_events=" << sample->events
                      << " kernel_penalty_ms=" << path.kernel_penalty_ms;
        if (const auto limit = cfg_.links[i].tx_limit)
            std::cout << " limit=" << *limit;
        std::cout << '\n';
        std::cout << "traffic id=" << +path.id << " tx_bytes=" << usage.tx
                  << " rx_bytes=" << usage.rx << " exhausted=" << usage.exhausted
                  << " quota_blocked=" << bool(paused_ & bit(path.id))
                  << " peer_blocked=" << bool(peer_paused_ & bit(path.id))
                  << " tx_probe_bytes=" << usage.probes << " tx_flow_bytes="
                  << usage.tx - usage.probes - usage.controls - usage.handshake_tx
                  << " tx_handshake_bytes=" << usage.handshake_tx
                  << " rx_handshake_bytes=" << usage.handshake_rx
                  << " tx_punch_bytes=" << usage.controls << " rx_punch_bytes=" << usage.control_rx
                  << " tx_payload_bytes=" << usage.payload << " tx_fragments=" << usage.fragments
                  << " feedback_bytes=" << usage.feedback_bytes
                  << " piggybacks=" << usage.piggybacks << " repair_bytes=" << usage.repair_bytes
                  << " repairs=" << usage.repairs << " probes_saved=" << usage.quiet_skips;
        if (const auto total = Kernel::usage(path.id))
            std::cout << " l3_tx=" << total->tx << " l3_rx=" << total->rx
                      << " headers_tx=" << total->tx_headers << " headers_rx=" << total->rx_headers
                      << " quota_headers=" << bool(cfg_.kernel_headers & bit(path.id));
        std::cout << '\n';
    }
    std::cout << "buffers reused=" << buffers_.hits() << " allocated=" << buffers_.misses() << '\n';
    std::cout << "summary opened=" << opened_ << " delivered=" << delivered_
              << " duplicates=" << duplicates_ << " packets=" << packets_
              << " duplicated=" << copies_ << " retries=" << retries_ << " unsent=" << failed_
              << " early_switches=" << early_switches_ << " peer_handoffs=" << peer_handoffs_
              << " cache_evictions=" << cache_evictions_ << " idle_probe=" << idle_
              << " idle_ticks=" << idle_ticks_
              << " probe_ms=" << (idle_ ? idle_delay_ : cfg_.interval).count()
              << " rejected=" << rejected_ << " invalid=" << invalid_ << '\n';
}

} // namespace flayer
