#include "control/managed.hpp"
#include "forward.hpp"
#include "platform/kernel.hpp"
#include "rendezvous.hpp"

#include <algorithm>
#include <bit>
#include <iostream>

namespace flayer {
std::size_t Forwarder::wire_bytes(std::size_t size) const {
    return size + (cfg_.outer() == Protocol::tcp ? 2u : 0u);
}

std::size_t Forwarder::record_payload() const {
    if (cfg_.outer() == Protocol::tcp)
        return cfg_.protocol == Protocol::tcp ? tcp_chunk : udp_payload;
    // A repair can travel over a different path or a different address
    // family. Leave room for IPv6, UDP, the largest relay wrapper and the
    // common record header on every leg, even after a live path replacement.
    constexpr auto headers = 40 + 8 + relay_wrapper + overhead;
    static_assert(Config::min_path_mtu == headers + min_record_payload);
    return std::min(udp_payload, cfg_.path_mtu - headers);
}

bool Forwarder::claim(std::size_t i, std::size_t tx, std::size_t rx) {
    auto* q = quotas_[paths_[i].id];
    if (!q || q->spend(tx, rx))
        return true;
    pause_group(q);
    return false;
}

void Forwarder::pause_group(Quota* q) {
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const auto id = paths_[i].id;
        if (quotas_[id] != q || (paused_ & bit(id)))
            continue;
        paused_ |= bit(id);
        down(i);
        links_[i]->enable(false);
        notices_ = 3;
        next_notice_ = {};
        std::cout << "quota-paused id=" << +id << '\n';
    }
    // A top-up can arrive before the next heartbeat. Drop partial datagrams
    // that lost their last permitted path as soon as the group is paused.
    expire_early(Clock::now());
}

// Frame bytes are already claimed at send/receive time. Only add the
// observed network and transport headers. Segmentation offload can make
// this smaller than wire overhead. Interface quotas keep their own source.
void Forwarder::flush_usage() {
    if (!cfg_.kernel_headers)
        return;
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const auto id = paths_[i].id;
        if (!(cfg_.kernel_headers & bit(id)))
            continue;
        const auto observed = Kernel::usage(id);
        if (!observed)
            continue;
        auto& u = usage_[i];
        const auto tx = observed->tx_headers - u.header_tx;
        const auto rx = observed->rx_headers - u.header_rx;
        u.header_tx = observed->tx_headers;
        u.header_rx = observed->rx_headers;
        if (tx || rx)
            claim(i, tx, rx);
    }
}

void Forwarder::refresh_quotas() {
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const auto id = paths_[i].id;
        auto* q = quotas_[id];
        if (q && !q->available()) {
            if (!(paused_ & bit(id)))
                pause_group(q);
        } else if (paused_ & bit(id)) {
            paused_ &= ~bit(id);
            links_[i]->enable(cfg_.links[i].available && (enabled_ & bit(id)));
            next_probe_ = {};
            warmup_probes_ = 4;
            notices_ = 3;
            next_notice_ = {};
            std::cout << "quota-restored id=" << +id << '\n';
        }
    }
}

// This is a short, authenticated withdrawal, not an authorization grant.
// A lost resume, a restarted peer or two simultaneous withdrawals must
// never permanently silence a usable route.
void Forwarder::peer_pause(Mask paused, Time now) {
    peer_resume_ = now + std::chrono::seconds{30};
    if (peer_paused_ == paused)
        return;
    const auto changed = peer_paused_ ^ paused;
    peer_paused_ = paused;
    expire_early(now);
    for (std::size_t i = 0; i < paths_.size(); ++i)
        if (bit(paths_[i].id) & changed)
            down(i);
    next_probe_ = {};
    warmup_probes_ = 4;
    std::cout << "peer-quota paths=" << paused << '\n';
}
void Forwarder::notify_peer(Time now) {
    if ((!paused_ && !notices_) || !remote_ || now < next_notice_)
        return;
    const auto withdrawn = paused_;
    const auto peer = *remote_;
    if (!peer_capabilities_known() || !(peer_flags_ & pause_support))
        return;
    // One live leg is enough. Prefer regular paths to standby.
    for (bool backup : {false, true}) {
        for (std::size_t i = 0; i < paths_.size(); ++i) {
            const auto& path = paths_[i];
            if (!path.live || path.standby != backup || ((paused_ | peer_paused_) & bit(path.id)))
                continue;
            if (!transmit(i, Frame{Kind::pause,
                                   local_,
                                   peer,
                                   0,
                                   ++notice_sent_,
                                   {Mode::best, withdrawn},
                                   {}})) {
                if (paused_ != withdrawn)
                    return;
                continue;
            }
            if (notices_)
                --notices_;
            next_notice_ = now + std::chrono::seconds{notices_ ? 1 : 10};
            return;
        }
    }
}

// The original per-process limit and the persistent shared quota are
// independent. Both must allow this record before we enqueue it.
bool Forwarder::room(std::size_t i, std::size_t size) {
    if (!cfg_.links[i].available ||
        !(enabled_ & ~paused_ & ~unavailable_devices_ & bit(paths_[i].id)) ||
        (cfg_.managed_gate && !cfg_.managed_gate->active()))
        return false;
    auto& usage = usage_[i];
    if (usage.exhausted)
        return false;
    // Don't seal a shared group for a frame already barred by a stricter
    // per-path cap.
    const auto limit = cfg_.links[i].tx_limit;
    if (limit && (usage.tx > *limit || size > *limit - usage.tx)) {
        usage.exhausted = true;
        down(i);
        std::cout << "budget-exhausted id=" << +paths_[i].id << " tx_bytes=" << usage.tx
                  << " limit=" << *limit << '\n';
        return false;
    }
    if (auto* q = quotas_[paths_[i].id]; q && !q->fits(size)) {
        pause_group(q);
        return false;
    }
    return true;
}

bool Forwarder::transmit(std::size_t i, const Frame& frame, std::span<const Byte> data, bool repair,
                         Priority priority) {
    const auto* codec = keys_->sender();
    if (!codec)
        return false;
    const auto size = wire_bytes(overhead + data.size()) + links_[i]->extra();
    if (!room(i, size) || !claim(i, size, 0))
        return false;
    auto packet = buffers_.acquire(size - links_[i]->extra());
    codec->seal_into(paths_[i].id, frame, data, packet, cfg_.outer() == Protocol::tcp);
    if (!links_[i]->send(std::move(packet), priority)) {
        if (auto* q = quotas_[paths_[i].id])
            q->refund(size);
        return false;
    }
    auto& used = usage_[i];
    used.tx += size;
    if (frame.kind == Kind::ping || frame.kind == Kind::pong)
        used.probes += size;
    else {
        if (frame.kind == Kind::gap || frame.kind == Kind::receipt)
            used.feedback_bytes += size;
        else if (frame.kind == Kind::datagram_receipt) {
            used.feedback_bytes += receipt_prefix;
            used.payload += data.size() - receipt_prefix;
            ++used.piggybacks;
        } else if (frame.kind == Kind::fragment) {
            used.payload += data.size() - fragment_prefix;
            ++used.fragments;
        } else
            used.payload += data.size();
        if (repair) {
            used.repair_bytes += size;
            ++used.repairs;
        }
    }
    return true;
}

} // namespace flayer
