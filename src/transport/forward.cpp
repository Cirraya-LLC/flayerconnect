#include "forward.hpp"
#include "platform/addresses.hpp"
#include "rendezvous.hpp"
#include "routing/drill.hpp"

#include <algorithm>
#include <bit>
#include <iostream>

namespace flayer {
Forwarder::Forwarder(Loop& io, const Config& cfg)
    : io_(io), cfg_(cfg), quotas_(cfg.quotas), keys_(std::make_unique<SessionKeys>(cfg, local_)),
      timer_(io), key_timer_(io) {
    enabled_ = cfg_.device_revoked() ? 0 : cfg_.eligible();
    rates_.configure(cfg_, Clock::now());
    const auto assigned = cfg_.ip_pool ? assigned_paths(cfg_.links) : cfg_.mask();
    for (auto& l : cfg_.links) {
        if (cfg_.ip_pool)
            l.available = (assigned & bit(l.path.id)) != 0;
        const auto i = paths_.size();
        paths_.push_back(l.path);
        health_.emplace_back(cfg.interval);
        links_.push_back(connect_link(
            io, cfg, l,
            {buffers_, [this, i](auto b) { return incoming(i, b); }, [this, i] { down(i); },
             [this, i] {
                 // Send the first authenticated probe immediately after
                 // rendezvous. A scheduled probe confirms path health.
                 warmup_probes_ = 4;
                 transmit(i, Frame{Kind::ping, local_, {}, 0, ping_, {}, {}});
             },
             [this, i](std::size_t n) {
                 check_expiry();
                 return room(i, n) && claim(i, n, 0);
             },
             [this, i](std::size_t tx, std::size_t rx) {
                 if (rx && (!room(i, 0) || !claim(i, 0, rx)))
                     return false;
                 auto& usage = usage_[i];
                 usage.tx += tx;
                 usage.controls += tx;
                 usage.rx += rx;
                 usage.control_rx += rx;
                 return true;
             },
             [this, i](std::size_t n) {
                 if (auto* q = quotas_[paths_[i].id])
                     q->refund(n);
             },
             [this](const Address& address) {
                 return std::ranges::none_of(cfg_.underlay_exclusions,
                                             [&](const Source& s) { return s.matches(address); });
             }}));
        if (!l.available || !(enabled_ & bit(l.path.id)))
            links_.back()->enable(false);
    }
    table_.configure(paths_);
    domains_ = shared_domains(paths_);
    refresh_quotas();
    next_interfaces_ = Clock::now() + Millis{1000};
    for (const auto& [id, address] : cfg_.services)
        ports_.try_emplace(id);
    if (!cfg_.ip_policy)
        start_io();
}

void Forwarder::start_io() {
    for (const auto& link : links_)
        link->start();
    if (cfg_.device_mode() && enabled_)
        schedule_keys(Clock::now() + Millis{2});
    timer_.expires_after(Millis{1});
    timer_.async_wait([this](Error ec) {
        if (!ec)
            heartbeat();
    });
}

std::uint64_t Forwarder::opened(ServiceId id) {
    active_since_tick_ = true;
    if (cfg_.ip_policy)
        return ++opened_;
    auto& stats = ports_.at(id);
    ++stats.opened;
    ++stats.active;
    return ++opened_;
}

void Forwarder::closed(ServiceId id) {
    if (!cfg_.ip_policy)
        --ports_.at(id).active;
}

void Forwarder::delivered(ServiceId id, std::size_t bytes) {
    active_since_tick_ = true;
    ++delivered_;
    if (!cfg_.ip_policy)
        ports_.at(id).delivered += bytes;
}

void Forwarder::sent(ServiceId id, std::size_t bytes) {
    active_since_tick_ = true;
    if (!cfg_.ip_policy)
        ports_.at(id).sent += bytes;
}

void Forwarder::credited(PathId id, std::size_t bytes, Time sent, Time now) {
    const auto i = table_.index(id);
    auto& usage = usage_[i];
    if (paths_[i].live && sent >= usage.reset && usage.delivery.confirm(bytes, sent, now)) {
        paths_[i].goodput_kbps = usage.delivery.rate(now);
        rank_dirty_ = true;
    }
}

void Forwarder::change_link(std::size_t i, const Link& link, Mask active) {
    auto& original = cfg_.links[i];
    if (link.bind == original.bind && link.peer == original.peer &&
        link.available == original.available && original.path.chain == link.path.chain)
        return;
    clear_early();
    down(i);
    links_[i]->set_peer(link.peer);
    links_[i]->enable(link.available &&
                      (active & ~paused_ & ~unavailable_devices_ & bit(link.path.id)));
    original.bind = link.bind;
    original.peer = link.peer;
    original.available = link.available;
    paths_[i].loss = paths_[i].rtt_ms = 0;
    warmup_probes_ = 4;
    std::cout << "path-replaced id=" << +link.path.id << " available=" << link.available << '\n';
}

void Forwarder::relocate(const std::vector<Link>& links) {
    for (std::size_t i = 0; i < paths_.size(); ++i)
        change_link(i, links.at(i), enabled_);
    tick(Clock::now());
}

bool Forwarder::meter_control(PathId id, std::size_t tx, std::size_t rx) {
    const auto i = table_.index(id);
    if ((peer_paused_ & bit(id)) || !room(i, tx) || !claim(i, tx, rx))
        return false;
    usage_[i].tx += tx;
    usage_[i].rx += rx;
    usage_[i].probes += tx;
    return true;
}

void Forwarder::segment_quality(PathId id, double jitter, double loss) {
    auto& path = paths_[table_.index(id)];
    // The end-to-end RTT already includes every hop. Only add instability.
    path.segment_penalty_ms = std::clamp(jitter, 0.0, 200.0);
    path.segment_loss = std::clamp(loss, 0.0, 0.5);
    rank_dirty_ = true;
}

void Forwarder::refresh_addresses(Time now) {
    if ((!cfg_.ip_pool && cfg_.uplinks.empty()) || now < next_interfaces_)
        return;
    next_interfaces_ = now + Millis{1000};
    Mask assigned = 0;
    try {
        assigned = assigned_paths(cfg_.links);
        interface_error_ = false;
    } catch (const std::system_error&) {
        // A failed system query is not evidence that every address disappeared.
        if (!interface_error_)
            std::cerr << "ip-list-failed\n";
        interface_error_ = true;
        return;
    }
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        auto& l = cfg_.links[i];
        const auto b = bit(l.path.id);
        const bool present = (assigned & b) != 0;
        if (!cfg_.ip_pool) {
            if (l.device.empty() || present == !(unavailable_devices_ & b))
                continue;
            if (present)
                unavailable_devices_ &= ~b;
            else
                unavailable_devices_ |= b;
            down(i);
            links_[i]->enable(present && l.available && (enabled_ & ~paused_ & b));
            warmup_probes_ = 4;
            next_probe_ = {};
            std::cout << (present ? "uplink-found" : "uplink-missing") << " id=" << +l.path.id
                      << '\n';
            continue;
        }
        if (l.available == present)
            continue;
        l.available = present;
        clear_early();
        down(i);
        links_[i]->enable(present && (enabled_ & ~paused_ & b));
        paths_[i].loss = paths_[i].rtt_ms = 0;
        std::cout << (present ? "ip-found" : "ip-missing") << " id=" << +l.path.id << '\n';
        if (enabled_ & b) {
            warmup_probes_ = 4;
            next_probe_ = {};
        }
    }
}

std::unique_ptr<Tunnel> make_forwarder(Loop& io, const Config& c) {
    if (c.protocol == Protocol::udp)
        return make_udp_forwarder(io, c);
    return make_tcp_forwarder(io, c);
}
} // namespace flayer
