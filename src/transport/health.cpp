#include "forward.hpp"
#include "platform/kernel.hpp"
#include "rendezvous.hpp"

#include <algorithm>
#include <bit>
#include <iostream>

namespace flayer {
void Forwarder::down(std::size_t i) {
    auto& path = paths_[i];
    suspect_ &= ~bit(path.id);
    overdue_ &= ~bit(path.id);
    if (path.live) {
        std::cout << "path-down id=" << +path.id << '\n';
        if (cfg_.outer() == Protocol::tcp)
            wake_probes();
    }
    health_[i].down(path);
    path.goodput_kbps = 0;
    path.queue_bytes = 0;
    usage_[i].delivery = {};
    usage_[i].reset = Clock::now();
    rank_dirty_ = true;
}

bool Forwarder::any_live(Mask paths) const {
    return std::ranges::any_of(paths_,
                               [paths](const Path& p) { return p.live && (paths & bit(p.id)); });
}

void Forwarder::wake_probes() {
    // Bound wakeups even when a relay repeats a valid but old initial probe.
    const auto now = Clock::now();
    if (now >= next_wake_) {
        warmup_probes_ = 8;
        next_wake_ = now + std::max(cfg_.idle_interval, cfg_.interval * 8);
    }
}

void Forwarder::clear_peer() {
    clear_early();
    forget_peer();
    remote_.reset();
    probe_peer_ = {};
    peer_flags_ = notice_seen_ = notice_sent_ = 0;
    peer_paused_ = 0;
    pinned_through_ = ping_;
    economical_ = busy_ = confirmed_ = standard_ = 0;
    for (std::size_t i = 0; i < paths_.size(); ++i)
        down(i);
    next_probe_ = {};
    warmup_probes_ = 4;
}

void Forwarder::installed(std::size_t i, const Epoch& prior) {
    if (prior != Epoch{} && prior != keys_->peer()) {
        clear_peer();
        std::cout << "peer-restarted\n";
    }
    warmup_probes_ = 4;
    next_probe_ = {};
    std::cout << "device-session generation=" << keys_->generation() << '\n';
    // On the exit this is also confirmation of the client's TLS Finished.
    transmit(i, Frame{Kind::ping, local_, {}, 0, ping_, {}, {}});
}

void Forwarder::send_flight(Time now) {
    const auto records = keys_->outgoing(now);
    if (records.empty())
        return;
    const bool stream = cfg_.outer() == Protocol::tcp;
    for (std::size_t i = 0; i < links_.size(); ++i) {
        if (peer_paused_ & bit(paths_[i].id))
            continue;
        for (const auto& record : records) {
            const auto bytes = wire_bytes(record.size());
            const auto size = bytes + links_[i]->extra();
            if (!room(i, size) || !claim(i, size, 0))
                break;
            auto packet = buffers_.acquire(bytes);
            packet.resize(bytes);
            if (stream) {
                packet[0] = static_cast<Byte>(record.size() >> 8);
                packet[1] = static_cast<Byte>(record.size());
            }
            std::ranges::copy(record, packet.data() + (stream ? 2 : 0));
            if (!links_[i]->send(std::move(packet), Priority::interactive)) {
                if (auto* quota = quotas_[paths_[i].id])
                    quota->refund(size);
                break;
            }
            usage_[i].tx += size;
            usage_[i].handshake_tx += size;
        }
    }
}

void Forwarder::schedule_keys(Time due) {
    if (key_wake_ == due)
        return;
    key_wake_ = due;
    key_timer_.expires_at(due);
    if (due == Time::max())
        return;
    key_timer_.async_wait([this, due](Error ec) {
        if (!ec && key_wake_ == due) {
            key_wake_ = Time::max();
            key_tick();
        }
    });
}

void Forwarder::key_tick() {
    check_expiry();
    const auto now = Clock::now();
    if (keys_->expired(now)) {
        // A TCP path may still have encrypted records queued for the
        // expired session. Drop those writes before allowing a new one.
        const auto allowed = enabled_;
        if (cfg_.outer() == Protocol::tcp)
            apply(0);
        local_ = random_epoch();
        keys_->expire(local_);
        clear_peer();
        apply(allowed);
        std::cout << "device-session-expired\n";
    }
    keys_->poll(now, enabled_ != 0);
    if (enabled_)
        send_flight(now);
    schedule_keys(keys_->next_event(enabled_ != 0));
}

void Forwarder::heartbeat() {
    check_expiry();
    const auto now = Clock::now();
    refresh_addresses(now);
    flush_usage();
    if (!quotas_.empty() || paused_)
        refresh_quotas();
    if (peer_paused_ && now >= peer_resume_)
        peer_pause(0, now);
    notify_peer(now);
    if (active_since_tick_) {
        quiet_after_ = now + std::clamp(cfg_.interval * 8, Millis{1000}, Millis{5000});
        active_since_tick_ = false;
    }
    // An open shell or an idle UDP mapping need not keep sending probes
    // at the busy rate. Never sleep through queued traffic or a handshake.
    const bool idle = keys_->sender() && cfg_.idle_interval > cfg_.interval && !warmup_probes_ &&
                      !suspect_ && (!has_flows() || (now >= quiet_after_ && can_idle()));
    if (idle_ != idle) {
        idle_ = idle;
        std::cout << "probe-mode " << (idle ? "idle" : "active")
                  << " interval_ms=" << (idle ? idle_delay_ : cfg_.interval).count() << '\n';
    }
    const bool scheduled = !idle || now >= next_probe_;
    if (scheduled) {
        probe(now);
        if (warmup_probes_)
            --warmup_probes_;
        // A TCP dialer may finish warmup before the listener starts. Retry
        // the initial pairing with backoff, then use the normal idle period.
        if (!remote_ && cfg_.outer() == Protocol::tcp) {
            const auto retry = idle ? idle_delay_ * 2 : std::max(cfg_.interval, Millis{250});
            idle_delay_ = std::min(retry, cfg_.idle_interval);
        } else
            idle_delay_ = cfg_.idle_interval;
        next_probe_ = now + idle_delay_;
    } else {
        ++idle_ticks_;
        confirmed_ = 0;
        if (!cfg_.access_key.empty() || !cfg_.punches.empty()) {
            // Discovery and NAT leases have their own deadlines. A late first
            // hop may miss the first registration just before the tunnel idles.
            for (std::size_t i = 0; i < paths_.size(); ++i) {
                const auto id = paths_[i].id;
                if ((!cfg_.access_key.empty() || cfg_.punches.contains(id)) &&
                    !(peer_paused_ & bit(id)) && room(i, 0))
                    links_[i]->maintain(now);
            }
        }
    }
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        auto& path = paths_[i];
        // Confirm an overdue live path at the normal cadence. Keep the
        // idle deadlines of other paths and pin this epoch until a probe
        // issued after all paths went down confirms a replacement.
        if (!scheduled && health_[i].overdue(path, now) && !(peer_paused_ & bit(path.id)) &&
            room(i, wire_bytes(overhead) + links_[i]->extra())) {
            pinned_through_ = ++ping_;
            rank_dirty_ = true;
            send_probe(i, now);
        }
        const auto queued = links_[i]->queued_bytes();
        const auto speed = usage_[i].delivery.rate(now);
        if (queued != path.queue_bytes || speed != path.goodput_kbps) {
            path.queue_bytes = queued;
            path.goodput_kbps = speed;
            rank_dirty_ = true;
        }
    }
    // Never slow down authorization, retransmissions or flow cleanup.
    tick(now);
    timer_.expires_after(cfg_.interval);
    timer_.async_wait([this](Error ec) {
        if (!ec)
            heartbeat();
    });
}

// Transport callbacks cover just the adjacent TCP hop. A fresh
// retransmission temporarily raises the cost and arms adaptive replication.
// The full path RTT is already measured by authenticated probes.
void Forwarder::observe_transport(std::size_t i, Time now) {
    auto& path = paths_[i];
    auto& u = usage_[i];
    const auto sample = Kernel::path_sample(path.id);
    if (!sample || sample->cookie != u.cookie) {
        u.cookie = sample ? sample->cookie : 0;
        u.retransmits = u.timeouts = 0;
        u.protect_until = {};
        path.kernel_penalty_ms = 0;
    }
    if (!sample)
        return;
    if (sample->timeouts > u.timeouts || sample->retransmits > u.retransmits) {
        path.kernel_penalty_ms = sample->timeouts > u.timeouts ? 100.0 : 25.0;
        u.protect_until = now + Millis{2000};
    } else if (now >= u.protect_until)
        path.kernel_penalty_ms = 0;
    u.retransmits = sample->retransmits;
    u.timeouts = sample->timeouts;
}

void Forwarder::probe(Time now) {
    ++ping_;
    rank_dirty_ = true;
    // An idle alternative may traverse the same failed relay. Recheck its
    // siblings before the primary expires, without duplicating payloads.
    overdue_ = 0;
    Mask verify = 0;
    if (economical_ && !domains_.empty()) {
        for (std::size_t i = 0; i < paths_.size(); ++i)
            if ((economical_ & bit(paths_[i].id)) && health_[i].overdue(paths_[i], now))
                overdue_ |= bit(paths_[i].id);
        for (const auto group : domains_)
            if (group & (overdue_ | suspect_))
                verify |= group;
    }
    const Mask flexible = economical_ & ~(standard_ | suspect_ | verify);
    const Mask quiet = flexible & ~busy_;
    const Mask active = flexible & busy_ & confirmed_;
    economical_ = busy_ = confirmed_ = standard_ = 0;
    if (any_live())
        pinned_through_ = ping_;
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        if ((peer_paused_ & bit(paths_[i].id)) ||
            !room(i, wire_bytes(overhead) + links_[i]->extra()))
            continue;
        links_[i]->maintain(now);
        if (!keys_->sender())
            continue;
        auto& u = usage_[i];
        const auto b = bit(paths_[i].id);
        if (cfg_.outer() == Protocol::tcp && Kernel::active())
            observe_transport(i, now);
        // Fresh end-to-end progress on this same leg can replace some
        // liveness probes. Keep measuring RTT on a separate clock. One
        // missed feedback interval restores normal probing immediately.
        if (((quiet | active) & b) && !warmup_probes_ && paths_[i].live && paths_[i].loss < 0.02 &&
            paths_[i].segment_loss < 0.02 && paths_[i].kernel_penalty_ms == 0) {
            const auto interval =
                quiet & b ? Millis{1000} : std::min(Millis{1000}, cfg_.interval * 4);
            if (now - u.probed < interval) {
                ++u.quiet_skips;
                continue;
            }
        }
        send_probe(i, now);
    }
}

void Forwarder::send_probe(std::size_t i, Time now) {
    usage_[i].probed = now;
    auto& path = paths_[i];
    const bool was_live = path.live;
    const bool sent = transmit(i, Frame{Kind::ping, local_, {}, 0, ping_, {}, {}});
    health_[i].probe(path, now, ping_, sent);
    if (was_live && !path.live) {
        down(i);
        links_[i]->lost_probes();
        std::cout << "path-down id=" << +path.id << '\n';
    }
}

Reception Forwarder::incoming(std::size_t i, std::span<const Byte> packet) {
    check_expiry();
    auto& path = paths_[i];
    const auto size = wire_bytes(packet.size()) + links_[i]->extra();
    usage_[i].rx += size;
    if (!cfg_.links[i].available || !(enabled_ & ~paused_ & ~unavailable_devices_ & bit(path.id)) ||
        !claim(i, 0, size)) {
        ++rejected_;
        return Reception::rejected;
    }
    const auto generation = keys_->generation();
    const auto prior = keys_->peer();
    const auto now = Clock::now();
    if (cfg_.device_mode() && SessionKeys::control(packet)) {
        usage_[i].handshake_rx += size;
        if (!keys_->accept(packet, now)) {
            schedule_keys(keys_->next_event());
            ++invalid_;
            return Reception::rejected;
        }
        if (keys_->generation() != generation)
            installed(i, prior);
        send_flight(now);
        schedule_keys(keys_->next_event());
        return Reception::authenticated;
    }
    auto f = keys_->open(path.id, packet, now);
    if (!f) {
        ++invalid_;
        // A surviving peer can send a probe on the previous key before it
        // learns that we restarted. Wait briefly for a handshake without
        // refreshing transport liveness or a UDP rendezvous lease.
        return cfg_.device_mode() && !keys_->sender() ? Reception::before_key : Reception::rejected;
    }
    if (keys_->generation() != generation) {
        installed(i, prior);
        schedule_keys(keys_->next_event());
    }
    const bool changed = remote_ && *remote_ != f->source;
    if (f->kind == Kind::ping) {
        if (changed || (idle_ && (!remote_ || !path.live)))
            wake_probes();
        // An old ping can be replayed. Never replace a peer on this evidence.
        if (changed)
            return Reception::authenticated;
        // Only the peer's own authenticated ping advertises capabilities.
        // A pong echoes our flags, including when sent by an older endpoint.
        const bool learned = remote_ && !peer_capabilities_known();
        probe_peer_ = f->source;
        peer_flags_ = f->serial & (pause_support | transport_support);
        transmit(i, Frame{Kind::pong, local_, f->source, 0, f->serial, {}, {}});
        if (learned && remote_ && any_live())
            path_ready(*remote_);
        return Reception::authenticated;
    }
    if (f->destination != local_) {
        ++rejected_;
        return Reception::authenticated;
    }
    if (f->kind == Kind::pause) {
        if (!remote_ || changed || f->serial <= notice_seen_ || (f->policy.allowed & ~cfg_.mask()))
            return Reception::authenticated;
        notice_seen_ = f->serial;
        peer_pause(f->policy.allowed, Clock::now());
        return Reception::authenticated;
    }
    if (f->kind == Kind::pong) {
        if (usage_[i].exhausted || (peer_paused_ & bit(path.id)))
            return Reception::authenticated;
        // Only a response to a probe issued after all paths went down can
        // replace the paired epoch. The local epoch and probe sequence stay
        // unique for the life of this process, including across peer restarts.
        if (changed && (f->serial <= pinned_through_ || any_live()))
            return Reception::authenticated;
        const bool live = path.live;
        if (health_[i].reply(path, now, f->serial)) {
            if ((overdue_ & bit(path.id)) && !health_[i].overdue(path, now))
                overdue_ &= ~bit(path.id);
            if (f->serial > usage_[i].verify_after)
                suspect_ &= ~bit(path.id);
            rank_dirty_ = true;
            if (changed) {
                clear_early();
                forget_peer();
                notice_seen_ = 0;
                peer_pause(0, Clock::now());
                for (std::size_t other = 0; other < paths_.size(); ++other)
                    if (other != i)
                        down(other);
                warmup_probes_ = 4;
                std::cout << "peer-restarted\n";
            }
            if ((!remote_ || changed) && paused_)
                next_notice_ = {};
            remote_ = f->source;
            pinned_through_ = ping_;
            if (!live) {
                std::cout << "path-up id=" << +path.id << " rtt_ms=" << path.rtt_ms << '\n';
                path_ready(*remote_);
            }
        }
        return Reception::authenticated;
    }
    // A process restart changes the epoch. Old application frames must never
    // create a new target connection after either endpoint has restarted.
    if (changed || (f->policy.allowed & ~cfg_.mask())) {
        ++rejected_;
        return Reception::authenticated;
    }
    // Only UDP payloads at the exit may wait for the first return path.
    // The datagram handler accounts for their serials before queuing them.
    if (!remote_ && (entry() || cfg_.protocol != Protocol::udp || f->kind == Kind::receipt)) {
        ++rejected_;
        return Reception::authenticated;
    }
    receive(std::move(*f), path.id);
    return Reception::authenticated;
}

} // namespace flayer
