#include "forward.hpp"
#include "addresses.hpp"
#include "drill.hpp"
#include "kernel.hpp"
#include "managed.hpp"
#include "rendezvous.hpp"
#include "tcp_window.hpp"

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
                 if (rx && !claim(i, 0, rx))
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
    if (cfg_.device_mode() && !cfg_.device_revoked())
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

void Forwarder::start_services() {
    remap(cfg_, [this] {
        if (cfg_.permit && !cfg_.device_revoked())
            apply_permit(read_permit());
    });
}

void Forwarder::reconfigure(Config&& next) {
    commit(prepare(std::move(next)));
}

Forwarder::Update Forwarder::prepare(Config next) const {
    if (cfg_.ip_policy.has_value() != next.ip_policy.has_value() ||
        cfg_.ip_context != next.ip_context)
        throw std::runtime_error("network assignment requires a restart");
    if (cfg_.tcp_window != next.tcp_window || cfg_.path_mtu != next.path_mtu)
        throw std::runtime_error("tcp-window and path-mtu require a restart");
    if (cfg_.role != next.role || cfg_.protocol != next.protocol || cfg_.outer() != next.outer() ||
        cfg_.uplinks != next.uplinks || cfg_.access_bind != next.access_bind ||
        cfg_.cipher != next.cipher || cfg_.target_source != next.target_source ||
        cfg_.ip_pool.has_value() != next.ip_pool.has_value() || cfg_.punches != next.punches ||
        cfg_.mesh_file != next.mesh_file || cfg_.numbered() != next.numbered() ||
        cfg_.interval != next.interval || cfg_.key != next.key || cfg_.permit != next.permit ||
        cfg_.device_key != next.device_key || cfg_.rekey_seconds != next.rekey_seconds ||
        cfg_.mask() != next.mask())
        throw std::runtime_error("tunnel identity, probe-ms and path IDs require a restart");
    const auto fresh = random_epoch();
    auto replacement = keys_->replacement(next, fresh);
    std::vector<Transport::Rebind> rebind(links_.size());
    std::optional<Mask> assigned;
    // Index-based timers, health and budget history belong to the original
    // logical path. Reordering config lines must never transfer those counters.
    for (std::size_t i = 0; i < cfg_.links.size(); ++i) {
        auto& original = cfg_.links[i];
        auto match = std::ranges::find_if(
            next.links, [&](const Link& link) { return link.path.id == original.path.id; });
        if (match == next.links.end() ||
            (match->bind != original.bind && (!cfg_.ip_pool || cfg_.permit)))
            throw std::runtime_error("path IDs and local binds require a restart");
        if (cfg_.ip_policy && match->peer != original.peer)
            throw std::runtime_error("network path addresses require a restart");
        if (match->reverse != original.reverse)
            throw std::runtime_error("changing TCP connection direction requires a restart");
        if (match->bind != original.bind) {
            if (!assigned)
                assigned = assigned_paths(next.links);
            const auto path = bit(original.path.id);
            match->available = (*assigned & path) != 0;
            rebind[i] =
                links_[i]->prepare_local(match->bind, match->available && (next.eligible() & path));
        } else if (cfg_.ip_pool)
            match->available = original.available;
        if (cfg_.punches.contains(original.path.id) && match->peer != original.peer)
            throw std::runtime_error("changing rendezvous requires a restart");
        if (cfg_.permit &&
            (match->peer != original.peer || match->path.domain != original.path.domain))
            throw std::runtime_error("cannot replace a permitted path during reload");
        std::iter_swap(next.links.begin() + static_cast<std::ptrdiff_t>(i), match);
    }
    Quotas quotas(next.quotas);
    PermitInstall install;
    if (replacement && next.permit && !next.device_revoked())
        install = reserve_permit(next, replacement->service_id(), 0);
    return {std::move(next),    fresh, std::move(replacement), std::move(rebind), std::move(quotas),
            std::move(install), {}};
}

void Forwarder::commit(Update&& update) {
    auto& [next, fresh, replacement, rebind, quotas, install, grant] = update;
    flush_usage();
    remap(next, [&] { update.stage_permit(); });
    const bool reset = bool(replacement);
    if (reset) {
        apply(0);
        clear_peer();
        local_ = fresh;
        keys_ = std::move(replacement);
        schedule_keys(keys_->next_event());
        permit_ = grant;
    }
    quotas_ = std::move(quotas);
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const auto& link = next.links[i];
        if (rebind[i])
            rebind[i]();
        change_link(i, link, rebind[i] && !reset ? next.eligible() : enabled_);
        paths_[i].domain = link.path.domain;
        paths_[i].domains = link.path.domains;
        paths_[i].chain = link.path.chain;
        paths_[i].penalty_ms = link.path.penalty_ms;
        paths_[i].standby = link.path.standby;
        paths_[i].weight = link.path.weight;
        paths_[i].capacity_kbps = link.path.capacity_kbps;
        paths_[i].cost = link.path.cost;
        paths_[i].preference_ms = link.path.preference_ms;
        paths_[i].segment_penalty_ms = paths_[i].segment_loss = 0;
        const auto old = cfg_.links[i].tx_limit;
        if (usage_[i].exhausted && (!link.tx_limit || (old && *link.tx_limit > *old))) {
            usage_[i].exhausted = false;
            warmup_probes_ = 4;
        }
    }
    table_.configure(paths_);
    domains_ = shared_domains(paths_);
    rank_dirty_ = true;
    cfg_ = std::move(next);
    rates_.configure(cfg_, Clock::now());
    refresh_quotas();
    if (cfg_.ip_pool || cfg_.ip_policy || reset) {
        const auto allowed =
            permit_ ? (unix_seconds() < permit_->expires ? permit_->allowed : Mask{}) : cfg_.mask();
        apply(cfg_.eligible() & allowed);
    }
    std::erase_if(ports_, [this](const auto& port) { return !cfg_.services.contains(port.first); });
    for (const auto& [id, address] : cfg_.services)
        ports_.try_emplace(id);
    for (std::size_t i = 0; i < paths_.size(); ++i)
        room(i, wire_bytes(overhead) + links_[i]->extra());
    next_probe_ = {};
    tick(Clock::now());
}

void Forwarder::apply(Mask enabled) {
    if (cfg_.device_revoked())
        enabled = 0;
    const Mask changed = enabled_ ^ enabled;
    if (changed)
        clear_early();
    if (changed & enabled)
        warmup_probes_ = 4;
    enabled_ = enabled;
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        const Mask path = bit(paths_[i].id);
        if (!(changed & path))
            continue;
        if (!(enabled & path))
            down(i);
        links_[i]->enable(cfg_.links[i].available && (enabled & ~paused_ & path) != 0);
    }
}

Permit Forwarder::read_permit() const {
    if (!cfg_.permit)
        throw std::runtime_error("no permit configured");
    if (cfg_.device_revoked())
        throw std::runtime_error("device peer revoked");
    return verify_permit(cfg_, keys_->service_id(), permit_ ? permit_->revision : 0,
                         PermitUse::install);
}

void Forwarder::apply_permit(Permit next) {
    permit_ = next;
    apply(next.allowed & cfg_.eligible());
    std::cout << "permit revision=" << next.revision << " mask=" << next.allowed << '\n';
}

void Forwarder::reload() {
    // Verify the whole replacement before touching a live path or a timer.
    const auto next = read_permit();
    if (permit_ && unix_seconds() >= permit_->expires) {
        check_expiry();
        tick(Clock::now());
    }
    apply_permit(next);
    tick(Clock::now());
}

bool Forwarder::reload_network_permit() {
    // A node reloads many independent grants. An unchanged, still-valid
    // statement is a no-op. A changed one passes the usual strict check
    // again while installing, including the persisted revision floor.
    if (permit_) {
        const auto next =
            verify_permit(cfg_, keys_->service_id(), permit_->revision - 1, PermitUse::check);
        if (next.revision == permit_->revision) {
            if (next.allowed != permit_->allowed || next.expires != permit_->expires)
                throw std::runtime_error("conflicting network permit at same revision");
            return false;
        }
    }
    reload();
    return true;
}

void Forwarder::check_expiry() {
    // A delayed roster watcher must not leave an expired peer's sockets
    // enabled. A subsequent valid roster reconfigures the tunnel to resume.
    if (enabled_ && cfg_.managed_gate && !cfg_.managed_gate->active())
        apply(0);
    if (permit_ && enabled_ && unix_seconds() >= permit_->expires) {
        const auto revision = permit_->revision;
        apply(0);
        std::cout << "permit-expired revision=" << revision << '\n';
    }
}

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
    keys_->poll(now);
    send_flight(now);
    schedule_keys(keys_->next_event());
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
    if (!idle || now >= next_probe_) {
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
        u.probed = now;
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

bool Forwarder::select(Route& flow, Time now, Trigger trigger) {
    check_expiry();
    Policy effective = flow.policy;
    effective.allowed &= enabled_ & ~paused_ & ~peer_paused_;
    if (rank_dirty_) {
        table_.rank(paths_);
        rank_dirty_ = false;
    }
    const auto previous = flow.demand;
    if (flow.policy.mode == Mode::automatic) {
        if (flow.tracker)
            flow.demand = flow.tracker->current(now);
        if (flow.demand != previous)
            ++flow.class_changes;
    } else if (smart(flow.policy.mode))
        flow.demand = flow.policy.mode == Mode::bandwidth ? Demand::bulk
                      : flow.policy.mode == Mode::game    ? Demand::interactive
                                                          : Demand::balanced;
    const Choice next = flow.selector.select(table_, effective, now, overdue_, flow.demand);
    // One non-economy user keeps the configured cadence for shared paths.
    // Shared masks avoid a per-frame walk over large pools.
    if (uses_feedback(flow.policy.mode)) {
        economical_ |= effective.allowed;
        busy_ |= next.mask();
    } else
        standard_ |= effective.allowed;
    if (next == flow.choice)
        return false;
    const auto old = flow.choice.primary;
    if (old && next.primary != old) {
        const auto i = table_.index(old);
        const auto mask = bit(old);
        flow.previous = old;
        ++flow.switches;
        if (trigger == Trigger::timeout)
            flow.reason = "feedback";
        else if (trigger == Trigger::peer)
            flow.reason = "peer-feedback";
        else if (!(enabled_ & mask))
            flow.reason = "policy";
        else if (paused_ & mask)
            flow.reason = "quota";
        else if (peer_paused_ & mask)
            flow.reason = "peer-quota";
        else if (usage_[i].exhausted)
            flow.reason = "limit";
        else if ((unavailable_devices_ & mask) || !cfg_.links[i].available)
            flow.reason = "unavailable";
        else if (!paths_[i].live)
            flow.reason = "offline";
        else if (paths_[i].standby)
            flow.reason = "preferred";
        else if (previous != flow.demand)
            flow.reason = "demand";
        else
            flow.reason = "quality";
    }
    flow.choice = next;
    std::cout << "route flow=" << flow.id << " primary=" << +next.primary
              << " secondary=" << +next.backup;
    if (next.reserve)
        std::cout << " reserve=" << +next.reserve;
    if (flow.policy.service)
        std::cout << " service=" << flow.policy.service;
    if (next.pool)
        std::cout << " stripe_mask=" << next.pool;
    if (old && old != next.primary)
        std::cout << " from_path=" << +old << " reason=" << flow.reason;
    else if (!old && next.primary && flow.previous)
        std::cout << " from_path=0 reason=restored";
    std::cout << '\n';
    return true;
}

Millis Forwarder::recovery_wait(const Route& route, PathId id) const {
    if (!id)
        return Millis{250};
    const auto& path = paths_[table_.index(id)];
    const auto& choice = route.choice;
    double reserve_rtt = 0;
    // Never extend a game deadline, a striped or replicated send, or the
    // deadline of a path already showing trouble.
    if (route.policy.mode != Mode::game && id == choice.primary && choice.reserve && !choice.pool &&
        !choice.backup && !((suspect_ | overdue_) & bit(id)) && path.live && path.loss < 0.05 &&
        path.segment_loss < 0.05 && path.kernel_penalty_ms == 0)
        reserve_rtt = paths_[table_.index(choice.reserve)].rtt_ms;
    return feedback_deadline(path.rtt_ms, cfg_.protocol == Protocol::udp, reserve_rtt);
}

void Forwarder::follow_handoff(Route& route, PathId path) {
    // Only an authenticated, non-duplicate payload arriving after a quiet
    // interval may hint at a return route. An active direction keeps its
    // independent measurements. A peer cannot nominate an arbitrary path.
    if (!idle_ || active_since_tick_ || !path)
        return;
    const auto now = Clock::now();
    select(route, now);
    if (route.choice.reserve == path)
        recover(route, route.choice.primary, now, Trigger::peer);
}

bool Forwarder::recover(Route& route, PathId delayed, Time now, Trigger trigger) {
    if (!bit(delayed))
        return false;
    select(route, now);
    if (!route.choice.primary)
        return false;
    if (route.choice.primary != delayed)
        return true;
    if (!route.choice.reserve)
        return false;
    // One flow's missing receipts do not blacklist a whole server. Both
    // permission and quota checks run again when the new path is selected.
    route.selector.bypass(delayed, now, std::max(Millis{1000}, cfg_.interval * 5));
    select(route, now, trigger);
    if (!route.choice.primary || route.choice.primary == delayed)
        return false;
    // Do not let the just-demoted path become a quiet reserve until
    // a *new* probe confirms it or its normal health horizon expires.
    if (!(suspect_ & bit(delayed))) {
        usage_[table_.index(delayed)].verify_after = ping_;
        suspect_ |= bit(delayed);
    }
    if (trigger == Trigger::peer)
        ++peer_handoffs_;
    else
        ++early_switches_;
    return true;
}

Forwarder::SendResult Forwarder::try_send(Route& route, Kind kind, std::uint64_t serial,
                                          std::span<const Byte> data, PathId reply_on,
                                          bool repair) {
    const bool payload = kind == Kind::data || kind == Kind::datagram ||
                         kind == Kind::datagram_receipt || kind == Kind::fragment;
    const bool optimize = smart(route.policy.mode);
    const bool urgent = kind != Kind::fin && (!payload || route.demand == Demand::interactive);
    const auto priority = !optimize                                 ? Priority::normal
                          : urgent                                  ? Priority::interactive
                          : payload && route.demand == Demand::bulk ? Priority::bulk
                                                                    : Priority::normal;
    const auto size = wire_bytes(overhead + data.size());
    Mask attempted = 0;
    while (remote_) {
        // A quota transition can change a single path into a stripe (or back).
        // Re-evaluate the send plan on every retry and charge only actual copies.
        const bool split = route.choice.pool != 0;
        auto mask = route.choice.mask() & ~attempted;
        if (!split && !attempted && uses_feedback(route.policy.mode) && reply_on &&
            reply_on == route.choice.reserve)
            mask = bit(reply_on);
        if (!mask)
            break;
        if (split) {
            const auto preferred =
                (optimize && (mask & bit(reply_on))) ? reply_on : route.choice.primary;
            const auto id = ((payload && !repair) || !(bit(preferred) & mask))
                                ? route.selector.stripe(paths_, mask, size, optimize)
                                : preferred;
            if (!id)
                break;
            mask = bit(id);
        }
        if (notices_)
            notify_peer(Clock::now());
        // Preflight both copies before sending. An exhausted path can be
        // replaced while the other copy is still eligible for this frame.
        if (!std::has_single_bit(mask)) {
            Mask blocked = 0;
            for (Mask b = mask; b; b &= b - 1) {
                const auto id = static_cast<PathId>(std::countr_zero(b) + 1);
                const auto i = table_.index(id);
                if (!paths_[i].live || !room(i, size + links_[i]->extra()))
                    blocked |= bit(id);
            }
            if (blocked) {
                attempted |= blocked;
                select(route, Clock::now());
                continue;
            }
        }
        attempted |= mask;
        Frame frame{kind, local_, *remote_, route.id, serial, route.policy, {}};
        unsigned sent = 0;
        PathId actual{};
        bool retry = split;
        for (Mask b = mask; b; b &= b - 1) {
            const auto id = static_cast<PathId>(std::countr_zero(b) + 1);
            const auto i = table_.index(id);
            if (paths_[i].live && transmit(i, frame, data, repair, priority)) {
                ++sent;
                actual = id;
            } else if (!eligible(id))
                retry = true;
        }
        if (sent) {
            packets_ += sent;
            if (sent > 1)
                ++copies_;
            return {sent == 1 ? actual : PathId{}, true};
        }
        if (!retry)
            break;
        select(route, Clock::now());
    }
    ++failed_;
    return {};
}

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

bool Forwarder::report_peer(std::string_view name) const {
    Mask live = 0;
    for (const auto& path : paths_)
        if (eligible(path.id))
            live |= bit(path.id);
    const bool online = peer_v2() && keys_->sender() && live;
    std::cout << "network_peer peer=" << name << " live=" << live << " enabled=" << enabled_
              << " online=" << online << " duplicates=" << duplicates_ << " rejected=" << rejected_
              << " invalid=" << invalid_ << " retries=" << retries_;
    keys_->report(std::cout, "");
    return online;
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

std::unique_ptr<Tunnel> make_forwarder(Loop& io, const Config& c) {
    if (c.protocol == Protocol::udp)
        return make_udp_forwarder(io, c);
    return make_tcp_forwarder(io, c);
}
} // namespace flayer
