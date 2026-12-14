#include "forward.hpp"

#include <iostream>

namespace flayer {
Forwarder::Forwarder(Loop& io, const Config& cfg)
    : io_(io), cfg_(cfg), codec_(cfg.key, cfg.protocol, cfg.role), timer_(io) {
    for (const auto& l : cfg_.links) {
        const auto i = paths_.size();
        paths_.push_back(l.path);
        health_.emplace_back(cfg.interval);
        links_.push_back(connect_link(
            io, cfg, l, {[this, i](auto b) { return incoming(i, b); }, [this, i] { down(i); }}));
    }
    timer_.expires_after(Millis{1});
    timer_.async_wait([this](Error ec) {
        if (!ec)
            heartbeat();
    });
}

void Forwarder::down(std::size_t i) {
    auto& path = paths_[i];
    if (path.live)
        std::cout << "path-down id=" << +path.id << '\n';
    health_[i].down(path);
}

std::size_t Forwarder::wire_bytes(std::size_t size) const {
    return size + (cfg_.protocol == Protocol::tcp ? 2u : 0u);
}

// The cap is local to this process and covers encrypted records, including
// probes and the stream length prefix. It is not an estimate of provider billing.
bool Forwarder::room(std::size_t i, std::size_t size) {
    auto& usage = usage_[i];
    if (usage.exhausted)
        return false;
    const auto limit = cfg_.links[i].tx_limit;
    if (!limit || size <= *limit - usage.tx)
        return true;
    usage.exhausted = true;
    down(i);
    std::cout << "budget-exhausted id=" << +paths_[i].id << " tx_bytes=" << usage.tx
              << " limit=" << *limit << '\n';
    return false;
}

bool Forwarder::transmit(std::size_t i, const Frame& frame) {
    const auto size = wire_bytes(overhead + frame.body.size());
    if (!room(i, size) || !links_[i]->send(codec_.seal(paths_[i].id, frame)))
        return false;
    usage_[i].tx += size;
    return true;
}

void Forwarder::heartbeat() {
    const auto now = Clock::now();
    ++ping_;
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        if (!room(i, wire_bytes(overhead)))
            continue;
        links_[i]->maintain(now);
        auto& path = paths_[i];
        const bool was_live = path.live;
        health_[i].probe(path, now, ping_);
        if (was_live && !path.live)
            std::cout << "path-down id=" << +path.id << '\n';
        transmit(i, Frame{Kind::ping, local_, {}, 0, ping_, {}, {}});
    }
    tick(now);
    timer_.expires_after(cfg_.interval);
    timer_.async_wait([this](Error ec) {
        if (!ec)
            heartbeat();
    });
}

bool Forwarder::incoming(std::size_t i, std::span<const Byte> packet) {
    auto& path = paths_[i];
    usage_[i].rx += wire_bytes(packet.size());
    auto f = codec_.open(path.id, packet);
    if (!f || (f->kind != Kind::ping && f->destination != local_) ||
        (remote_ && *remote_ != f->source)) {
        ++invalid_;
        return false;
    }
    if (f->kind == Kind::ping) {
        transmit(i, Frame{Kind::pong, local_, f->source, 0, f->serial, {}, {}});
        return true;
    }
    if (f->kind == Kind::pong) {
        if (usage_[i].exhausted)
            return true;
        const bool live = path.live;
        if (health_[i].reply(path, Clock::now(), f->serial)) {
            remote_ = f->source;
            if (!live)
                std::cout << "path-up id=" << +path.id << " rtt_ms=" << path.rtt_ms << '\n';
        }
        return true;
    }
    // A process restart changes the epoch. Old application frames must never
    // create a new target connection after either endpoint has restarted.
    if (!remote_ || (f->policy.allowed & ~cfg_.mask())) {
        ++rejected_;
        return true;
    }
    receive(std::move(*f));
    return true;
}

bool Forwarder::select(Route& flow, Time now) {
    const Choice next = flow.selector.select(paths_, flow.policy, now);
    if (next == flow.choice)
        return false;
    flow.choice = next;
    std::cout << "route flow=" << flow.id << " primary=" << +next.primary
              << " secondary=" << +next.backup << '\n';
    return true;
}

void Forwarder::send(Route& route, Kind kind, std::uint64_t serial, const Bytes& data) {
    // Preflight all copies. Each failed check removes a path from consideration
    // so the datagram crossing a budget boundary can still use another route.
    auto mask = route.choice.mask();
    for (;;) {
        bool reselect = false;
        for (std::size_t i = 0; i < paths_.size(); ++i) {
            if ((bit(paths_[i].id) & mask) &&
                (!paths_[i].live || !room(i, wire_bytes(overhead + data.size()))))
                reselect = true;
        }
        if (!reselect)
            break;
        select(route, Clock::now());
        mask = route.choice.mask();
    }
    if (!remote_ || !mask) {
        ++failed_;
        return;
    }
    Frame f{kind, local_, *remote_, route.id, serial, route.policy, data};
    unsigned sent = 0;
    for (std::size_t i = 0; i < paths_.size(); ++i) {
        if ((bit(paths_[i].id) & mask) && paths_[i].live && transmit(i, f))
            ++sent;
    }
    if (!sent)
        ++failed_;
    packets_ += sent;
    if (sent > 1)
        ++copies_;
}

void Forwarder::report() const {
    for (std::size_t i = 0; i < paths_.size(); ++i)
        std::cout << "traffic id=" << +paths_[i].id << " tx_bytes=" << usage_[i].tx
                  << " rx_bytes=" << usage_[i].rx << " exhausted=" << usage_[i].exhausted << '\n';
    std::cout << "summary opened=" << opened_ << " delivered=" << delivered_
              << " duplicates=" << duplicates_ << " packets=" << packets_
              << " duplicated=" << copies_ << " retries=" << retries_ << " unsent=" << failed_
              << " rejected=" << rejected_ << " invalid=" << invalid_ << '\n';
}

std::unique_ptr<Service> make_forwarder(Loop& io, const Config& c) {
    if (c.protocol == Protocol::udp)
        return make_udp_forwarder(io, c);
    return make_tcp_forwarder(io, c);
}
} // namespace flayer
