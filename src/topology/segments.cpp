#include "segments.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <ostream>

namespace flayer {
Segments::Segments(const Config& cfg, Tunnel* tunnel, Transmit send, Registered reg)
    : cfg_(cfg), tunnel_(tunnel), send_(std::move(send)), registered_(std::move(reg)) {
    read_key(cfg.measure_key, key_.bytes);
    reset();
}
void Segments::reset() {
    observations_ = {};
    for (const auto& c : cfg_.mesh->routes) {
        const auto it = std::ranges::find(c.nodes, cfg_.self);
        if (it == c.nodes.end())
            continue;
        auto& o = observations_[c.path.id - 1];
        o.pos = static_cast<Byte>(it - c.nodes.begin());
        o.circuit = &c;
        if (tunnel_)
            tunnel_->segment_quality(c.path.id, 0, 0);
    }
    next_ = {};
}
Segments::Field Segments::encode(double value, double unit) {
    const auto n = static_cast<unsigned>(std::clamp(std::round(value * unit), 0., 65535.));
    return {static_cast<Byte>(n >> 8), static_cast<Byte>(n)};
}
double Segments::decode(Field field, double unit) {
    return (field[0] * 256u + field[1]) / unit;
}
void Segments::authenticate(Packet& p) const {
    crypto_generichash(p.tag.data(), p.tag.size(), reinterpret_cast<const Byte*>(&p),
                       offsetof(Packet, tag), key_.bytes.data(), key_.bytes.size());
}
Endpoint Segments::endpoint(const Circuit& route, Byte pos, const Locations& locations) const {
    if (!pos && cfg_.mesh->roaming) {
        const auto& o = observations_[route.path.id - 1];
        if (Clock::now() < o.valid_until && registered_(route.path.id, o.client.address))
            return o.client;
        return {};
    }
    const auto& name = route.nodes.at(pos);
    auto address = cfg_.mesh->nodes.at(name).base;
    if (auto it = locations.find(name); it != locations.end())
        address = it->second;
    if (!pos && cfg_.mesh->sources.contains(route.path.id))
        address.address = cfg_.mesh->sources.at(route.path.id);
    return address;
}
Segments::Trail Segments::trail(const Observation& o, unsigned direction, Time now) const {
    const auto& s = o.sides[direction];
    Trail data{};
    if (!s.samples || now - s.last > cfg_.measure_interval * 4)
        return data;
    data = s.next;
    const auto elapsed = (now - s.last) / cfg_.measure_interval;
    for (auto& hop : data)
        if (hop.age) {
            const auto age = hop.age + elapsed;
            if (age > 12)
                hop = {};
            else
                hop.age = static_cast<Byte>(age);
        }
    const auto edge = direction ? o.pos - 1u : unsigned(o.pos);
    if (edge < data.size())
        data[edge] = {encode(s.latency, 10), encode(s.jitter, 10), encode(s.loss, 1000), 1};
    return data;
}
void Segments::publish(const Observation& o, Time now) const {
    if (!tunnel_)
        return;
    const auto hops = trail(o, o.pos ? 1 : 0, now);
    double loss = 0, jitter = 0;
    for (std::size_t i = 0; i + 1 < o.circuit->nodes.size(); ++i) {
        const auto& hop = hops[i];
        if (!hop.age)
            continue;
        loss = std::max(loss, decode(hop.loss, 1000));
        jitter = std::max(jitter, decode(hop.jitter, 10));
    }
    tunnel_->segment_quality(o.circuit->path.id, jitter, loss);
}
void Segments::tick(Time now, const Locations& locations) {
    if (now < next_)
        return;
    next_ = now + cfg_.measure_interval;
    for (auto& o : observations_) {
        if (!o.circuit)
            continue;
        for (unsigned side = 0; side < 2; ++side) {
            if ((side && o.pos == 0) || (!side && o.pos + 1u == o.circuit->nodes.size()))
                continue;
            auto& s = o.sides[side];
            // Peers subscribe independently. A neighbor still running the
            // preceding revision has not accepted a single probe on this one.
            if (s.samples && s.nonce != Epoch{})
                s.loss += 0.2 * (1. - s.loss);
            s.nonce = {};
            const auto dest = static_cast<Byte>(side ? o.pos - 1 : o.pos + 1);
            const auto target = endpoint(*o.circuit, dest, locations);
            // A roaming client initiates all first-hop measurements from
            // behind its NAT. Never send a probe to its wildcard address.
            if (!target.port || target.address.is_unspecified())
                continue;
            Packet p;
            p.network = cfg_.mesh->digest;
            p.nonce = random_epoch();
            p.protocol = static_cast<Byte>(cfg_.protocol);
            p.id = o.circuit->path.id;
            p.sender = o.pos;
            p.receiver = dest;
            authenticate(p);
            if (send_(p.id, target, {reinterpret_cast<const Byte*>(&p), sizeof(p)})) {
                s.sent = now;
                s.nonce = p.nonce;
            }
        }
        publish(o, now);
    }
}
bool Segments::receive(std::span<const Byte> data, const Endpoint& from,
                       const Locations& locations) {
    if (data.size() != sizeof(Packet))
        return false;
    Packet p;
    std::memcpy(&p, data.data(), sizeof(p));
    if (p.magic != Packet{}.magic || !bit(p.id) || p.reply > 1 ||
        p.protocol != static_cast<Byte>(cfg_.protocol) || p.network != cfg_.mesh->digest ||
        p.nonce == Epoch{})
        return false;
    auto& o = observations_[p.id - 1];
    const bool learn =
        cfg_.mesh->roaming && !p.sender && !p.reply && registered_(p.id, from.address);
    if (!o.circuit || p.receiver != o.pos || p.sender >= o.circuit->nodes.size() ||
        std::abs(int(p.sender) - int(p.receiver)) != 1 ||
        (!learn && endpoint(*o.circuit, p.sender, locations) != from))
        return false;
    const auto tag = p.tag;
    authenticate(p);
    if (sodium_memcmp(tag.data(), p.tag.data(), tag.size()))
        return false;
    // Untrusted datagrams cannot spend a local path's allowance.
    if (tunnel_ && !tunnel_->meter_control(p.id, 0, data.size()))
        return true;
    const auto now = Clock::now();
    if (!p.reply) {
        if (learn) {
            // Accept a different NAT port only after both the data-plane
            // registration and the authenticated control request match.
            o.client = from;
            o.valid_until = now + cfg_.measure_interval * 3;
        }
        p.reply = 1;
        p.trail = trail(o, p.sender < p.receiver ? 0 : 1, now);
        std::swap(p.sender, p.receiver);
        authenticate(p);
        send_(p.id, from, {reinterpret_cast<const Byte*>(&p), sizeof(p)});
        return true;
    }
    auto& s = o.sides[p.sender < o.pos ? 1 : 0];
    if (s.nonce != p.nonce || now - s.sent >= cfg_.measure_interval)
        return false;
    s.nonce = {};
    const double elapsed = std::chrono::duration<double, std::milli>(now - s.sent).count();
    if (s.samples) {
        s.jitter += .2 * (std::abs(s.latency - elapsed) - s.jitter);
        s.latency += .2 * (elapsed - s.latency);
    } else
        s.latency = elapsed;
    ++s.samples;
    s.last = now;
    s.loss *= .8;
    s.next = p.trail;
    publish(o, now);
    return true;
}
void Segments::report(std::ostream& out) const {
    const auto now = Clock::now();
    for (const auto& o : observations_) {
        if (!o.circuit)
            continue;
        const auto& names = o.circuit->nodes;
        const auto forward = trail(o, 0, now), reverse = trail(o, 1, now);
        for (std::size_t i = 0; i + 1 < names.size(); ++i) {
            const auto& hop = i < o.pos ? reverse[i] : forward[i];
            out << "segment id=" << +o.circuit->path.id << " hop=" << i + 1 << " from=" << names[i]
                << " to=" << names[i + 1] << " known=" << bool(hop.age)
                << " rtt_ms=" << decode(hop.latency, 10) << " jitter_ms=" << decode(hop.jitter, 10)
                << " loss=" << decode(hop.loss, 1000) << '\n';
        }
    }
}
} // namespace flayer
