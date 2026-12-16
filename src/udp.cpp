#include "forward.hpp"
#include "listeners.hpp"
#include "udp_backend.hpp"

#include <algorithm>
#include <deque>
#include <iostream>
#include <map>

namespace flayer {
namespace {
using namespace std::chrono_literals;
constexpr std::size_t capacity = 512;
// Bound both sides of an asymmetric initial handshake.
constexpr std::size_t startup_limit = 64;
constexpr Millis startup_wait{1000};
using Buffer = std::array<Byte, udp_payload + 1>;

// Keep a small sliding cache only for opt-in flows. Each receipt
// describes just this flow's saved datagrams.
struct Saved {
    std::uint64_t serial;
    PathId path;
    Time sent;
    Time due;
    Bytes body;
    bool measurable, striped;
    Time missing{};
};

struct Recovery {
    explicit Recovery(Loop& io) : timer(io) {}
    asio::steady_timer timer;
    Time armed{}, reply_at{}, last_feedback{};
    PathId reply_on{};
    std::uint64_t high{}, recent{}, sent{}, confirmed{};
    unsigned batch{};
    std::deque<Saved> pending;
};
constexpr std::size_t flow_cache = 256, total_cache = 8192;
constexpr auto receipt_delay = 35ms;

struct DatagramFlow {
    explicit DatagramFlow(Loop& io) : upstream(io) {}
    Route route;
    Time last = Clock::now();
    Udp::endpoint client;
    Udp::socket upstream;
    UdpBinding backend;
    std::unique_ptr<Recovery> recovery;
};

// Entry flows share the listener's buffer. Each exit flow needs a buffer
// that stays alive until its independent application read completes.
struct TargetFlow final : DatagramFlow {
    using DatagramFlow::DatagramFlow;
    alignas(64) Buffer input;
};

class UdpForwarder final : public Forwarder {
    using Ptr = std::shared_ptr<DatagramFlow>;
    struct Early {
        Time deadline;
        Frame frame;
        PathId path;
        UdpBinding backend;
    };

public:
    UdpForwarder(Loop& io, const Config& c)
        : Forwarder(io, c), backends_(io, [this] { withdraw(); }) {
        remap(c);
    }

private:
    void report_flows() const override {
        backends_.report();
        for (const auto& [id, f] : flows_) {
            report_route(f->route, f->client.address());
            std::cout << '\n';
        }
    }

    void withdraw() {
        rejected_ +=
            std::erase_if(early_, [](const Early& item) { return item.backend.expired(); });
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto f = (it++)->second;
            if (f->backend.expired())
                close(*f);
        }
    }
    void forget_peer() override {
        waiting_.clear();
        while (!flows_.empty()) {
            auto f = flows_.begin()->second;
            close(*f);
        }
        window_ = {};
    }

    void remap(const Config& next) override {
        if (entry())
            replace_listeners(
                listeners_, cfg_, next,
                [this](const auto& address) {
                    return std::make_shared<UdpListener>(io_, address, udp_payload);
                },
                [this](ServiceId id) {
                    return [this, id](const Udp::endpoint& client, std::span<const Byte> bytes) {
                        read_client(id, client, bytes);
                    };
                });
        else
            backends_.configure(next.udp_pools);
        // drain_waiting rechecks live flows, authorization, quota and the
        // original deadline. Changing a rate must not discard other services.
        if (cfg_.quotas != next.quotas) {
            rejected_ += waiting_.size();
            waiting_.clear();
            clear_early();
        }
        auto retained = [&](ServiceId id, const UdpBinding& binding) {
            return next.services.contains(id) &&
                   backends_.keep(id, binding, next.services.at(id) == cfg_.services.at(id));
        };
        rejected_ += std::erase_if(early_, [&](const Early& item) {
            return !retained(item.frame.policy.service, item.backend);
        });
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto f = (it++)->second;
            const auto& policy = f->route.policy;
            if (!retained(policy.service, f->backend) ||
                (entry() && next.policy_for(f->client.address(), policy.service) != policy))
                close(*f);
        }
    }

    bool has_flows() const override { return !flows_.empty() || !early_.empty(); }
    bool can_idle() const override {
        return early_.empty() && waiting_.empty() && !cached_ &&
               std::ranges::all_of(flows_, [](const auto& item) {
                   const auto& f = *item.second;
                   return uses_feedback(f.route.policy.mode) && f.route.choice.primary &&
                          (!f.recovery || !f.recovery->batch);
               });
    }

    void read_client(ServiceId id, const Udp::endpoint& client, std::span<const Byte> bytes) {
        const auto policy = cfg_.policy_for(client.address(), id);
        if (bytes.size() > udp_payload || !policy || !allowed(*policy)) {
            ++rejected_;
            return;
        }
        const auto key = std::make_pair(id, client);
        auto it = clients_.find(key);
        if (it == clients_.end() && flows_.size() >= capacity) {
            ++rejected_;
            return;
        }
        // A rejected first datagram must not occupy a shared mapping slot.
        const auto now = Clock::now();
        if (!rates_.empty() && rates_.admit(id, client.address(), bytes.size(), now).ready > now)
            return;
        if (it == clients_.end()) {
            auto f = std::make_shared<DatagramFlow>(io_);
            f->client = client;
            f->route = {opened(id), *policy};
            it = clients_.emplace(key, f).first;
            flows_.emplace(f->route.id, f);
        }
        forward(*it->second, bytes, now);
    }

    void forward(DatagramFlow& f, std::span<const Byte> bytes, Time now) {
        f.last = now;
        f.route.observe(bytes.size(), f.last);
        select(f.route, f.last);
        sent(f.route.policy.service, bytes.size());
        if (entry() && !paired()) {
            // A budget stop must not turn into a delayed datagram when an
            // operator tops up a previously exhausted tunnel.
            if (!has_budget(f.route.policy)) {
                ++rejected_;
                return;
            }
            if (waiting_.size() < startup_limit)
                waiting_.push_back(
                    {f.last + startup_wait, f.route.id, Bytes(bytes.begin(), bytes.end())});
            else
                ++rejected_;
            return;
        }
        if (!waiting_.empty())
            drain_waiting(f.last);
        emit(f, bytes);
    }

    void drain_waiting(Time now) {
        std::erase_if(waiting_, [&](const Waiting& item) {
            const auto it = flows_.find(item.flow);
            if (now >= item.deadline || it == flows_.end() || !allowed(it->second->route.policy) ||
                !has_budget(it->second->route.policy)) {
                ++rejected_;
                return true;
            }
            auto& route = it->second->route;
            if (!paired())
                return false;
            select(route, now);
            if (!route.choice.primary)
                return false;
            emit(*it->second, item.bytes);
            return true;
        });
    }
    void read_target(const std::shared_ptr<TargetFlow>& f) {
        f->upstream.async_receive(asio::buffer(f->input), [this, f](Error ec, std::size_t n) {
            if (!f->upstream.is_open())
                return;
            if (f->backend.expired())
                return close(*f);
            if (!ec && n <= udp_payload) {
                const auto now = Clock::now();
                if (rates_.empty() ||
                    rates_.admit(f->route.policy.service, {}, n, now).ready <= now)
                    forward(*f, std::span(f->input).first(n), now);
            } else
                ++rejected_;
            if (ec != asio::error::operation_aborted)
                read_target(f);
        });
    }

    Ptr target(const Frame& message, const UdpBinding* expected) {
        const auto dest = cfg_.services.find(message.policy.service);
        if (dest == cfg_.services.end() || flows_.size() >= capacity)
            return {};
        auto binding = backends_.select(message.policy.service);
        if (!binding || (expected && *binding != *expected))
            return {};
        auto f = std::make_shared<TargetFlow>(io_);
        f->route = {message.flow, message.policy};
        f->backend = std::move(*binding);
        const auto address = udp_endpoint(f->backend.destination(dest->second));
        Error ec;
        f->upstream.open(address.protocol(), ec);
        if (!ec && cfg_.target_source)
            f->upstream.bind(Udp::endpoint(*cfg_.target_source, 0), ec);
        if (!ec)
            f->upstream.connect(address, ec);
        if (!ec)
            f->upstream.non_blocking(true, ec);
        if (ec)
            return {};
        opened(message.policy.service);
        flows_.emplace(message.flow, f);
        f->backend.opened();
        read_target(f);
        return f;
    }

    Recovery& history(DatagramFlow& f) {
        if (!f.recovery)
            f.recovery = std::make_unique<Recovery>(io_);
        return *f.recovery;
    }

    void pop(Recovery& h) {
        h.pending.pop_front();
        --cached_;
    }

    static void encode(std::span<Byte> out, std::uint64_t n) {
        for (unsigned i = 0; i < 8; ++i)
            out[i] = static_cast<Byte>(n >> (i * 8));
    }
    static std::uint64_t decode(std::span<const Byte> in) {
        std::uint64_t value = 0;
        for (unsigned i = 0; i < 8; ++i)
            value |= std::uint64_t{in[i]} << (i * 8);
        return value;
    }

    static void answered(Recovery& h, Time now) {
        h.batch = 0;
        h.last_feedback = now;
        h.reply_at = {};
    }

    void emit(DatagramFlow& f, std::span<const Byte> bytes) {
        const bool economy = uses_feedback(f.route.policy.mode);
        if (serial_ == max_datagram_index) {
            // A fresh endpoint epoch is required before reusing a serial.
            ++rejected_;
            return;
        }
        auto serial = ++serial_;
        if (economy) {
            auto& h = history(f);
            serial = datagram_serial(serial, static_cast<std::uint16_t>(h.sent + 1));
            h.sent = serial;
        }
        PathId leg{};
        // Include the receipt in a return datagram when possible. Retain
        // the original application MTU and never reattach stale feedback
        // when replaying a cached datagram.
        if (f.recovery && f.recovery->batch && bytes.size() + receipt_prefix <= udp_payload &&
            f.recovery->reply_on == f.route.choice.primary) {
            auto& h = *f.recovery;
            std::array<Byte, udp_payload> packet;
            encode(packet, h.high);
            encode(std::span(packet).subspan(8), h.recent);
            std::ranges::copy(bytes, packet.begin() + receipt_prefix);
            leg = send(f.route, Kind::datagram_receipt, serial,
                       std::span(packet).first(receipt_prefix + bytes.size()));
            answered(h, Clock::now());
        } else
            leg = send(f.route, Kind::datagram, serial, bytes);
        const auto path = leg ? leg : f.route.choice.primary;
        if (!economy || !path || !has_budget(f.route.policy))
            return;
        auto& h = *f.recovery;
        if (h.pending.size() == flow_cache) {
            pop(h);
            ++cache_evictions_;
        }
        if (cached_ == total_cache) {
            ++cache_evictions_;
            return;
        }
        const auto now = Clock::now();
        h.pending.push_back({serial, path, now,
                             now + std::min(1000ms, recovery_wait(f.route, path)),
                             Bytes(bytes.begin(), bytes.end()), leg && f.route.measure(now),
                             f.route.choice.pool != 0});
        ++cached_;
        arm(f, h);
    }

    void arm(DatagramFlow& f, Recovery& h) {
        auto due = h.reply_at;
        if (!h.pending.empty() && (due == Time{} || h.pending.front().due < due))
            due = h.pending.front().due;
        if (due == Time{} || (h.armed != Time{} && h.armed <= due))
            return;
        h.armed = due;
        h.timer.expires_at(due);
        h.timer.async_wait([this, id = f.route.id, due](Error ec) {
            if (ec)
                return;
            const auto item = flows_.find(id);
            if (item == flows_.end() || !item->second->recovery ||
                item->second->recovery->armed != due)
                return;
            expire(*item->second, Clock::now());
        });
    }

    void feedback(DatagramFlow& f, Recovery& h, Time now) {
        std::array<Byte, 8> bits{};
        encode(bits, h.recent);
        select(f.route, now);
        send(f.route, Kind::receipt, h.high, bits, h.reply_on);
        answered(h, now);
    }

    void expire(DatagramFlow& f, Time now) {
        if (f.backend.expired())
            return close(f);
        auto& h = *f.recovery;
        h.armed = {};
        if (!allowed(f.route.policy) || !has_budget(f.route.policy)) {
            cached_ -= h.pending.size();
            f.recovery.reset();
            return;
        }
        if (h.reply_at != Time{} && h.reply_at <= now)
            feedback(f, h, now);
        // A partial bitmap shows a particular gap, not a silent leg.
        // Never replay all subsequent data because a stripe was reordered.
        while (!h.pending.empty() && h.pending.front().due <= now &&
               h.pending.front().missing != Time{}) {
            const auto& p = h.pending.front();
            if (now - p.sent < 1s && has_budget(f.route.policy)) {
                select(f.route, now);
                repair(f.route, Kind::datagram, p.serial, p.body);
            }
            pop(h);
        }
        if (!h.pending.empty() && h.pending.front().due <= now) {
            const auto path = h.pending.front().path;
            const bool changed = recover(f.route, path, now);
            // A strict standby is not eligible until regular paths fail.
            // Retain the short history while probes decide, without
            // sending anything on a forbidden or out-of-quota leg.
            auto& head = h.pending.front();
            if (!changed && (f.route.policy.allowed & ~bit(path)) && now - head.sent < 1s) {
                head.due = std::min(head.sent + 1s, now + std::min(cfg_.interval, 250ms));
                return arm(f, h);
            }
            // With one permitted path, the next datagram may never come.
            // Retry a silent tail once on that path, only when due.
            const bool single =
                !changed && f.route.choice.primary == path && f.route.policy.allowed == bit(path);
            // One bounded replay on silence. Later traffic goes straight
            // to the new path and does not join this batch.
            while (!h.pending.empty() && h.pending.front().path == path) {
                const auto& p = h.pending.front();
                if ((changed || (single && p.due <= now)) && now - p.sent < 1s &&
                    has_budget(f.route.policy))
                    repair(f.route, changed ? Kind::handoff : Kind::datagram, p.serial, p.body);
                else if (p.due > now)
                    break;
                pop(h);
            }
        }
        arm(f, h);
    }

    void record(DatagramFlow& f, std::uint64_t serial, PathId path) {
        auto& h = history(f);
        const auto now = Clock::now();
        const bool missing = h.high && serial > h.high && datagram_distance(serial, h.high) > 1;
        if (serial > h.high) {
            const auto advance = datagram_distance(serial, h.high);
            h.recent = (!advance || advance >= 64 ? 0 : h.recent << advance) | 1;
            h.high = serial;
            h.reply_on = path;
        } else if (datagram_distance(h.high, serial) < 64)
            h.recent |= std::uint64_t{1} << datagram_distance(h.high, serial);
        else
            return;
        if (!h.batch++)
            h.reply_at = now + receipt_delay;
        // A sparse or interactive stream gets a timely receipt. At high
        // packet rates one authenticated bitmap covers a whole batch.
        if (h.batch >= 32 || (missing && now - h.last_feedback >= 8ms))
            feedback(f, h, now);
        arm(f, h);
    }

    void receipt(const Frame& message, std::uint64_t high, std::span<const Byte> bits,
                 PathId path) {
        auto it = flows_.find(message.flow);
        if (it == flows_.end() || it->second->route.policy != message.policy ||
            !it->second->recovery || it->second->backend.expired())
            return;
        auto& f = *it->second;
        auto& h = *f.recovery;
        // A later copy of a bitmap can fill a hole at the same high-water mark.
        if (high < h.confirmed || high > h.sent || !(bits[0] & 1))
            return;
        h.confirmed = high;
        const auto now = Clock::now();
        auto keep = h.pending.begin();
        auto current = keep;
        for (; current != h.pending.end() && current->serial <= high; ++current) {
            auto& p = *current;
            const auto age = datagram_distance(high, p.serial);
            if (age >= 64)
                continue; // An old record is outside the authenticated bitmap.
            if (high == p.serial && path == p.path)
                received_feedback(f.route, path);
            if (bits[age / 8] & (1u << (age % 8))) {
                if (p.measurable)
                    credited(p.path, p.body.size(), p.sent, now);
                continue;
            }
            // A faster stripe can report an apparent gap every few packets.
            // Keep just the unresolved records until a later bitmap or timeout.
            if (p.striped && now < p.due) {
                if (p.missing == Time{})
                    p.missing = now;
                if (now - p.missing < 12ms) {
                    if (keep != current)
                        *keep = std::move(p);
                    ++keep;
                    continue;
                }
            }
            if (now - p.sent < 1s && allowed(f.route.policy) && has_budget(f.route.policy)) {
                select(f.route, now);
                repair(f.route, Kind::datagram, p.serial, p.body);
            }
        }
        cached_ -= static_cast<std::size_t>(current - keep);
        h.pending.erase(keep, current);
        arm(f, h);
    }

    void clear_early() override {
        rejected_ += early_.size();
        early_.clear();
    }

    void expire_early(Time now) {
        rejected_ += std::erase_if(early_, [&](const Early& item) {
            return now >= item.deadline || item.backend.expired() || !has_budget(item.frame.policy);
        });
    }

    void path_ready(const Epoch& peer) override {
        // Adopt only the confirmed instance's history, including datagrams
        // already dropped while waiting for this first return path.
        if (!unconfirmed_.empty()) {
            if (const auto it = unconfirmed_.find(peer); it != unconfirmed_.end())
                window_ = it->second;
            unconfirmed_.clear();
            rejected_ +=
                std::erase_if(early_, [&](const Early& item) { return item.frame.source != peer; });
        }
        expire_early(Clock::now());
        std::vector<Early> pending;
        pending.swap(early_);
        for (auto& item : pending) {
            if (!any_live(item.frame.policy.allowed))
                early_.push_back(std::move(item));
            else
                deliver(item.frame, item.path, &item.backend);
        }
    }

    void hold(Frame&& message, PathId path) {
        const auto id = message.policy.service;
        if (early_.size() >= startup_limit || !cfg_.services.contains(id) ||
            !has_budget(message.policy)) {
            ++rejected_;
            return;
        }
        // Existing flows stay on their healthy backup even if the first
        // candidate has recovered while the return path was down.
        const auto it = flows_.find(message.flow);
        auto binding = it != flows_.end() && !it->second->backend.expired()
                           ? std::optional{it->second->backend}
                           : backends_.select(id);
        if (!binding) {
            ++rejected_;
            return;
        }
        early_.push_back(
            {Clock::now() + startup_wait, std::move(message), path, std::move(*binding)});
    }

    void receive(Frame message, PathId path) override {
        if (message.kind == Kind::receipt)
            return receipt(message, message.serial, message.body, path);
        // A copy or repair must not revive a rejected datagram after a
        // reload. Keep unconfirmed senders separate until a pong pairs us.
        if (!paired() && unconfirmed_.size() >= startup_limit &&
            !unconfirmed_.contains(message.source)) {
            ++rejected_;
            return;
        }
        auto& window = paired() ? window_ : unconfirmed_[message.source];
        const auto index =
            uses_feedback(message.policy.mode) ? datagram_index(message.serial) : message.serial;
        if (!window.admit(index)) {
            ++duplicates_;
            return;
        }
        if (!entry() &&
            (!paired() || (cfg_.ip_pool && !eligible(path) && !any_live(message.policy.allowed))))
            return hold(std::move(message), path);
        deliver(message, path, nullptr);
    }

    void deliver(const Frame& message, PathId path, const UdpBinding* expected) {
        auto it = flows_.find(message.flow);
        Ptr f = it != flows_.end() ? it->second : nullptr;
        if (f && f->route.policy != message.policy) {
            ++rejected_;
            return;
        }
        // The replay window above survives withdrawal. A later copy or a
        // repair can never reissue an admitted datagram to a different target.
        if (f && f->backend.expired()) {
            close(*f);
            f.reset();
        }
        if (!f && !entry())
            f = target(message, expected);
        if (!f || (expected && f->backend != *expected)) {
            ++rejected_;
            return;
        }
        if (message.kind == Kind::handoff)
            follow_handoff(f->route, path);
        f->last = Clock::now();
        std::span<const Byte> body = message.body;
        if (message.kind == Kind::datagram_receipt) {
            receipt(message, decode(body), body.subspan(8, 8), path);
            body = body.subspan(receipt_prefix);
        }
        bool success;
        if (entry()) {
            success = listeners_.at(f->route.policy.service)->send(f->client, body);
        } else {
            Error ec;
            success =
                f->upstream.send(asio::buffer(body.data(), body.size()), 0, ec) == body.size() &&
                !ec;
        }
        if (success) {
            delivered(f->route.policy.service, body.size());
            if (uses_feedback(message.policy.mode))
                record(*f, message.serial, path);
        } else
            ++rejected_;
    }

    void close(DatagramFlow& f) {
        if (f.recovery) {
            cached_ -= f.recovery->pending.size();
            f.recovery.reset();
        }
        closed(f.route.policy.service);
        f.backend.closed();
        if (f.upstream.is_open()) {
            Error ec;
            f.upstream.close(ec);
        } else
            clients_.erase({f.route.policy.service, f.client});
        flows_.erase(f.route.id);
    }

    void tick(Time now) override {
        if (!early_.empty())
            expire_early(now);
        if (!waiting_.empty())
            drain_waiting(now);
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto f = (it++)->second;
            if (!f->backend.expired() && allowed(f->route.policy) && now - f->last < 60s)
                select(f->route, now);
            else
                close(*f);
        }
    }

    struct Waiting {
        Time deadline;
        std::uint64_t flow;
        Bytes bytes;
    };
    std::vector<Waiting> waiting_;
    std::vector<Early> early_;
    std::map<Epoch, ReplayWindow> unconfirmed_;
    ReplayWindow window_;
    std::uint64_t serial_ = 0;
    std::size_t cached_ = 0;
    std::map<std::uint64_t, Ptr> flows_;
    std::map<std::pair<ServiceId, Udp::endpoint>, Ptr> clients_;
    std::map<ServiceId, std::shared_ptr<UdpListener>> listeners_;
    UdpBackends backends_;
};
} // namespace

std::unique_ptr<Tunnel> make_udp_forwarder(Loop& io, const Config& c) {
    return std::make_unique<UdpForwarder>(io, c);
}
} // namespace flayer
