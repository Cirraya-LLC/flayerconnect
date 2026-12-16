#include "backend.hpp"
#include "forward.hpp"
#include "kernel.hpp"
#include "listeners.hpp"

#include <asio/post.hpp>
#include <asio/write.hpp>

#include <algorithm>
#include <bit>
#include <deque>
#include <iostream>
#include <map>
#include <netinet/tcp.h>

namespace flayer {
namespace {
using namespace std::chrono_literals;
constexpr std::size_t window = 16;
constexpr std::size_t capacity = 128;
constexpr auto stall_limit = 30s;

struct Segment {
    Kind kind;
    std::uint64_t serial;
    Bytes data;
    Time deadline{};
    PathId path{};
    bool requested{};
    Time sent_at{};
};

struct Stream {
    Stream(Tcp::socket s, Route r) : socket(std::move(s)), route(std::move(r)) {}
    Tcp::socket socket;
    BackendConnection backend;
    Address source;
    Route route;
    bool connected = false, closed = false, reading = false, writing = false;
    bool sent_fin = false, received_fin = false;
    alignas(64) std::array<Byte, tcp_chunk> input;
    std::span<const Byte> held; // Remaining bytes of the last socket read.
    std::uint64_t tx = 0, rx = 0;
    std::deque<Segment> pending;
    std::map<std::uint64_t, Segment> waiting;
    Time progress = Clock::now(), last_path = progress, retry{};
    Millis backoff{500};
    std::unique_ptr<asio::steady_timer> recovery, reorder;
    Time armed{};
    PathId reply_on{};
    std::uint64_t requested{};
    Time sample_at{};
    std::optional<double> client_rtt;
    std::uint64_t retransmissions = 0;
    std::uint64_t kernel_events = 0;
};

// Only the socket accepted from the user measures the access network.
// Path probes measure a different leg and must not be substituted here.
void sample_client(Stream& f, unsigned threshold, Time now) {
    if (now < f.sample_at)
        return;
    f.sample_at = now + 1s;
    const auto before = f.retransmissions;
#if defined(__linux__)
    if (const auto sample = Kernel::sample(f.socket.native_handle()); sample && sample->events) {
        f.client_rtt = sample->rtt_ms;
        f.retransmissions = sample->retransmits;
        f.kernel_events = sample->events;
        f.sample_at = now + 250ms;
    } else {
        tcp_info info{};
        socklen_t len = sizeof(info);
        if (getsockopt(f.socket.native_handle(), IPPROTO_TCP, TCP_INFO, &info, &len) != 0)
            return;
        f.client_rtt = info.tcpi_rtt / 1000.0;
        f.retransmissions = info.tcpi_total_retrans;
    }
#elif defined(__APPLE__)
    tcp_connection_info info{};
    socklen_t len = sizeof(info);
    if (getsockopt(f.socket.native_handle(), IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &len) != 0)
        return;
    f.client_rtt = info.tcpi_srtt;
    f.retransmissions = info.tcpi_txretransmitpackets;
#endif
    if (threshold && f.route.policy.mode == Mode::adaptive &&
        (f.client_rtt.value_or(0.0) >= threshold || f.retransmissions > before))
        f.route.selector.protect(now + 2s);
}

// An application socket survives changes to any of the underlying TCP paths.
// Each direction has its own sequence space. ACKs are cumulative and advance
// only after the target socket accepted the entire segment.
class TcpForwarder final : public Forwarder {
    using Ptr = std::shared_ptr<Stream>;
    struct Closed {
        Route route;
        std::uint64_t rx;
        Time until;
    };

public:
    TcpForwarder(Loop& io, const Config& c) : Forwarder(io, c) { remap(c); }

private:
    void report_flows() const override {
        for (const auto& [service, pool] : backends_)
            pool.report(service);
        for (const auto& [id, f] : flows_) {
            report_route(f->route, f->source);
            if (entry() && f->client_rtt)
                std::cout << " client_rtt_ms=" << f->client_rtt.value()
                          << " client_retransmits=" << f->retransmissions;
            if (f->kernel_events)
                std::cout << " client_kernel_events=" << f->kernel_events;
            std::cout << '\n';
        }
    }
    void forget_peer() override {
        while (!flows_.empty()) {
            auto f = flows_.begin()->second;
            close(f, false);
        }
        closed_.clear();
        opened_ids_ = {};
    }

    void remap(const Config& next) override {
        if (entry()) {
            replace_listeners(
                listeners_, cfg_, next,
                [this](const auto& address) { return std::make_shared<TcpListener>(io_, address); },
                [this](ServiceId id) {
                    return [this, id](Tcp::socket client, const Address& source) {
                        accept(id, std::move(client), source);
                    };
                });
        } else {
            std::map<ServiceId, BackendPool> pools;
            for (const auto& [id, primary] : next.services) {
                const auto old = backends_.find(id);
                pools.try_emplace(id, old == backends_.end() ? nullptr : &old->second, primary,
                                  next.backups_for(id), next.connect_timeout, next.backend_cooldown,
                                  next.target_source);
            }
            backends_.swap(pools);
        }
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto f = (it++)->second;
            const auto& policy = f->route.policy;
            if (!next.services.contains(policy.service) ||
                (!entry() && f->backend.stale(backends_.at(policy.service))) ||
                (entry() && (next.services.at(policy.service) != cfg_.services.at(policy.service) ||
                             next.policy_for(f->source, policy.service) != policy)))
                abort(f);
        }
        // Re-evaluate queued data immediately after a rate change.
        if (!paced_.empty())
            pace_due_ = {};
    }

    bool has_flows() const override { return !flows_.empty(); }
    bool can_idle() const override {
        return std::ranges::all_of(flows_, [](const auto& item) {
            const auto& f = *item.second;
            return uses_feedback(f.route.policy.mode) && f.route.choice.primary && f.connected &&
                   f.pending.empty() && !f.writing && f.waiting.empty();
        });
    }

    void accept(ServiceId id, Tcp::socket socket, const Address& source) {
        const auto policy = cfg_.policy_for(source, id);
        if (!policy || !allowed(*policy) || flows_.size() >= capacity) {
            ++rejected_;
            return;
        }
        auto f = std::make_shared<Stream>(std::move(socket), Route{opened(id), *policy});
        f->source = source;
        sample_client(*f, cfg_.client_rtt_ms, Clock::now());
        flows_.emplace(f->route.id, f);
        enqueue(f, Kind::open, {});
    }

    void start_target(const Frame& message, PathId path) {
        if (!opened_ids_.admit(message.flow)) {
            ++duplicates_;
            return;
        }
        Route route{message.flow, message.policy};
        const auto pool = backends_.find(message.policy.service);
        if (pool == backends_.end() || flows_.size() >= capacity || !allowed(message.policy)) {
            ++rejected_;
            select(route, Clock::now());
            send(route, Kind::reset, 0);
            return;
        }
        auto f = std::make_shared<Stream>(Tcp::socket(io_), std::move(route));
        opened(message.policy.service);
        f->reply_on = path;
        flows_.emplace(message.flow, f);
        f->backend.start(f->socket, pool->second, [this, f](Error ec) {
            if (ec || !allowed(f->route.policy))
                return abort(f);
            f->connected = true;
            f->rx = 1; // OPEN
            acknowledge(f);
            read(f);
            drain(f);
        });
    }

    void read(const Ptr& f) {
        if (f->closed || !f->connected || f->sent_fin || f->reading || f->pending.size() >= window)
            return;
        f->reading = true;
        if (!f->held.empty())
            return pace(f);
        auto chunk = cfg_.outer() == Protocol::udp ? udp_payload : tcp_chunk;
        if (!rates_.empty())
            chunk = rates_.chunk(f->route.policy.service, chunk);
        f->socket.async_read_some(asio::buffer(f->input, chunk),
                                  [this, f](Error ec, std::size_t n) {
                                      if (f->closed)
                                          return;
                                      if (ec == asio::error::eof) {
                                          f->reading = false;
                                          f->sent_fin = true;
                                          enqueue(f, Kind::fin, {});
                                          return;
                                      }
                                      if (ec)
                                          return abort(f);
                                      f->held = std::span(f->input).first(n);
                                      if (!rates_.active(f->route.policy.service))
                                          return send_input(f, n);
                                      pace(f);
                                  });
    }

    void pace(const Ptr& f) {
        paced_.push_back(f);
        release_inputs();
    }

    void send_input(const Ptr& f, std::size_t bytes) {
        const auto part = f->held.first(bytes);
        f->held = f->held.subspan(bytes);
        f->reading = false;
        sent(f->route.policy.service, bytes);
        enqueue(f, Kind::data, Bytes(part.begin(), part.end()));
        if (f->held.empty())
            read(f);
        else if (f->pending.size() < window)
            // A reload shrank the burst during a read. Rejoin the back of
            // the queue after this pass. A full window resumes on its ACK.
            asio::post(io_, [this, f] { read(f); });
    }

    // Reuse the current read buffer and stop reading while the service is
    // throttled. One timer covers all streams. Older reads get first claim on
    // the shared rate, but a slow source cannot block a different client.
    void release_inputs() {
        const auto now = Clock::now();
        auto due = Time::max();
        struct Blocked {
            ServiceId service;
            std::optional<Address> source;
        };
        std::vector<Blocked> blocked;
        std::erase_if(paced_, [&](const auto& pending) {
            auto f = pending.lock();
            if (!f || f->closed)
                return true;
            const auto service = f->route.policy.service;
            if (std::ranges::any_of(blocked, [&](const auto& wait) {
                    return wait.service == service && (!wait.source || wait.source == f->source);
                }))
                return false;
            const auto bytes = rates_.chunk(service, f->held.size());
            const auto limit = rates_.admit(service, f->source, bytes, now);
            if (limit.ready == Time::max()) {
                ++rejected_;
                abort(f);
                return true;
            }
            if (limit.ready <= now) {
                send_input(f, bytes);
                return true;
            }
            blocked.push_back(
                {service, limit.service_wait ? std::nullopt : std::optional{f->source}});
            due = std::min(due, limit.ready);
            return false;
        });
        if (pace_due_ == due)
            return;
        pace_due_ = due;
        if (paced_.empty()) {
            pace_timer_.cancel();
            return;
        }
        pace_timer_.expires_at(due);
        pace_timer_.async_wait([this, due](Error ec) {
            if (ec || pace_due_ != due)
                return;
            pace_due_ = Time::max();
            release_inputs();
        });
    }
    void enqueue(const Ptr& f, Kind kind, Bytes bytes) {
        const auto now = Clock::now();
        if (f->pending.empty()) {
            f->progress = now;
            f->backoff = Millis{500};
            f->retry = now + f->backoff;
        }
        auto& segment = f->pending.emplace_back(kind, ++f->tx, std::move(bytes));
        if (kind == Kind::data)
            f->route.observe(segment.data.size(), now);
        select(f->route, now);
        const auto leg = send(f->route, segment.kind, segment.serial, segment.data);
        segment.path = leg ? leg : f->route.choice.primary;
        if (leg && kind == Kind::data && f->route.measure(now))
            segment.sent_at = now;
        if (uses_feedback(f->route.policy.mode) && f->route.choice.primary) {
            if (f->route.choice.reserve ||
                (cfg_.outer() == Protocol::udp && f->route.policy.allowed == bit(segment.path))) {
                const auto wait = recovery_wait(f->route, segment.path);
                segment.deadline = now + wait;
                if (f->pending.size() > 1) {
                    // The next segment can reveal a hole. Give its gap
                    // request one RTT to arrive before bypassing a healthy
                    // fast path. A successor extends its predecessor once,
                    // never the whole queue or a lone tail.
                    auto& prior = f->pending[f->pending.size() - 2];
                    if (prior.path == segment.path && prior.deadline > now && !prior.requested) {
                        const auto grace = std::min(50ms, wait / 2);
                        prior.deadline =
                            std::max(prior.deadline, std::min(prior.deadline + grace, now + wait));
                    }
                }
                arm(f);
            }
        }
    }

    // One timer per busy stream, never one per segment. A cumulative ACK
    // normally retires the head before this timer does any work.
    void arm(const Ptr& f) {
        if (f->closed || f->pending.empty())
            return;
        auto due = f->pending.front().deadline;
        if (due == Time{} || (f->armed != Time{} && f->armed <= due))
            return;
        if (!f->recovery)
            f->recovery = std::make_unique<asio::steady_timer>(io_);
        f->armed = due;
        f->recovery->expires_at(due);
        f->recovery->async_wait([this, weak = std::weak_ptr<Stream>(f), due](Error ec) {
            auto stream = weak.lock();
            if (ec || !stream || stream->closed || stream->armed != due)
                return;
            stream->armed = {};
            if (stream->pending.empty())
                return;
            auto& head = stream->pending.front();
            const auto now = Clock::now();
            if (head.deadline == Time{} || head.deadline > now)
                return arm(stream);
            const auto old = head.path;
            head.deadline = {};
            if (!recover(stream->route, old, now)) {
                // A single authorized UDP path can still lose its last
                // packet. Retry just the unconfirmed head once, then
                // leave further attempts to the normal backoff.
                if (cfg_.outer() == Protocol::udp && stream->route.choice.primary == old &&
                    stream->route.policy.allowed == bit(old) && !head.requested) {
                    head.requested = true;
                    repair(stream->route, head.kind, head.serial, head.data);
                    stream->retry = now + stream->backoff;
                }
                return;
            }
            for (auto& item : stream->pending) {
                if (item.path != old)
                    continue;
                const auto kind = item.kind == Kind::data ? Kind::handoff : item.kind;
                repair(stream->route, kind, item.serial, item.data);
                item.deadline = {};
                item.sent_at = {};
                item.path = stream->route.choice.primary;
            }
            stream->retry =
                now + std::max(stream->backoff,
                               recovery_wait(stream->route, stream->route.choice.primary));
        });
    }

    void confirm(const Ptr& f, std::uint64_t serial, PathId path) {
        if (serial > f->tx)
            return abort(f);
        if (f->pending.empty() || serial < f->pending.front().serial)
            return;
        const auto now = Clock::now();
        while (!f->pending.empty() && f->pending.front().serial <= serial) {
            const auto& item = f->pending.front();
            if (item.sent_at != Time{} && !item.requested)
                credited(item.path, item.data.size(), item.sent_at, now);
            if (item.serial == serial && item.path == path && !item.requested)
                received_feedback(f->route, path);
            f->pending.pop_front();
        }
        f->progress = now;
        f->backoff = Millis{500};
        f->retry = f->progress + f->backoff;
        if (uses_feedback(f->route.policy.mode))
            arm(f);
        if (entry())
            f->connected = true;
        read(f);
        drain(f);
        finish(f);
    }
    void acknowledge(const Ptr& f) {
        if (!f->rx)
            return;
        select(f->route, Clock::now());
        send(f->route, Kind::ack, f->rx, {}, f->reply_on);
    }

    void drain(const Ptr& f) {
        if (!f->connected || f->writing || f->closed || f->received_fin)
            return;
        auto next = f->waiting.find(f->rx + 1);
        if (next == f->waiting.end()) {
            // One authenticated negative acknowledgement per actual hole.
            // A queued application write is not a missing packet.
            if (uses_feedback(f->route.policy.mode) && !f->waiting.empty() &&
                f->requested != f->rx + 1) {
                f->requested = f->rx + 1;
                if (f->route.policy.mode != Mode::automatic ||
                    std::has_single_bit(f->route.policy.allowed)) {
                    select(f->route, Clock::now());
                    send(f->route, Kind::gap, f->requested, {}, f->reply_on);
                    return;
                }
                // Auto may split this direction even if the return path is
                // interactive. Give the slower leg a short head start before
                // declaring a gap. Deliver an arriving segment immediately.
                if (!f->reorder)
                    f->reorder = std::make_unique<asio::steady_timer>(io_);
                f->reorder->expires_after(12ms);
                f->reorder->async_wait(
                    [this, weak = std::weak_ptr<Stream>(f), missing = f->requested](Error ec) {
                        const auto stream = weak.lock();
                        if (ec || !stream || stream->closed || stream->rx + 1 != missing ||
                            stream->waiting.contains(missing) || stream->waiting.empty())
                            return;
                        select(stream->route, Clock::now());
                        send(stream->route, Kind::gap, missing, {}, stream->reply_on);
                    });
            }
            return;
        }
        if (next->second.kind == Kind::fin) {
            Error ec;
            f->socket.shutdown(Tcp::socket::shutdown_send, ec);
            if (ec && ec != asio::error::not_connected)
                return abort(f);
            f->received_fin = true;
            f->waiting.erase(next);
            ++f->rx;
            acknowledge(f);
            finish(f);
            return;
        }
        f->writing = true;
        asio::async_write(f->socket, asio::buffer(next->second.data),
                          [this, f](Error ec, std::size_t n) {
                              if (f->closed)
                                  return;
                              if (ec)
                                  return abort(f);
                              f->writing = false;
                              f->waiting.erase(++f->rx);
                              delivered(f->route.policy.service, n);
                              acknowledge(f);
                              drain(f);
                          });
    }

    void receive(Frame message, PathId path) override {
        auto it = flows_.find(message.flow);
        if (it == flows_.end()) {
            // Lost final ACKs must not turn a retransmission into a second
            // application connection. Keep a bounded tail of completed flows.
            auto old = closed_.find(message.flow);
            if (old != closed_.end() && old->second.route.policy == message.policy) {
                if (message.kind != Kind::ack && message.kind != Kind::reset &&
                    message.kind != Kind::gap) {
                    ++duplicates_;
                    auto& last = old->second;
                    select(last.route, Clock::now());
                    send(last.route, last.rx ? Kind::ack : Kind::reset, last.rx, {}, path);
                }
            } else if (!entry() && message.kind == Kind::open)
                start_target(message, path);
            return;
        }
        auto f = it->second;
        if (message.policy != f->route.policy) {
            ++rejected_;
            return;
        }
        switch (message.kind) {
        case Kind::reset:
            return close(f, false);
        case Kind::ack:
            return confirm(f, message.serial, path);
        case Kind::gap: {
            auto found = std::ranges::find(f->pending, message.serial, &Segment::serial);
            if (found == f->pending.end() || found->requested)
                return;
            found->requested = true;
            select(f->route, Clock::now());
            repair(f->route, found->kind, found->serial, found->data);
            // TCP acknowledgements are cumulative. Segments queued behind
            // this gap cannot be acknowledged before the repair arrives.
            const auto ready = Clock::now() + recovery_wait(f->route, f->route.choice.primary);
            for (auto next = found; next != f->pending.end(); ++next)
                if (next->deadline != Time{} && next->path == found->path)
                    next->deadline = std::max(next->deadline, ready);
            return;
        }
        case Kind::open:
            f->reply_on = path;
            if (entry())
                return abort(f);
            ++duplicates_;
            return acknowledge(f);
        default:
            break;
        }
        f->reply_on = path;
        if (message.serial <= f->rx || f->waiting.contains(message.serial)) {
            ++duplicates_;
            if (message.serial <= f->rx)
                acknowledge(f);
            return;
        }
        if (f->received_fin || message.serial - f->rx > window)
            return abort(f);
        if (message.kind == Kind::handoff) {
            follow_handoff(f->route, path);
            message.kind = Kind::data;
        }
        auto id = message.serial;
        f->waiting.emplace(id, Segment{message.kind, id, std::move(message.body)});
        drain(f);
    }
    void abort(const Ptr& f) {
        select(f->route, Clock::now());
        send(f->route, Kind::reset, 0);
        close(f, false);
    }
    void finish(const Ptr& f) {
        if (f->received_fin && f->sent_fin && f->pending.empty() && !f->closed)
            close(f, true);
    }
    void close(const Ptr& f, bool complete) {
        closed(f->route.policy.service);
        f->closed = true;
        f->backend.close();
        f->recovery.reset();
        f->reorder.reset();
        Error ignored;
        f->socket.close(ignored);
        if (closed_.size() >= 2048)
            closed_.erase(closed_.begin());
        // Completed flows only send late control records. Keep hysteresis
        // but release the data scheduling counters before caching the route.
        const auto id = f->route.id;
        f->route.selector.drop_credits();
        f->route.tracker.reset();
        closed_.emplace(
            id, Closed{std::move(f->route), complete ? f->rx : 0, Clock::now() + stall_limit});
        flows_.erase(id);
    }

    void tick(Time now) override {
        std::erase_if(closed_, [now](const auto& item) { return item.second.until <= now; });
        for (auto it = flows_.begin(); it != flows_.end();) {
            auto f = (it++)->second;
            if (!allowed(f->route.policy)) {
                close(f, false);
                continue;
            }
            if (entry())
                sample_client(*f, cfg_.client_rtt_ms, now);
            const auto old = f->route.choice.primary;
            const bool economy = uses_feedback(f->route.policy.mode);
            const bool intelligent = smart(f->route.policy.mode);
            const bool changed =
                select(f->route, now) && (!economy || old != f->route.choice.primary);
            if (f->route.choice.primary)
                f->last_path = now;
            if (now - f->last_path > stall_limit ||
                ((!f->connected || !f->pending.empty()) && now - f->progress > stall_limit)) {
                abort(f);
                continue;
            }
            if (f->pending.empty() || !f->route.choice.primary)
                continue;
            // A change in objective leaves packets on healthy paths in
            // flight. An outage can affect a secondary stripe independently.
            const bool due = now >= f->retry;
            if (!intelligent && !changed && !due)
                continue;
            bool retried = false;
            for (auto& segment : f->pending) {
                if (intelligent) {
                    if (!due && eligible(segment.path))
                        continue;
                } else if (economy && changed && segment.path == f->route.choice.primary)
                    continue;
                segment.sent_at = {};
                if (economy || intelligent) {
                    repair(f->route, segment.kind, segment.serial, segment.data);
                    segment.deadline = {};
                    segment.path = f->route.choice.primary;
                } else {
                    send(f->route, segment.kind, segment.serial, segment.data);
                    ++retries_;
                }
                retried = true;
            }
            if (!retried)
                continue;
            f->retry = now + f->backoff;
            f->backoff = std::min(f->backoff * 2, Millis{4000});
        }
        if (!paced_.empty() && (now >= pace_due_ || rates_.empty()))
            release_inputs();
    }

    std::deque<std::weak_ptr<Stream>> paced_;
    asio::steady_timer pace_timer_{io_};
    Time pace_due_ = Time::max();
    std::map<ServiceId, std::shared_ptr<TcpListener>> listeners_;
    std::map<ServiceId, BackendPool> backends_;
    ReplayWindow opened_ids_;
    std::map<std::uint64_t, Ptr> flows_;
    std::map<std::uint64_t, Closed> closed_;
};
} // namespace
std::unique_ptr<Tunnel> make_tcp_forwarder(Loop& io, const Config& c) {
    return std::make_unique<TcpForwarder>(io, c);
}
} // namespace flayer
