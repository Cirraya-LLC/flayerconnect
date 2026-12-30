#include "backend.hpp"
#include "forward.hpp"
#include "listeners.hpp"
#include "platform/kernel.hpp"
#include "tcp_window.hpp"

#include <asio/post.hpp>
#include <asio/write.hpp>

#include <algorithm>
#include <bit>
#include <deque>
#include <iostream>
#include <map>
#include <netinet/tcp.h>
#include <utility>

namespace flayer {
namespace {
using namespace std::chrono_literals;
constexpr std::size_t capacity = 128;
constexpr auto stall_limit = 30s;

enum class Replay : std::uint8_t { original, retry, gap, handoff };

struct Segment {
    Segment(Kind type, std::uint64_t sequence, Bytes body)
        : serial(sequence), data(std::move(body)), kind(type) {}

    std::uint64_t serial;
    Bytes data;
    Time deadline{}, sent_at{};
    Kind kind;
    PathId path{};
    bool requested{};
    bool measure{};
    std::optional<Replay> resend{};
};

struct Stream {
    Stream(Tcp::socket s, Route r) : socket(std::move(s)), route(std::move(r)) {}
    Tcp::socket socket;
    BackendConnection backend;
    Address source;
    Route route;
    bool connected = false, closed = false, reading = false, writing = false;
    bool sent_fin = false, received_fin = false, ack_pending = false;
    alignas(64) std::array<Byte, tcp_chunk> input;
    std::span<const Byte> held; // Remaining bytes of the last socket read.
    std::uint64_t tx = 0, rx = 0;
    std::deque<Segment> pending;
    std::map<std::uint64_t, Segment> waiting;
    TcpWindow window;
    std::size_t pending_bytes{}, waiting_bytes{};
    Time progress = Clock::now(), last_path = progress, retry{};
    Millis backoff{500};
    Millis queue_wait{1};
    std::unique_ptr<asio::steady_timer> recovery, reorder, replay;
    Time armed{}, gap_until{};
    PathId reply_on{};
    std::uint64_t requested{}, resend_from{};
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
    TcpForwarder(Loop& io, const Config& c) : Forwarder(io, c) { start_services(); }

private:
    std::size_t ceiling() const { return peer_v2() ? cfg_.tcp_window : TcpWindow::initial; }

    // Bound both memory and metadata even for a large number of tiny reads.
    // A full pool still admits the next in-order record on each stream, so a
    // slow application cannot monopolize all forward progress.
    std::size_t pool_slots() const {
        return cfg_.outer() == Protocol::udp ? 32768u : TcpWindow::maximum;
    }
    bool have_room(const Stream& f) const {
        return f.pending.empty() || (!f.resend_from && pending_slots_ < pool_slots() &&
                                     f.pending.size() < std::min(f.window.size(), ceiling()));
    }
    bool backed_up(const Route& route, bool repair = false) const {
        if (cfg_.outer() != Protocol::tcp)
            return false;
        // Leave copy selection and stripe credits to try_send(). A stalled
        // secondary must not prevent a healthy primary from making progress.
        // Interactive output can still use the writer's reserved capacity.
        const auto limit = smart(route.policy.mode) && route.demand == Demand::interactive
                               ? OutputQueue::capacity
                           : repair ? OutputQueue::capacity - OutputQueue::reserve
                                    : OutputQueue::capacity / 2;
        auto mask = route.choice.mask();
        if (!mask)
            return false;
        for (; mask; mask &= mask - 1) {
            const auto id = static_cast<PathId>(std::countr_zero(mask) + 1);
            if (queued_bytes(id) < limit)
                return false;
        }
        return true;
    }
    static Millis queue_delay(Stream& f) {
        const auto wait = f.queue_wait;
        f.queue_wait = std::min(wait * 2, 64ms);
        return wait;
    }

    void report_flows() const override {
        for (const auto& [service, pool] : backends_)
            pool.report(service);
        for (const auto& [id, f] : flows_) {
            report_route(f->route, f->source);
            std::cout << " tcp_window=" << std::min(f->window.size(), ceiling())
                      << " tcp_inflight=" << f->pending.size()
                      << " tcp_inflight_bytes=" << f->pending_bytes
                      << " tcp_reorder_bytes=" << f->waiting_bytes
                      << " tcp_window_cuts=" << f->window.cuts();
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

    void path_ready(const Epoch&) override {
        for (const auto& [id, f] : flows_)
            if (f->ack_pending)
                acknowledge(f);
    }

    void remap(const Config& next, const InstallPermit& install_permit) override {
        if (entry()) {
            replace_listeners(
                listeners_, cfg_, next,
                [this](const auto& address) { return std::make_shared<TcpListener>(io_, address); },
                [this](ServiceId id) {
                    return [this, id](Tcp::socket client, const Address& source) {
                        accept(id, std::move(client), source);
                    };
                },
                install_permit);
        } else {
            std::map<ServiceId, BackendPool> pools;
            for (const auto& [id, primary] : next.services) {
                const auto old = backends_.find(id);
                pools.try_emplace(id, old == backends_.end() ? nullptr : &old->second, primary,
                                  next.backups_for(id), next.connect_timeout, next.backend_cooldown,
                                  next.target_source);
            }
            install_permit();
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
                   f.pending.empty() && !f.writing && !f.ack_pending && f.waiting.empty();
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
        if (f->closed || !f->connected || f->sent_fin || f->reading || !have_room(*f))
            return;
        f->reading = true;
        if (!f->held.empty())
            return pace(f);
        auto chunk = record_payload();
        if (!rates_.empty())
            chunk = rates_.chunk(f->route.policy.service, chunk);
        f->socket.async_read_some(
            asio::buffer(f->input, chunk), [this, f](Error ec, std::size_t n) {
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
                const auto now = Clock::now();
                if (f->pending.empty() && now - f->progress > 2s)
                    f->window.restart();
                if (!rates_.active(f->route.policy.service) && have_room(*f) &&
                    f->window.ready() <= now && !backed_up(f->route))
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
        else if (have_room(*f))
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
            if (!have_room(*f)) {
                // The window shrank while the read was outstanding. Retain
                // the bytes until confirm() resumes this stream.
                f->reading = false;
                return true;
            }
            if (f->window.ready() > now) {
                due = std::min(due, f->window.ready());
                return false;
            }
            if (backed_up(f->route)) {
                due = std::min(due, now + queue_delay(*f));
                return false;
            }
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
        ++pending_slots_;
        f->pending_bytes += bytes.size();
        auto& segment = f->pending.emplace_back(kind, ++f->tx, std::move(bytes));
        if (kind == Kind::data)
            f->route.observe(segment.data.size(), now);
        select(f->route, now);
        if (!original(f, segment, now)) {
            requeue(*f, segment, Replay::original);
            defer(f, queue_delay(*f));
        }
    }

    bool original(const Ptr& f, Segment& segment, Time now) {
        const auto result = try_send(f->route, segment.kind, segment.serial, segment.data);
        if (!result.sent)
            return false;
        f->queue_wait = 1ms;
        segment.path = result.unique ? result.unique : f->route.choice.primary;
        if (segment.kind == Kind::data) {
            f->window.sent(now);
            segment.sent_at = now;
            segment.measure = result.unique && f->route.measure(now);
        }
        const bool feedback = uses_feedback(f->route.policy.mode);
        if ((feedback || peer_v2()) && f->route.choice.primary) {
            if ((feedback && f->route.choice.reserve) ||
                (cfg_.outer() == Protocol::udp &&
                 (peer_v2() || f->route.policy.allowed == bit(segment.path)))) {
                auto wait = recovery_wait(f->route, segment.path);
                // Cumulative ACKs can arrive on the slower half of a stripe.
                for (auto mask = f->route.choice.pool; mask; mask &= mask - 1)
                    wait = std::max(wait, recovery_wait(f->route, static_cast<PathId>(
                                                                      std::countr_zero(mask) + 1)));
                segment.deadline = now + wait;
                if (segment.serial > f->pending.front().serial) {
                    // The next segment can reveal a hole. Give its gap
                    // request one RTT to arrive before bypassing a healthy
                    // fast path. A successor extends its predecessor once,
                    // never the whole queue or a lone tail.
                    auto& prior = f->pending[static_cast<std::size_t>(
                        segment.serial - f->pending.front().serial - 1)];
                    if (prior.path == segment.path && prior.deadline > now && !prior.requested) {
                        const auto grace = std::min(50ms, wait / 2);
                        prior.deadline =
                            std::max(prior.deadline, std::min(prior.deadline + grace, now + wait));
                    }
                }
                arm(f);
            }
        }
        return true;
    }

    // Keep the pending deque as the sole owner of unacknowledged bytes.
    // A successful cumulative ACK cancels queued repairs by retiring them.
    static void requeue(Stream& f, Segment& item, Replay reason = Replay::retry) {
        if (item.resend)
            return;
        if (!f.resend_from || item.serial < f.resend_from)
            f.resend_from = item.serial;
        item.resend = reason;
        if (reason != Replay::gap)
            item.deadline = {};
        item.sent_at = {};
    }

    void defer(const Ptr& f, Millis delay) {
        // With no eligible route the normal probe tick will restart replay.
        if (f->replay || !f->route.choice.primary)
            return;
        f->replay = std::make_unique<asio::steady_timer>(io_);
        f->replay->expires_after(delay);
        f->replay->async_wait([this, weak = std::weak_ptr<Stream>(f)](Error ec) {
            auto stream = weak.lock();
            if (ec || !stream || stream->closed)
                return;
            stream->replay.reset();
            replay(stream);
        });
    }

    bool retry(const Ptr& f, Segment& item) {
        if (item.resend == Replay::original)
            return original(f, item, Clock::now());
        const auto kind =
            item.resend == Replay::handoff && item.kind == Kind::data ? Kind::handoff : item.kind;
        if (!repair(f->route, kind, item.serial, item.data))
            return false;
        item.path = f->route.choice.primary;
        if (item.resend == Replay::gap) {
            // Cumulative ACKs cannot pass the gap. Start the grace period
            // only after at least one writer has accepted this response.
            item.requested = true;
            f->gap_until =
                std::max(f->gap_until, Clock::now() + recovery_wait(f->route, item.path));
        }
        return true;
    }

    // Losing one leg of a large flight can leave megabytes outstanding.
    // Feed the replacement in small trains, sharing its writer with control
    // traffic. Route eligibility and quotas are checked again on each send.
    void replay(const Ptr& f) {
        if (!f->resend_from || f->replay || f->closed)
            return;
        if (f->pending.empty()) {
            f->resend_from = 0;
            return;
        }
        const auto first = f->pending.front().serial;
        f->resend_from = std::max(f->resend_from, first);
        select(f->route, Clock::now());
        if (!f->route.choice.primary)
            return;
        std::size_t sent = 0;
        for (; f->resend_from <= f->tx; ++f->resend_from) {
            auto& item = f->pending[static_cast<std::size_t>(f->resend_from - first)];
            if (!item.resend)
                continue;
            if (sent == TcpWindow::initial)
                return defer(f, 1ms);
            if (backed_up(f->route, item.resend != Replay::original) || !retry(f, item))
                return defer(f, queue_delay(*f));
            f->queue_wait = 1ms;
            if (item.serial == first)
                f->retry = std::max(f->retry, Clock::now() + f->backoff);
            item.resend.reset();
            ++sent;
        }
        f->resend_from = 0;
        arm(f);
        read(f);
    }

    // A full flight can spend longer in the receiver's application queue
    // than a probe. Requiring a short gap in ACK progress prevents each old
    // deadline from causing another repair as the queue drains normally.
    static Time repair_due(const Stream& f) {
        if (f.pending.front().resend)
            return {};
        const auto due = f.pending.front().deadline;
        return due == Time{} ? Time{} : std::max({due, f.progress + 12ms, f.gap_until});
    }

    // One timer per busy stream, never one per segment. A cumulative ACK
    // normally retires the head before this timer does any work.
    void arm(const Ptr& f) {
        if (f->closed || f->pending.empty())
            return;
        const auto due = repair_due(*f);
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
            const auto current = repair_due(*stream);
            if (current == Time{} || current > now)
                return arm(stream);
            const auto old = head.path;
            head.deadline = {};
            stream->window.loss(head.serial, stream->tx);
            if (!uses_feedback(stream->route.policy.mode) || !recover(stream->route, old, now)) {
                // A lost tail has no successor to expose a hole. If the
                // entire flight expired, also re-send its last record so
                // the receiver can request any missing prefix in groups.
                if (cfg_.outer() == Protocol::udp && !head.requested &&
                    (peer_v2() || (stream->route.choice.primary == old &&
                                   stream->route.policy.allowed == bit(old)))) {
                    requeue(*stream, head, Replay::gap);
                    auto& tail = stream->pending.back();
                    if (peer_v2() && stream->pending.size() > 2 && tail.deadline != Time{} &&
                        tail.deadline <= now)
                        requeue(*stream, tail);
                    replay(stream);
                    stream->retry = now + stream->backoff;
                }
                return;
            }
            for (auto& item : stream->pending)
                if (item.path == old)
                    requeue(*stream, item, Replay::handoff);
            replay(stream);
            stream->retry =
                now + std::max(stream->backoff,
                               recovery_wait(stream->route, stream->route.choice.primary));
        });
    }

    std::pair<double, double> path_delays(Mask mask) const {
        double low = 0, high = 0;
        for (; mask; mask &= mask - 1) {
            const auto rtt = path_rtt_ms(static_cast<PathId>(std::countr_zero(mask) + 1));
            if (rtt > 0) {
                low = low == 0 ? rtt : std::min(low, rtt);
                high = std::max(high, rtt);
            }
        }
        return {low, high};
    }

    Clock::duration ack_delay(const Route& route, Clock::duration elapsed) const {
        const auto pool = route.choice.pool;
        if (std::popcount(pool) < 2)
            return elapsed;
        // On a stripe an occasional fast ACK can overtake the slow leg.
        // It cannot establish a realistic baseline for a whole flight.
        const auto slow = static_cast<Millis::rep>(path_delays(pool).second);
        return std::max<Clock::duration>(elapsed, Millis{slow});
    }

    void confirm(const Ptr& f, std::uint64_t serial, PathId path) {
        if (serial > f->tx)
            return abort(f);
        if (f->pending.empty() || serial < f->pending.front().serial)
            return;
        const auto now = Clock::now();
        const auto flight = f->pending.size();
        while (!f->pending.empty() && f->pending.front().serial <= serial) {
            const auto& item = f->pending.front();
            if (item.sent_at != Time{} && !item.requested) {
                if (item.measure)
                    credited(item.path, item.data.size(), item.sent_at, now);
                if (item.serial == serial)
                    f->window.acknowledge(serial, f->tx, flight,
                                          ack_delay(f->route, now - item.sent_at), ceiling());
            }
            if (item.serial == serial && item.path == path && !item.requested)
                received_feedback(f->route, path);
            --pending_slots_;
            f->pending_bytes -= item.data.size();
            f->pending.pop_front();
        }
        f->progress = now;
        if (f->pending.empty()) {
            f->gap_until = {};
            f->resend_from = 0;
            f->replay.reset();
        }
        f->backoff = Millis{500};
        f->retry = f->progress + f->backoff;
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
        // A peer can resume sending before the return route is available.
        // Only the latest cumulative ACK needs to survive that interval.
        f->ack_pending = !try_send(f->route, Kind::ack, f->rx, {}, f->reply_on).sent;
    }

    Millis reorder_grace(const Stream& f) const {
        const auto policy = f.route.policy;
        if (policy.mode != Mode::stripe && policy.mode != Mode::bandwidth &&
            policy.mode != Mode::automatic)
            return uses_feedback(policy.mode) ? 0ms : 12ms;
        if (std::has_single_bit(policy.allowed))
            return 0ms;
        // The reverse direction can stripe even when our own direction
        // is interactive. Account for different propagation delays before
        // treating a later record on a faster leg as evidence of loss.
        const auto [low, high] = path_delays(policy.allowed);
        return 12ms + Millis{static_cast<Millis::rep>(std::min(238.0, (high - low) / 2))};
    }

    void request_gap(const Ptr& f) {
        select(f->route, Clock::now());
        // Ask only for the missing prefix, never for buffered successors.
        // A small group repairs a burst loss without a full RTT per hole.
        const auto missing = f->waiting.begin()->first - f->rx - 1;
        const auto count = std::min<std::uint64_t>(missing, peer_v2() ? 8 : 1);
        f->requested = f->rx;
        for (std::uint64_t n = 1; n <= count; ++n) {
            if (!try_send(f->route, Kind::gap, f->rx + n, {}, f->reply_on).sent)
                break;
            f->requested = f->rx + n;
        }
    }

    void drain(const Ptr& f) {
        if (!f->connected || f->writing || f->closed || f->received_fin)
            return;
        auto next = f->waiting.find(f->rx + 1);
        if (next == f->waiting.end()) {
            // One authenticated negative acknowledgement per actual hole.
            // A queued application write is not a missing packet.
            if ((uses_feedback(f->route.policy.mode) || peer_v2()) && !f->waiting.empty() &&
                f->requested <= f->rx) {
                f->requested = f->rx + 1;
                const auto grace = reorder_grace(*f);
                if (grace == 0ms)
                    return request_gap(f);
                if (!f->reorder)
                    f->reorder = std::make_unique<asio::steady_timer>(io_);
                f->reorder->expires_after(grace);
                f->reorder->async_wait(
                    [this, weak = std::weak_ptr<Stream>(f), missing = f->requested](Error ec) {
                        const auto stream = weak.lock();
                        if (ec || !stream || stream->closed || stream->rx + 1 != missing ||
                            stream->waiting.contains(missing) || stream->waiting.empty())
                            return;
                        request_gap(stream);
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
            --waiting_slots_;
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
                              --waiting_slots_;
                              f->waiting_bytes -= n;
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
            if (f->pending.empty() || message.serial < f->pending.front().serial ||
                message.serial > f->tx)
                return;
            const auto index = static_cast<std::size_t>(message.serial - f->pending.front().serial);
            auto found = f->pending.begin() + static_cast<std::ptrdiff_t>(index);
            if (found->requested || found->resend)
                return;
            f->window.loss(found->serial, f->tx);
            requeue(*f, *found, Replay::gap);
            return replay(f);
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
        // An authenticated peer may already have seen our capability ping
        // even if its own advertisement has not arrived on the return path.
        if (f->received_fin || message.serial - f->rx > TcpWindow::maximum)
            return abort(f);
        if (waiting_slots_ >= pool_slots() + capacity && message.serial != f->rx + 1) {
            ++rejected_;
            return;
        }
        if (message.kind == Kind::handoff) {
            follow_handoff(f->route, path);
            message.kind = Kind::data;
        }
        auto id = message.serial;
        ++waiting_slots_;
        f->waiting_bytes += message.body.size();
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
        if (f->closed)
            return;
        closed(f->route.policy.service);
        f->closed = true;
        pending_slots_ -= f->pending.size();
        waiting_slots_ -= f->waiting.size();
        f->backend.close();
        f->recovery.reset();
        f->reorder.reset();
        f->replay.reset();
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
            if (f->route.choice.primary && f->ack_pending)
                acknowledge(f);
            if (f->route.choice.primary && !f->waiting.empty() && f->requested <= f->rx)
                drain(f);
            if (f->closed || f->pending.empty() || !f->route.choice.primary)
                continue;
            // A change in objective leaves packets on healthy paths in
            // flight. An outage can affect a secondary stripe independently.
            // A rejected writer attempt already has a pending retry. A long
            // quota pause must not turn that same retry into a tail probe.
            const bool due = !f->resend_from && now >= f->retry;
            if (!intelligent && !changed && !due) {
                replay(f);
                continue;
            }
            bool retried = false;
            for (auto& segment : f->pending) {
                // Reissue a lost leg's records. A silent ACK timeout on an
                // otherwise live leg probes both ends of a stale v2 flight.
                // Its tail reveals holes even if every original was lost.
                const bool probe = due && (!peer_v2() || segment.serial == f->tx ||
                                           segment.serial == f->pending.front().serial);
                if (segment.resend || (!probe && eligible(segment.path)))
                    continue;
                f->window.loss(segment.serial, f->tx);
                requeue(*f, segment);
                retried = true;
            }
            replay(f);
            if (retried) {
                f->retry = now + f->backoff;
                f->backoff = std::min(f->backoff * 2, Millis{4000});
            }
        }
        if (!paced_.empty() && now >= pace_due_)
            release_inputs();
    }

    std::size_t pending_slots_{}, waiting_slots_{};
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
