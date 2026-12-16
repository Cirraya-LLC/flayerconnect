#include "backend.hpp"

#include <asio/steady_timer.hpp>

#include <algorithm>
#include <iostream>
#include <utility>

namespace flayer {
struct BackendTarget {
    explicit BackendTarget(Endpoint ep) : address(ep) {}
    Endpoint address;
    Time failed{};
    std::uint64_t pending = 0, active = 0, connected = 0, failures = 0, timeouts = 0, skipped = 0;

    bool eligible(Time now, Millis cooldown) const {
        // After a failure, let only one new connection test recovery.
        return !cooldown.count() || failed == Time{} || (!pending && now >= failed + cooldown);
    }
};

BackendPool::BackendPool(const BackendPool* previous, const Endpoint& primary,
                         std::span<const Endpoint> backups, Millis timeout, Millis cooldown,
                         std::optional<Address> source)
    : timeout_(timeout), cooldown_(backups.empty() ? Millis{} : cooldown), source_(source) {
    const auto add = [&](const Endpoint& endpoint) {
        if (previous) {
            const auto& old = previous->targets_;
            const auto it = std::ranges::find(old, endpoint, &BackendTarget::address);
            if (it != old.end()) {
                targets_.push_back(*it);
                return;
            }
        }
        targets_.push_back(std::make_shared<BackendTarget>(endpoint));
    };
    targets_.reserve(1 + backups.size());
    add(primary);
    for (const auto& backup : backups)
        add(backup);
}

void BackendPool::report(const std::variant<Endpoint, ServiceId>& key) const {
    if (targets_.size() == 1)
        return;
    const auto now = Clock::now();
    unsigned slot = 0;
    for (const auto& target : targets_) {
        const auto& t = *target;
        const auto retry = t.failed == Time{} ? Time{} : t.failed + cooldown_;
        const auto wait = retry > now ? std::chrono::ceil<Millis>(retry - now) : Millis{};
        const auto state = wait.count()         ? "cooldown"
                           : t.failed != Time{} ? (t.pending ? "probing" : "retry")
                           : t.connected        ? "ready"
                                                : "unknown";
        std::cout << "backend ";
        if (const auto* listener = std::get_if<Endpoint>(&key))
            std::cout << "listen=" << tcp_endpoint(*listener);
        else
            std::cout << "service=" << std::get<ServiceId>(key);
        std::cout << " slot=" << ++slot << " state=" << state << " cooldown_ms=" << wait.count()
                  << " pending=" << t.pending << " active=" << t.active
                  << " connected=" << t.connected << " failures=" << t.failures
                  << " timeouts=" << t.timeouts << " skipped=" << t.skipped << '\n';
    }
}

// One operation and timer per connecting flow. The completion owns the flow
// (and therefore its socket) until success, failure or explicit cancellation.
struct BackendConnection::Dial : std::enable_shared_from_this<Dial> {
    Dial(BackendConnection& connection, Tcp::socket& target, const BackendPool& options,
         Handler done)
        : owner(connection), socket(target), pool(options), complete(std::move(done)),
          timer(socket.get_executor()), deadline(Clock::now() + pool.timeout_) {}

    void next() {
        const auto now = Clock::now();
        const auto eligible = [&](const auto& t) { return t->eligible(now, pool.cooldown_); };
        const auto& targets = pool.targets_;
        while (index < targets.size() && !eligible(targets[index])) {
            ++targets[index]->skipped;
            ++index;
        }
        if (index == targets.size() || now >= deadline)
            return finish(asio::error::host_unreachable);
        const auto endpoint = tcp_endpoint(targets[index]->address);
        Error ec;
        socket.open(endpoint.protocol(), ec);
        if (!ec && pool.source_)
            socket.bind(Tcp::endpoint(*pool.source_, 0), ec);
        // A local resource or source-address failure says nothing about the
        // target. Never retry without a required source binding.
        if (ec)
            return finish(ec);

        // Split only the remaining budget. A fast refusal leaves unused time
        // for the remaining targets and a silent primary cannot use it all.
        const auto remaining = std::ranges::count_if(std::span(targets).subspan(index), eligible);
        timer.expires_at(now + (deadline - now) / remaining);
        ++targets[index]->pending;
        expired = false;
        auto self = shared_from_this();
        timer.async_wait([self, attempt = index](Error error) {
            if (error || !self->complete || attempt != self->index)
                return;
            self->expired = true;
            Error ignored;
            self->socket.close(ignored);
        });
        socket.async_connect(endpoint, [self](Error result) { self->connected(result); });
    }

    void connected(Error ec) {
        if (!complete)
            return;
        timer.cancel();
        auto& target = *pool.targets_[index];
        --target.pending;
        if (!ec && !expired) {
            target.failed = {};
            ++target.connected;
            ++target.active;
            owner.active_ = pool.targets_[index];
            return finish({});
        }
        target.failed = Clock::now();
        ++target.failures;
        if (expired || ec == asio::error::timed_out)
            ++target.timeouts;
        Error ignored;
        socket.close(ignored);
        ++index;
        next();
    }

    void finish(Error ec) {
        owner.pending_.reset();
        auto done = std::exchange(complete, {});
        done(ec);
    }

    void cancel() {
        --pool.targets_[index]->pending;
        timer.cancel();
        Error ignored;
        socket.close(ignored);
        complete = {};
    }

    BackendConnection& owner;
    Tcp::socket& socket;
    BackendPool pool;
    Handler complete;
    asio::steady_timer timer;
    Time deadline;
    std::size_t index = 0;
    bool expired = false;
};

void BackendConnection::start(Tcp::socket& socket, const BackendPool& pool, Handler complete) {
    auto dial = std::make_shared<Dial>(*this, socket, pool, std::move(complete));
    pending_ = dial;
    dial->next();
}

bool BackendConnection::stale(const BackendPool& pool) const {
    const auto dial = pending_.lock();
    return dial && dial->pool.targets_ != pool.targets_;
}

void BackendConnection::close() {
    if (auto dial = pending_.lock()) {
        dial->cancel();
        pending_.reset();
    }
    if (active_) {
        --active_->active;
        active_.reset();
    }
}
} // namespace flayer
