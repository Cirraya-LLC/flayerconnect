#include "routing.hpp"
#include "demand.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <stdexcept>
#include <utility>

namespace flayer {
bool ReplayWindow::admit(std::uint64_t serial) {
    return fc_admit(&window_, serial) != 0;
}

unsigned Health::rounds(const Path& path) const {
    // A low probe interval must not disqualify a healthy high-RTT fallback.
    // Keep the original four rounds for low-latency paths. In cold start,
    // leave enough room for the first slow response to reveal its own RTT.
    const auto ms = path.live ? static_cast<unsigned>(path.rtt_ms * 1.5) : 1000u;
    const auto step = static_cast<unsigned>(interval_.count());
    return std::clamp((ms + step - 1u) / step + unsigned(path.live), 4u, 20u);
}

void Health::probe(Path& path, Time now, std::uint64_t serial, bool sent) {
    ++tick_;
    for (auto& s : pending_) {
        if (s.serial && (tick_ - s.tick >= s.horizon || now - s.sent >= interval_ * s.horizon)) {
            if (s.measure_loss)
                path.loss += (1.0 - path.loss) * 0.2;
            s.serial = 0;
        }
    }
    const auto horizon = rounds(path);
    // Count actual scheduled attempts, not the shared serial. A quiet
    // reserve can intentionally skip many heartbeat cycles.
    if (path.live && tick_ - last_reply_ > horizon)
        path.live = false;
    // Discovery can start before the peer has bound its UDP socket. Decide
    // at send time so a late timeout cannot penalize a newly paired path.
    if (sent)
        pending_[tick_ % pending_.size()] = {serial, now, tick_, horizon, latest_ != 0};
}

bool Health::reply(Path& path, Time now, std::uint64_t serial) {
    if (!serial)
        return false;
    const auto found = std::ranges::find(pending_, serial, &Outstanding::serial);
    if (found == pending_.end() || now < found->sent ||
        now - found->sent >= interval_ * found->horizon)
        return false;
    const auto sample = std::chrono::duration<double, std::milli>(now - found->sent).count();
    found->serial = 0;
    if (serial <= latest_)
        return true;
    latest_ = serial;
    last_reply_ = found->tick;
    path.jitter_ms = path.live ? path.jitter_ms * 0.8 + std::abs(path.rtt_ms - sample) * 0.2 : 0;
    path.rtt_ms = path.live ? path.rtt_ms * 0.8 + sample * 0.2 : sample;
    path.loss *= 0.8;
    path.live = true;
    return true;
}

bool Health::overdue(const Path& path, Time now) const {
    if (!path.live || last_reply_ == tick_)
        return false;
    // An unanswered probe is a reason to check alternatives, not proof
    // of an outage. A newer reply supersedes any late older probe.
    const auto grace = std::chrono::duration<double, std::milli>(path.rtt_ms * 1.5 + 15.0);
    return std::ranges::any_of(
        pending_, [&](const auto& p) { return p.serial > latest_ && now - p.sent >= grace; });
}

void Health::down(Path& path) {
    path.live = false;
    pending_ = {};
}

unsigned Path::shared_count(const Path& other) const {
    // A site can appear at several hops. Count its failure only once.
    auto shared = [&](const std::string& name) {
        return name == other.domain ||
               std::ranges::find(other.domains, name) != other.domains.end();
    };
    unsigned count = shared(domain);
    for (auto it = domains.begin(); it != domains.end(); ++it)
        if (*it != domain && std::find(domains.begin(), it, *it) == it && shared(*it))
            ++count;
    return count;
}

void RouteTable::configure(std::span<const Path> paths) {
    Mask used = 0;
    overlap_.fill({});
    for (unsigned i = 0; i < paths.size(); ++i) {
        const auto& path = paths[i];
        if (!bit(path.id) || (bit(path.id) & used))
            throw std::invalid_argument("invalid or repeated path ID");
        used |= bit(path.id);
        indices_[path.id - 1] = i;
        for (const auto& peer : paths) {
            if (peer.id == path.id)
                continue;
            const auto common = std::min(max_relay_hops, path.shared_count(peer));
            overlap_[path.id - 1][common] |= bit(peer.id);
        }
    }
}

void RouteTable::rank(std::span<const Path> paths) {
    live_ = regular_ = measured_ = 0;
    order_.fill(0);
    std::array<std::pair<double, Mask>, max_paths> candidates;
    std::size_t n = 0;
    for (const auto& p : paths) {
        if (!p.live)
            continue;
        const auto b = bit(p.id);
        if (!b || (live_ & b))
            throw std::invalid_argument("invalid or repeated live path ID");
        live_ |= b;
        if (!p.standby)
            regular_ |= b;
        score_[p.id - 1] = p.score();
        loss_[p.id - 1] = std::max({p.loss, p.segment_loss, p.kernel_penalty_ms > 0 ? 0.05 : 0.0});
        const auto i = p.id - 1u;
        cost_[i] = p.cost;
        speed_[i] = p.speed();
        if (p.speed())
            measured_ |= b;
        // Kilobits per second are also bits per millisecond. Only price
        // the local queue once; the delay of the network is in the RTT.
        const double queued =
            static_cast<double>(p.queue_bytes) * 8 / (p.speed() ? p.speed() : 10000u);
        latency_[i] = p.score() + 2 * p.jitter_ms + std::min(queued, 2000.0);
        // Estimate completion of a sustained 2 MiB run. This is a ranking
        // horizon, never a test payload or a data allocation.
        bulk_[i] = p.score() + std::min(queued, 2000.0) + p.jitter_ms +
                   (p.speed() ? (2.0 * 1024 * 1024 * 8) / p.speed() : 0.0);
        candidates[n++] = {p.score(), b};
    }
    std::ranges::sort(std::span(candidates).first(n));
    for (std::size_t i = 0; i < n; ++i)
        order_[i] = candidates[i].second;
}

PathId RouteTable::best(Mask allowed) const {
    if (!allowed)
        return 0;
    const Mask first = (allowed & order_.front()) ? order_.front() : find_(order_.data(), allowed);
    return first ? static_cast<PathId>(std::countr_zero(first) + 1) : PathId{0};
}

Mask RouteTable::least_shared(PathId source, Mask candidates) const {
    // The caller has already enforced policy, quota, standby and health.
    // Reuse the normal ranking within the first usable overlap class.
    if (!bit(source))
        return candidates;
    candidates &= ~bit(source);
    if (!candidates)
        return 0;
    for (const auto group : overlap_[source - 1])
        if (const auto common = group & candidates)
            return common;
    // A topology update can remove the source during a flow's cooldown.
    return candidates;
}

void Selector::bypass(PathId id, Time now, Millis initial) {
    if (!bit(id))
        return;
    // Tiny probes may succeed through a long payload outage. Only repeated
    // failures of this flow on the same path extend its wait. A real receipt
    // or a long quiet period clears the history.
    if (bypass_ != id || now > bypass_until_ + Millis{30000})
        repeats_ = 0;
    else if (repeats_ < 5)
        ++repeats_;
    bypass_ = id;
    bypass_until_ = now + std::min(Millis{30000}, initial * (1 << repeats_));
}

PathId Selector::optimize(const RouteTable& t, Mask pool, Mode mode, Demand demand, Time now) {
    const bool bulk =
        mode == Mode::bandwidth || (mode == Mode::automatic && demand == Demand::bulk);
    const bool changed = last_demand_ != demand;
    last_demand_ = demand;
    if (!bulk) {
        learning_ = 0;
        tried_ = 0;
    }
    auto score = [&](PathId id) {
        const auto i = id - 1u;
        if (!bulk)
            return t.latency_[i];
        // Cost is a relative preference, not a bill. An explicit bandwidth
        // policy ignores it. Strict budgets and standby still apply.
        return t.bulk_[i] + (mode == Mode::automatic ? std::min(250u, t.cost_[i]) : 0u);
    };
    const auto known = pool & t.measured_;
    const Mask candidates = bulk && known ? known : pool;
    PathId winner = 0;
    for (auto b = candidates; b; b &= b - 1) {
        const auto id = static_cast<PathId>(std::countr_zero(b) + 1);
        if (!winner || (mode == Mode::cost && t.cost_[id - 1] != t.cost_[winner - 1]
                            ? t.cost_[id - 1] < t.cost_[winner - 1]
                            : score(id) < score(winner)))
            winner = id;
    }
    // A small ping cannot discover throughput. Give an unmeasured, healthy
    // alternative a bounded turn with real data, without sending replicas
    // or spending a more expensive link's budget to run a speed test.
    if (bulk && mode == Mode::automatic && known) {
        const auto can_sample = [&](PathId id) {
            return t.loss_[id - 1] < 0.05 && t.cost_[id - 1] <= t.cost_[winner - 1] &&
                   t.latency_[id - 1] <= t.latency_[winner - 1] + 150;
        };
        if ((pool & bit(learning_)) && now < trial_until_ && can_sample(learning_))
            return learning_;
        const bool finished = learning_ != 0;
        learning_ = 0;
        if (std::popcount(tried_) < 2) {
            for (Mask todo = pool & ~known & ~tried_; todo;) {
                const auto id = t.best(todo);
                todo &= ~bit(id);
                if (!can_sample(id))
                    continue;
                tried_ |= bit(id);
                learning_ = id;
                const double ms = std::clamp(120.0 + t.latency_[id - 1] * 2, 120.0, 600.0);
                trial_until_ = now + Millis{static_cast<Millis::rep>(ms)};
                return id;
            }
        }
        if (finished)
            return winner;
    }
    // A new demand or a cheaper eligible tier is an explicit change in
    // objective. Within the same objective, suppress transient oscillation.
    if (!changed && (candidates & bit(primary_)) && winner != primary_ &&
        (mode != Mode::cost || t.cost_[primary_ - 1] == t.cost_[winner - 1])) {
        const auto old = score(primary_);
        if (now < hold_until_ || old - score(winner) <= std::max(3.0, old * 0.12))
            return primary_;
    }
    return winner;
}

Mask Selector::combine(const RouteTable& t, Mask pool, Mode mode) const {
    Mask selected = bit(primary_);
    const auto first = primary_ - 1u;
    for (auto b = pool & t.overlap_[first][0]; b; b &= b - 1) {
        const auto i = static_cast<unsigned>(std::countr_zero(b));
        if ((selected & ~t.overlap_[i][0]) || t.loss_[i] >= 0.05)
            continue;
        // Do not let a distant leg hold an interactive stream behind a
        // reordered chunk. Auto only combines comparable measured paths.
        if (mode == Mode::automatic &&
            (learning_ || !t.speed_[i] || !t.speed_[first] || t.speed_[i] * 2 < t.speed_[first] ||
             t.cost_[i] > t.cost_[first] || std::abs(t.latency_[i] - t.latency_[first]) > 12))
            continue;
        if (t.latency_[i] > t.latency_[first] + 120)
            continue;
        selected |= b & (0u - b);
    }
    return std::has_single_bit(selected) ? 0 : selected;
}

Choice Selector::select(const RouteTable& table, Policy policy, Time now, Mask overdue,
                        Demand demand) {
    const Mask regular = policy.allowed & table.regular_;
    Mask pool = regular ? regular : (policy.allowed & table.live_);
    Mask alternatives = pool;
    if (uses_feedback(policy.mode)) {
        const bool bypass = bypass_ && now < bypass_until_ && (pool & ~bit(bypass_));
        if (bypass)
            pool &= ~bit(bypass_);
        // Prefer responsive alternatives, but don't evict a working primary
        // or rule out the last available path on a single slow heartbeat.
        if (pool & ~bit(primary_) & ~overdue)
            pool &= ~overdue | bit(primary_);
        // Prefer diversity for this handover without dropping unrelated
        // fallback options for a second failure during the cooldown.
        alternatives = pool;
        if (bypass)
            pool = table.least_shared(bypass_, pool);
    }
    if (!pool)
        return {};
    auto best =
        smart(policy.mode) ? optimize(table, pool, policy.mode, demand, now) : table.best(pool);
    // Hysteresis applies only to eligible paths. A revoked or failed path
    // never gets a grace period.
    if (!smart(policy.mode) && (bit(primary_) & pool)) {
        const double score = table.score_[primary_ - 1];
        if (now < hold_until_ || score - table.score_[best - 1] <= std::max(3.0, score * 0.12))
            best = primary_;
    }
    if (primary_ != best) {
        primary_ = best;
        hold_until_ = now + Millis{1000};
        protect_until_ = now + Millis{1000};
    }
    if (table.loss_[best - 1] >= 0.05)
        protect_until_ = now + Millis{1000};
    if (uses_feedback(policy.mode)) {
        const auto reserve = table.best(table.least_shared(primary_, alternatives));
        const bool protect = (policy.mode == Mode::game ||
                              (policy.mode == Mode::automatic && demand == Demand::interactive)) &&
                             table.loss_[best - 1] >= 0.05 &&
                             (bit(reserve) & table.overlap_[best - 1][0]);
        const auto split = policy.mode == Mode::automatic && demand == Demand::bulk
                               ? combine(table, pool, policy.mode)
                               : 0u;
        return {primary_, protect ? reserve : PathId{}, split, reserve};
    }
    if (policy.mode == Mode::bandwidth)
        return {primary_, 0, combine(table, pool, policy.mode)};
    if (policy.mode == Mode::stripe)
        return {primary_, 0, pool};
    if (policy.mode == Mode::best || (policy.mode == Mode::adaptive && now >= protect_until_))
        return {primary_, 0};
    return {primary_, table.best(pool & table.overlap_[primary_ - 1][0])};
}

PathId Selector::stripe(std::span<const Path> paths, Mask pool, std::size_t bytes, bool by_rate) {
    // Each frame earns every eligible leg its weighted share in bytes.
    // Never build up credit on a path while it is unavailable or on standby.
    if (!pool || std::has_single_bit(pool)) {
        stripe_pool_ = pool;
        return pool ? static_cast<PathId>(std::countr_zero(pool) + 1) : PathId{0};
    }
    if (!credits_)
        credits_ = std::make_unique<Credits>();
    else if (stripe_pool_ != pool)
        *credits_ = {};
    stripe_pool_ = pool;
    auto& credits = credits_->balance;
    unsigned fastest = 0;
    if (by_rate)
        for (const auto& p : paths)
            if (pool & bit(p.id))
                fastest = std::max(fastest, p.speed());
    std::array<std::int64_t, max_paths> weights{};
    std::int64_t total = 0;
    for (const auto& path : paths) {
        if (!(bit(path.id) & pool))
            continue;
        const auto scale =
            !fastest ? 1
            : !path.speed()
                ? 64
                : std::max<std::int64_t>(1, std::int64_t{1024} * path.speed() / fastest);
        weights[path.id - 1] = path.weight * scale;
        total += weights[path.id - 1];
    }
    if (!total)
        return 0;
    // Credits are stored in units of bytes times the total weight. Preserve
    // the byte balance across live weight changes and rate estimate expiry.
    // Rescale only on a change, avoiding a division on the normal send path.
    const auto previous = std::exchange(credits_->weight_sum, total);
    if (previous && previous != total) {
        const auto ratio = static_cast<double>(total) / static_cast<double>(previous);
        for (auto bits = pool; bits; bits &= bits - 1) {
            auto& credit = credits[static_cast<std::size_t>(std::countr_zero(bits))];
            credit = std::llround(static_cast<double>(credit) * ratio);
        }
    }
    PathId next = 0;
    for (const auto& path : paths) {
        if (!(bit(path.id) & pool))
            continue;
        auto& credit = credits[path.id - 1];
        credit += static_cast<std::int64_t>(bytes) * weights[path.id - 1];
        if (!next || credit > credits[next - 1])
            next = path.id;
    }
    if (next)
        credits[next - 1] -= static_cast<std::int64_t>(bytes) * total;
    return next;
}
} // namespace flayer
