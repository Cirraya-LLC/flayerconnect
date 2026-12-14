#include "routing.hpp"

#include <algorithm>
#include <bit>
#include <stdexcept>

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
            path.loss += (1.0 - path.loss) * 0.2;
            s.serial = 0;
        }
    }
    const auto horizon = rounds(path);
    // Count actual scheduled attempts, not the shared serial. A quiet
    // reserve can intentionally skip many heartbeat cycles.
    if (path.live && tick_ - last_reply_ > horizon)
        path.live = false;
    if (sent)
        pending_[tick_ % pending_.size()] = {serial, now, tick_, horizon};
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
    path.rtt_ms = path.live ? path.rtt_ms * 0.8 + sample * 0.2 : sample;
    path.loss *= 0.8;
    path.live = true;
    return true;
}

bool Health::overdue(const Path& path, Time now) const {
    if (!path.live)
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
    live_ = regular_ = 0;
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

Choice Selector::select(const RouteTable& table, Policy policy, Time now, Mask overdue) {
    const Mask regular = policy.allowed & table.regular_;
    Mask pool = regular ? regular : (policy.allowed & table.live_);
    Mask alternatives = pool;
    if (policy.mode == Mode::economy) {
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
    auto best = table.best(pool);
    if (!best)
        return {};
    // Hysteresis applies only to eligible paths. A revoked or failed path
    // never gets a grace period.
    if (bit(primary_) & pool) {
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
    if (policy.mode == Mode::economy)
        return {primary_, 0, 0, table.best(table.least_shared(primary_, alternatives))};
    if (policy.mode == Mode::stripe)
        return {primary_, 0, pool};
    if (policy.mode == Mode::best || (policy.mode == Mode::adaptive && now >= protect_until_))
        return {primary_, 0};
    return {primary_, table.best(pool & table.overlap_[primary_ - 1][0])};
}

PathId Selector::stripe(std::span<const Path> paths, Mask pool, std::size_t bytes) {
    // Each frame earns every eligible leg its weighted share in bytes.
    // Never build up credit on a path while it is unavailable or on standby.
    if (!pool || std::has_single_bit(pool)) {
        stripe_pool_ = pool;
        return pool ? static_cast<PathId>(std::countr_zero(pool) + 1) : PathId{0};
    }
    if (!credits_)
        credits_ = std::make_unique<Credits>();
    else if (stripe_pool_ != pool)
        credits_->fill(0);
    stripe_pool_ = pool;
    auto& credits = *credits_;
    std::int64_t total = 0;
    PathId next = 0;
    for (const auto& path : paths) {
        if (!(bit(path.id) & pool))
            continue;
        auto& credit = credits[path.id - 1];
        const auto share = static_cast<std::int64_t>(bytes) * path.weight;
        total += share;
        credit += share;
        if (!next || credit > credits[next - 1])
            next = path.id;
    }
    if (next)
        credits[next - 1] -= total;
    return next;
}
} // namespace flayer
