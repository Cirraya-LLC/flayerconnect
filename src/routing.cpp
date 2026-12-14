#include "routing.hpp"

#include <algorithm>
#include <bit>
#include <stdexcept>

namespace flayer {
bool ReplayWindow::admit(std::uint64_t serial) {
    return fc_admit(&window_, serial) != 0;
}

void Health::probe(Path& path, Time now, std::uint64_t serial, bool sent) {
    auto& slot = pending_[serial % pending_.size()];
    if (slot.serial)
        path.loss += (1.0 - path.loss) * 0.2;
    // A TCP link may still be connecting. Only transmitted requests can
    // contribute to probe loss or receive an authenticated answer.
    slot = sent ? Outstanding{serial, now} : Outstanding{};
    // Unusable queues must still age out, even if no new probe could be sent.
    if (path.live && serial > latest_ && serial - latest_ > pending_.size())
        path.live = false;
}

bool Health::reply(Path& path, Time now, std::uint64_t serial) {
    auto& slot = pending_[serial % pending_.size()];
    if (!serial || slot.serial != serial || now < slot.sent || now - slot.sent >= interval_ * 4)
        return false;
    const auto sample = std::chrono::duration<double, std::milli>(now - slot.sent).count();
    slot.serial = 0;
    if (serial <= latest_)
        return true;
    latest_ = serial;
    path.rtt_ms = path.live ? path.rtt_ms * 0.8 + sample * 0.2 : sample;
    path.loss *= 0.8;
    path.live = true;
    return true;
}

void Health::down(Path& path) {
    path.live = false;
    pending_ = {};
}

bool Path::independent(const Path& other) const {
    if (domain == other.domain)
        return false;
    for (const auto& label : domains)
        if (std::ranges::find(other.domains, label) != other.domains.end())
            return false;
    return true;
}

void RouteTable::configure(std::span<const Path> paths) {
    Mask used = 0;
    independent_.fill(0);
    for (unsigned i = 0; i < paths.size(); ++i) {
        const auto& path = paths[i];
        if (!bit(path.id) || (bit(path.id) & used))
            throw std::invalid_argument("invalid or repeated path ID");
        used |= bit(path.id);
        indices_[path.id - 1] = i;
        for (const auto& peer : paths)
            if (path.independent(peer))
                independent_[path.id - 1] |= bit(peer.id);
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

Choice Selector::select(const RouteTable& table, Policy policy, Time now) {
    const Mask regular = policy.allowed & table.regular_;
    const Mask pool = regular ? regular : (policy.allowed & table.live_);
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
    if (policy.mode == Mode::stripe)
        return {primary_, 0, pool};
    if (policy.mode == Mode::best || (policy.mode == Mode::adaptive && now >= protect_until_))
        return {primary_, 0};
    return {primary_, table.best(pool & table.independent_[primary_ - 1])};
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
