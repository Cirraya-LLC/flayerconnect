#include "routing.hpp"

#include <algorithm>

namespace flayer {
bool ReplayWindow::admit(std::uint64_t serial) {
    if (serial == 0)
        return false;
    if (serial > top_) {
        const auto shift = serial - top_;
        if (shift >= seen_.size())
            seen_.reset();
        else
            seen_ <<= static_cast<std::size_t>(shift);
        top_ = serial;
    }
    const auto age = top_ - serial;
    if (age >= seen_.size() || seen_.test(age))
        return false;
    seen_.set(age);
    return true;
}

void Health::probe(Path& path, Time now, std::uint64_t serial) {
    auto& slot = pending_[serial % pending_.size()];
    if (slot.serial)
        path.loss += (1.0 - path.loss) * 0.2;
    slot = {serial, now};
    // Count unanswered probes, not elapsed idle time between requests.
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

Choice Selector::select(std::span<const Path> paths, Policy policy, Time now) {
    const auto usable = [policy](const Path& p) { return p.live && (bit(p.id) & policy.allowed); };
    // Price penalties rank candidates. A standby path is excluded entirely,
    // including as a redundant copy, while a permitted ordinary path is up.
    const bool regular =
        std::ranges::any_of(paths, [&](const Path& p) { return !p.standby && usable(p); });
    const auto eligible = [&](const Path& p) { return usable(p) && (!regular || !p.standby); };
    const auto better = [](const Path& p, const Path* best) {
        return !best || p.score() < best->score() ||
               (p.score() == best->score() && p.id < best->id);
    };
    const Path* current = nullptr;
    const Path* best = nullptr;
    for (const auto& p : paths) {
        if (!eligible(p))
            continue;
        if (p.id == primary_)
            current = &p;
        if (better(p, best))
            best = &p;
    }
    if (!best)
        return {};
    // Keep a healthy path through minor fluctuations. A failed or disallowed path
    // never gets a grace period.
    if (current && (now < hold_until_ ||
                    current->score() - best->score() <= std::max(3.0, current->score() * 0.12)))
        best = current;
    if (primary_ != best->id) {
        primary_ = best->id;
        hold_until_ = now + Millis{1000};
        protect_until_ = now + Millis{1000};
    }
    if (best->loss >= 0.05)
        protect_until_ = now + Millis{1000};
    if (policy.mode == Mode::stripe) {
        Mask pool = 0;
        for (const auto& p : paths)
            if (eligible(p))
                pool |= bit(p.id);
        return {primary_, 0, pool};
    }
    if (policy.mode == Mode::best || (policy.mode == Mode::adaptive && now >= protect_until_))
        return {primary_, 0};

    const Path* second = nullptr;
    for (const auto& p : paths) {
        if (eligible(p) && p.independent(*best) && better(p, second))
            second = &p;
    }
    return {primary_, second ? second->id : PathId{0}};
}

PathId Selector::stripe(std::span<const Path> paths, Mask pool, std::size_t bytes) {
    // Each frame earns every eligible leg its weighted share in bytes.
    // Never build up credit on a path while it is unavailable or on standby.
    if (stripe_pool_ != pool) {
        credits_.fill(0);
        stripe_pool_ = pool;
    }
    std::int64_t total = 0;
    PathId next = 0;
    for (const auto& path : paths) {
        if (!(bit(path.id) & pool))
            continue;
        auto& credit = credits_[path.id - 1];
        const auto share = static_cast<std::int64_t>(bytes) * path.weight;
        total += share;
        credit += share;
        if (!next || credit > credits_[next - 1])
            next = path.id;
    }
    if (next)
        credits_[next - 1] -= total;
    return next;
}
} // namespace flayer
