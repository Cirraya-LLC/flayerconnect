#include "forward.hpp"
#include "rendezvous.hpp"

#include <algorithm>
#include <bit>
#include <iostream>

namespace flayer {
bool Forwarder::select(Route& flow, Time now, Trigger trigger) {
    check_expiry();
    Policy effective = flow.policy;
    effective.allowed &= enabled_ & ~paused_ & ~peer_paused_;
    if (rank_dirty_) {
        table_.rank(paths_);
        rank_dirty_ = false;
    }
    const auto previous = flow.demand;
    if (flow.policy.mode == Mode::automatic) {
        if (flow.tracker)
            flow.demand = flow.tracker->current(now);
        if (flow.demand != previous)
            ++flow.class_changes;
    } else if (smart(flow.policy.mode))
        flow.demand = flow.policy.mode == Mode::bandwidth ? Demand::bulk
                      : flow.policy.mode == Mode::game    ? Demand::interactive
                                                          : Demand::balanced;
    const Choice next = flow.selector.select(table_, effective, now, overdue_, flow.demand);
    // One non-economy user keeps the configured cadence for shared paths.
    // Shared masks avoid a per-frame walk over large pools.
    if (uses_feedback(flow.policy.mode)) {
        economical_ |= effective.allowed;
        busy_ |= next.mask();
    } else
        standard_ |= effective.allowed;
    if (next == flow.choice)
        return false;
    const auto old = flow.choice.primary;
    if (old && next.primary != old) {
        const auto i = table_.index(old);
        const auto mask = bit(old);
        flow.previous = old;
        ++flow.switches;
        if (trigger == Trigger::timeout)
            flow.reason = "feedback";
        else if (trigger == Trigger::peer)
            flow.reason = "peer-feedback";
        else if (!(enabled_ & mask))
            flow.reason = "policy";
        else if (paused_ & mask)
            flow.reason = "quota";
        else if (peer_paused_ & mask)
            flow.reason = "peer-quota";
        else if (usage_[i].exhausted)
            flow.reason = "limit";
        else if ((unavailable_devices_ & mask) || !cfg_.links[i].available)
            flow.reason = "unavailable";
        else if (!paths_[i].live)
            flow.reason = "offline";
        else if (paths_[i].standby)
            flow.reason = "preferred";
        else if (previous != flow.demand)
            flow.reason = "demand";
        else
            flow.reason = "quality";
    }
    flow.choice = next;
    std::cout << "route flow=" << flow.id << " primary=" << +next.primary
              << " secondary=" << +next.backup;
    if (next.reserve)
        std::cout << " reserve=" << +next.reserve;
    if (flow.policy.service)
        std::cout << " service=" << flow.policy.service;
    if (next.pool)
        std::cout << " stripe_mask=" << next.pool;
    if (old && old != next.primary)
        std::cout << " from_path=" << +old << " reason=" << flow.reason;
    else if (!old && next.primary && flow.previous)
        std::cout << " from_path=0 reason=restored";
    std::cout << '\n';
    return true;
}

Millis Forwarder::recovery_wait(const Route& route, PathId id) const {
    if (!id)
        return Millis{250};
    const auto& path = paths_[table_.index(id)];
    const auto& choice = route.choice;
    double reserve_rtt = 0;
    // Never extend a game deadline, a striped or replicated send, or the
    // deadline of a path already showing trouble.
    if (route.policy.mode != Mode::game && id == choice.primary && choice.reserve && !choice.pool &&
        !choice.backup && !((suspect_ | overdue_) & bit(id)) && path.live && path.loss < 0.05 &&
        path.segment_loss < 0.05 && path.kernel_penalty_ms == 0)
        reserve_rtt = paths_[table_.index(choice.reserve)].rtt_ms;
    return feedback_deadline(path.rtt_ms, cfg_.protocol == Protocol::udp, reserve_rtt);
}

void Forwarder::follow_handoff(Route& route, PathId path) {
    // Only an authenticated, non-duplicate payload arriving after a quiet
    // interval may hint at a return route. An active direction keeps its
    // independent measurements. A peer cannot nominate an arbitrary path.
    if (!idle_ || active_since_tick_ || !path)
        return;
    const auto now = Clock::now();
    select(route, now);
    if (route.choice.reserve == path)
        recover(route, route.choice.primary, now, Trigger::peer);
}

bool Forwarder::recover(Route& route, PathId delayed, Time now, Trigger trigger) {
    if (!bit(delayed))
        return false;
    select(route, now);
    if (!route.choice.primary)
        return false;
    if (route.choice.primary != delayed)
        return true;
    if (!route.choice.reserve)
        return false;
    // One flow's missing receipts do not blacklist a whole server. Both
    // permission and quota checks run again when the new path is selected.
    route.selector.bypass(delayed, now, std::max(Millis{1000}, cfg_.interval * 5));
    select(route, now, trigger);
    if (!route.choice.primary || route.choice.primary == delayed)
        return false;
    // Do not let the just-demoted path become a quiet reserve until
    // a *new* probe confirms it or its normal health horizon expires.
    if (!(suspect_ & bit(delayed))) {
        usage_[table_.index(delayed)].verify_after = ping_;
        suspect_ |= bit(delayed);
    }
    if (trigger == Trigger::peer)
        ++peer_handoffs_;
    else
        ++early_switches_;
    return true;
}

Forwarder::SendResult Forwarder::try_send(Route& route, Kind kind, std::uint64_t serial,
                                          std::span<const Byte> data, PathId reply_on,
                                          bool repair) {
    const bool payload = kind == Kind::data || kind == Kind::datagram ||
                         kind == Kind::datagram_receipt || kind == Kind::fragment;
    const bool optimize = smart(route.policy.mode);
    const bool urgent = kind != Kind::fin && (!payload || route.demand == Demand::interactive);
    const auto priority = !optimize                                 ? Priority::normal
                          : urgent                                  ? Priority::interactive
                          : payload && route.demand == Demand::bulk ? Priority::bulk
                                                                    : Priority::normal;
    const auto size = wire_bytes(overhead + data.size());
    Mask attempted = 0;
    while (remote_) {
        // A quota transition can change a single path into a stripe (or back).
        // Re-evaluate the send plan on every retry and charge only actual copies.
        const bool split = route.choice.pool != 0;
        auto mask = route.choice.mask() & ~attempted;
        if (!split && !attempted && uses_feedback(route.policy.mode) && reply_on &&
            reply_on == route.choice.reserve)
            mask = bit(reply_on);
        if (!mask)
            break;
        if (split) {
            const auto preferred =
                (optimize && (mask & bit(reply_on))) ? reply_on : route.choice.primary;
            const auto id = ((payload && !repair) || !(bit(preferred) & mask))
                                ? route.selector.stripe(paths_, mask, size, optimize)
                                : preferred;
            if (!id)
                break;
            mask = bit(id);
        }
        if (notices_)
            notify_peer(Clock::now());
        // Preflight both copies before sending. An exhausted path can be
        // replaced while the other copy is still eligible for this frame.
        if (!std::has_single_bit(mask)) {
            Mask blocked = 0;
            for (Mask b = mask; b; b &= b - 1) {
                const auto id = static_cast<PathId>(std::countr_zero(b) + 1);
                const auto i = table_.index(id);
                if (!paths_[i].live || !room(i, size + links_[i]->extra()))
                    blocked |= bit(id);
            }
            if (blocked) {
                attempted |= blocked;
                select(route, Clock::now());
                continue;
            }
        }
        attempted |= mask;
        Frame frame{kind, local_, *remote_, route.id, serial, route.policy, {}};
        unsigned sent = 0;
        PathId actual{};
        bool retry = split;
        for (Mask b = mask; b; b &= b - 1) {
            const auto id = static_cast<PathId>(std::countr_zero(b) + 1);
            const auto i = table_.index(id);
            if (paths_[i].live && transmit(i, frame, data, repair, priority)) {
                ++sent;
                actual = id;
            } else if (!eligible(id))
                retry = true;
        }
        if (sent) {
            packets_ += sent;
            if (sent > 1)
                ++copies_;
            return {sent == 1 ? actual : PathId{}, true};
        }
        if (!retry)
            break;
        select(route, Clock::now());
    }
    ++failed_;
    return {};
}

} // namespace flayer
