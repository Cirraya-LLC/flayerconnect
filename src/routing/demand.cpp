#include "demand.hpp"

#include <algorithm>

namespace flayer {
namespace {
using namespace std::chrono_literals;
constexpr auto idle = 1s;
constexpr unsigned kib = 1024;
constexpr auto max_sample = std::size_t{16} * kib;
constexpr unsigned sizable_limit = 56 * kib;
constexpr unsigned total_limit = 192 * kib;

std::uint32_t drain(std::uint32_t value, std::uint32_t decay) {
    return value > decay ? value - decay : 0;
}
} // namespace

Demand DemandTracker::Pressure::classify(Demand previous) const {
    // Lower release thresholds keep a short pause in a transfer from
    // bouncing it between paths. Both counters saturate at their entry limits.
    if (sizable >= sizable_limit || total >= total_limit ||
        (previous == Demand::bulk && (sizable >= 24 * kib || total >= 64 * kib)))
        return Demand::bulk;
    if (sizable >= 24 * kib || total >= 96 * kib ||
        (previous != Demand::interactive && (sizable >= 12 * kib || total >= 48 * kib)))
        return Demand::balanced;
    return Demand::interactive;
}

DemandTracker::Pressure DemandTracker::remaining(Tick now) const {
    if (!started_ || now <= last_)
        return pressure_;
    const auto elapsed = now - last_;
    if (elapsed >= idle)
        return {};
    const auto ms = static_cast<std::uint32_t>(elapsed.count());
    // Large chunks build pressure at streaming rates. A separate, faster
    // drain still recognizes heavily fragmented transfers at high throughput.
    return {drain(pressure_.sizable, 48 * ms), drain(pressure_.total, 192 * ms)};
}

void DemandTracker::observe(std::size_t bytes, Time now) {
    // Round absolute timestamps so a run of sub-millisecond gaps still ages.
    const auto tick = std::chrono::time_point_cast<Millis>(now);
    pressure_ = remaining(tick);
    const auto prior = pressure_.classify(demand_);
    // One coalesced read alone should never cost a flow its fast start.
    const auto sample = static_cast<std::uint32_t>(std::min(bytes, max_sample));
    if (sample >= 512)
        pressure_.sizable = std::min(sizable_limit, pressure_.sizable + sample);
    pressure_.total = std::min(total_limit, pressure_.total + sample);
    demand_ = pressure_.classify(prior);
    if (!started_ || tick > last_)
        last_ = tick;
    started_ = true;
}

Demand DemandTracker::current(Time now) const {
    return remaining(std::chrono::time_point_cast<Millis>(now)).classify(demand_);
}

const char* DemandTracker::reason(Time now) const {
    if (!started_)
        return "startup";
    const auto tick = std::chrono::time_point_cast<Millis>(now);
    if (tick - last_ >= idle)
        return "idle";
    switch (remaining(tick).classify(demand_)) {
    case Demand::interactive:
        return "small";
    case Demand::balanced:
        return "mixed";
    case Demand::bulk:
        return "sustained";
    }
    return "unknown";
}
} // namespace flayer
