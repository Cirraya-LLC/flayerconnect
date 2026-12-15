#pragma once

#include "routing.hpp"

#include <cstddef>
#include <cstdint>

namespace flayer {
enum class Demand : std::uint8_t { interactive, balanced, bulk };

constexpr const char* demand_name(Demand demand) {
    switch (demand) {
    case Demand::interactive:
        return "interactive";
    case Demand::balanced:
        return "balanced";
    case Demand::bulk:
        return "bulk";
    }
    return "unknown";
}

// One tracker per sending direction. Feed only original application reads,
// so a download's replies, transport ACKs and repairs cannot promote its requests.
class DemandTracker {
public:
    void observe(std::size_t bytes, Time now);
    Demand current(Time now) const;
    const char* reason(Time now) const;

private:
    using Tick = std::chrono::time_point<Clock, Millis>;
    struct Pressure {
        std::uint32_t sizable{}, total{};
        Demand classify(Demand previous) const;
    };
    Pressure remaining(Tick now) const;

    Tick last_{};
    Pressure pressure_{};
    Demand demand_ = Demand::interactive;
    bool started_ = false;
};
} // namespace flayer
