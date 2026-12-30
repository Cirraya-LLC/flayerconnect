#pragma once

#include "fast.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace flayer {
using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
using Millis = std::chrono::milliseconds;
using Mask = std::uint32_t;
using PathId = std::uint8_t;
using ServiceId = std::uint16_t;
inline constexpr unsigned max_paths = 32;
inline constexpr unsigned max_relay_hops = 6;
constexpr Mask bit(PathId id) {
    return id >= 1 && id <= max_paths ? Mask{1} << (id - 1) : 0;
}

// These numbers are authenticated on the wire. A change in demand never
// changes the policy, the service ID, or the set of authorized paths.
enum class Mode : std::uint8_t {
    best = 1,
    duplicate,
    adaptive,
    stripe,
    economy,
    automatic,
    game,
    bandwidth,
    stable,
    cost
};
constexpr bool uses_feedback(Mode m) {
    return m == Mode::economy || m == Mode::automatic || m == Mode::game || m == Mode::cost;
}
constexpr bool smart(Mode m) {
    return m >= Mode::automatic && m <= Mode::cost;
}
enum class Demand : std::uint8_t;
constexpr const char* mode_name(Mode mode) {
    switch (mode) {
    case Mode::best:
        return "best";
    case Mode::duplicate:
        return "duplicate";
    case Mode::adaptive:
        return "adaptive";
    case Mode::stripe:
        return "stripe";
    case Mode::economy:
        return "economy";
    case Mode::automatic:
        return "auto";
    case Mode::game:
        return "game";
    case Mode::bandwidth:
        return "bandwidth";
    case Mode::stable:
        return "stable";
    case Mode::cost:
        return "cost";
    }
    return "unknown";
}
struct Policy {
    Mode mode = Mode::best;
    Mask allowed = 0;
    ServiceId service = 0;
    bool operator==(const Policy&) const = default;
};

// A received serial can advance the window only after peer authentication.
class ReplayWindow {
public:
    bool admit(std::uint64_t serial);

private:
    fc_window window_{};
};

struct Path {
    PathId id;
    std::string domain;
    unsigned penalty_ms;
    bool live = false;
    double rtt_ms = 0;
    double loss = 0;
    bool standby = false;
    unsigned weight = 1;
    std::string chain{};
    std::vector<std::string> domains{};
    double preference_ms = 0;
    double segment_penalty_ms = 0;
    double segment_loss = 0;
    double kernel_penalty_ms = 0;
    unsigned capacity_kbps = 0, cost = 0;
    unsigned goodput_kbps = 0;
    double jitter_ms = 0;
    std::size_t queue_bytes = 0;
    unsigned speed() const { return capacity_kbps ? capacity_kbps : goodput_kbps; }
    unsigned shared_count(const Path& other) const;
    bool independent(const Path& other) const { return shared_count(other) == 0; }
    double score() const {
        return rtt_ms + (loss > segment_loss ? loss : segment_loss) * 500.0 + penalty_ms +
               preference_ms + segment_penalty_ms + kernel_penalty_ms;
    }
};

// A late answer is useful only once and only within the measurement horizon.
class Health {
public:
    explicit Health(Millis interval) : interval_(interval) {}
    void probe(Path& path, Time now, std::uint64_t serial, bool sent = true);
    bool reply(Path& path, Time now, std::uint64_t serial);
    bool overdue(const Path& path, Time now) const;
    void down(Path& path);

private:
    struct Outstanding {
        std::uint64_t serial = 0;
        Time sent{};
        std::uint64_t tick = 0;
        unsigned horizon = 0;
        bool measure_loss = false;
    };
    unsigned rounds(const Path& path) const;
    // At 50 ms this also covers a one-second discovery window.
    std::array<Outstanding, 20> pending_{};
    Millis interval_;
    std::uint64_t latest_ = 0, tick_ = 0, last_reply_ = 0;
};

struct Choice {
    PathId primary = 0;
    PathId backup = 0;
    Mask pool = 0;
    // Eligible for repair, but never included in the normal transmit mask.
    PathId reserve = 0;
    Mask mask() const { return pool ? pool : bit(primary) | bit(backup); }
    bool operator==(const Choice&) const = default;
};

// Shared across all sessions of a tunnel. Failure domains and path positions
// change only on configuration reload. Probe results update a compact ranking.
class RouteTable {
public:
    void configure(std::span<const Path> paths);
    void rank(std::span<const Path> paths);
    std::size_t index(PathId id) const { return indices_[id - 1]; }

private:
    friend class Selector;
    PathId best(Mask allowed) const;
    Mask least_shared(PathId source, Mask candidates) const;
    alignas(128) std::array<Mask, max_paths> order_{};
    std::array<std::array<Mask, max_relay_hops + 1>, max_paths> overlap_{};
    std::array<double, max_paths> score_{}, loss_{};
    std::array<double, max_paths> latency_{}, bulk_{};
    std::array<unsigned, max_paths> cost_{}, speed_{};
    Mask measured_ = 0;
    std::array<unsigned, max_paths> indices_{};
    Mask live_ = 0, regular_ = 0;
    fc_find_fn find_ = fc_rank_kernel();
};

class Selector {
public:
    Choice select(const RouteTable& paths, Policy policy, Time now, Mask overdue = 0,
                  Demand demand = {});
    Choice select(std::span<const Path> paths, Policy policy, Time now) {
        RouteTable table;
        table.configure(paths);
        table.rank(paths);
        return select(table, policy, now);
    }
    PathId stripe(std::span<const Path> paths, Mask pool, std::size_t bytes, bool by_rate = false);
    void bypass(PathId id, Time now, Millis initial);
    void confirmed(PathId id) {
        if (id == bypass_)
            bypass_ = 0;
    }
    Millis cooldown(Time now) const {
        if (!bypass_ || now >= bypass_until_)
            return {};
        return std::chrono::ceil<Millis>(bypass_until_ - now);
    }
    PathId deferred() const { return bypass_; }
    void drop_credits() {
        credits_.reset();
        stripe_pool_ = 0;
    }
    void protect(Time until) {
        if (until > protect_until_)
            protect_until_ = until;
    }

private:
    PathId optimize(const RouteTable&, Mask, Mode, Demand, Time);
    Mask combine(const RouteTable&, Mask, Mode) const;
    PathId primary_ = 0, bypass_ = 0;
    Demand last_demand_{};
    PathId learning_ = 0;
    Time trial_until_{};
    Mask tried_ = 0;
    std::uint8_t repeats_ = 0;
    Mask stripe_pool_ = 0;
    Time bypass_until_{};
    Time hold_until_{};
    Time protect_until_{};
    // Only flows sending striped data need the per-path counters.
    struct Credits {
        std::array<std::int64_t, max_paths> balance{};
        std::int64_t weight_sum = 0;
    };
    std::unique_ptr<Credits> credits_;
};
} // namespace flayer
