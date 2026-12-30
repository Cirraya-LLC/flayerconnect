#include "flayer/route.h"

#include "demand.hpp"

#include <array>
#include <new>
#include <utility>

using namespace flayer;

static_assert(FLAYER_MAX_PATHS == max_paths);
static_assert(FLAYER_INTERACTIVE == static_cast<int>(Demand::interactive) &&
              FLAYER_BALANCED == static_cast<int>(Demand::balanced) &&
              FLAYER_BULK == static_cast<int>(Demand::bulk));

struct flayer_table {
    std::vector<Path> paths;
    std::array<uint32_t, max_paths> domains{};
    RouteTable routes;
};

struct flayer_flow {
    explicit flayer_flow(Mode m) : mode(m) {}
    Mode mode;
    Selector selector;
    DemandTracker tracker;
    uint64_t last_ms = 0;
};

namespace {
// Keep the C ABI independent of changes to internal enum layout.
constexpr std::array modes{Mode::best,    Mode::duplicate, Mode::adaptive, Mode::stripe,
                           Mode::economy, Mode::automatic, Mode::game,     Mode::bandwidth,
                           Mode::stable,  Mode::cost};
bool valid(const flayer_path& path) {
    return !(path.flags & ~uint32_t{FLAYER_UP | FLAYER_STANDBY}) && path.weight <= 1000 &&
           path.loss_ppm <= 1000000 && path.capacity_kbps <= 1000000000 && path.cost <= 1000000 &&
           path.penalty_ms <= 60000;
}
void measure(Path& path, const flayer_path& src) {
    path.live = (src.flags & FLAYER_UP) != 0;
    path.standby = (src.flags & FLAYER_STANDBY) != 0;
    path.weight = src.weight ? src.weight : 1;
    path.rtt_ms = src.rtt_us / 1000.0;
    path.jitter_ms = src.jitter_us / 1000.0;
    path.loss = src.loss_ppm / 1000000.0;
    path.capacity_kbps = src.capacity_kbps;
    path.cost = src.cost;
    path.queue_bytes = src.queue_bytes;
    path.penalty_ms = src.penalty_ms;
}

bool valid_time(const flayer_flow* flow, uint64_t ms) {
    // Leave headroom for internal timeouts even with a nanosecond clock.
    return flow && ms >= flow->last_ms && ms <= (UINT64_C(1) << 42);
}
Time instant(uint64_t ms) {
    return Time{Millis{static_cast<Millis::rep>(ms)}};
}

Demand classify(const flayer_flow& f, Time now) {
    if (f.mode == Mode::automatic)
        return f.tracker.current(now);
    if (f.mode == Mode::bandwidth)
        return Demand::bulk;
    return f.mode == Mode::game ? Demand::interactive : Demand::balanced;
}
} // namespace

extern "C" {
uint32_t flayer_route_abi(void) {
    return FLAYER_ROUTE_ABI;
}
flayer_table* flayer_table_create(void) {
    try {
        return new flayer_table;
    } catch (...) {
        return nullptr;
    }
}
void flayer_table_destroy(flayer_table* table) {
    delete table;
}
int flayer_table_replace(flayer_table* table, const flayer_path* paths, size_t count) {
    if (!table || count > max_paths || (count && !paths))
        return FLAYER_INVALID;
    Mask seen = 0;
    bool changed = table->paths.size() != count;
    for (size_t i = 0; i < count; ++i) {
        const auto& p = paths[i];
        const auto b = flayer_path_bit(p.id);
        if (!b || (b & seen) || !valid(p))
            return FLAYER_INVALID;
        seen |= b;
        changed = changed || table->paths[i].id != p.id || table->domains[i] != p.domain;
    }
    try {
        if (changed) {
            flayer_table next;
            next.paths.reserve(count);
            for (size_t i = 0; i < count; ++i) {
                const auto& p = paths[i];
                next.domains[i] = p.domain;
                next.paths.push_back({static_cast<PathId>(p.id), std::to_string(p.domain), 0});
                measure(next.paths.back(), p);
            }
            next.routes.configure(next.paths);
            next.routes.rank(next.paths);
            *table = std::move(next);
        } else {
            // No allocation or domain comparisons on a telemetry refresh.
            for (size_t i = 0; i < count; ++i)
                measure(table->paths[i], paths[i]);
            table->routes.rank(table->paths);
        }
        return FLAYER_OK;
    } catch (const std::bad_alloc&) {
        return FLAYER_NO_MEMORY;
    } catch (...) {
        return FLAYER_INTERNAL;
    }
}

flayer_flow* flayer_flow_create(uint32_t mode) {
    if (mode == 0 || mode > modes.size())
        return nullptr;
    return new (std::nothrow) flayer_flow(modes[mode - 1]);
}
void flayer_flow_destroy(flayer_flow* flow) {
    delete flow;
}
int flayer_flow_select(flayer_flow* flow, const flayer_table* table, uint64_t now_ms,
                       uint32_t allowed, uint32_t overdue, uint32_t payload_bytes,
                       uint32_t frame_bytes, flayer_decision* out) {
    if (!out)
        return FLAYER_INVALID;
    *out = {};
    if (!valid_time(flow, now_ms) || !table || !frame_bytes || frame_bytes > 1048576 ||
        payload_bytes > frame_bytes)
        return FLAYER_INVALID;
    try {
        const auto now = instant(now_ms);
        flow->last_ms = now_ms;
        if (flow->mode == Mode::automatic)
            flow->tracker.observe(payload_bytes, now);
        const auto demand = classify(*flow, now);
        const auto choice =
            flow->selector.select(table->routes, {flow->mode, allowed}, now, overdue, demand);
        if (!choice.primary)
            return FLAYER_NO_ROUTE;
        const auto mask = choice.pool ? bit(flow->selector.stripe(table->paths, choice.pool,
                                                                  frame_bytes, smart(flow->mode)))
                                      : choice.mask();
        *out = {mask, choice.primary, choice.reserve, choice.pool, static_cast<uint32_t>(demand)};
        return FLAYER_OK;
    } catch (const std::bad_alloc&) {
        return FLAYER_NO_MEMORY;
    } catch (...) {
        return FLAYER_INTERNAL;
    }
}
int flayer_flow_feedback(flayer_flow* flow, uint64_t now_ms, uint32_t path_id, uint32_t retry_ms) {
    if (!valid_time(flow, now_ms) || !uses_feedback(flow->mode) || !flayer_path_bit(path_id) ||
        retry_ms > 30000)
        return FLAYER_INVALID;
    const auto id = static_cast<PathId>(path_id);
    flow->last_ms = now_ms;
    if (retry_ms)
        flow->selector.bypass(id, instant(now_ms), Millis{retry_ms});
    else
        flow->selector.confirmed(id);
    return FLAYER_OK;
}
}
