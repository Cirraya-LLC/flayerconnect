#include "routing/demand.hpp"
#include "transport/delivery.hpp"
#include "transport/output_queue.hpp"

#include <cstdlib>
#include <iostream>
#include <limits>
#include <source_location>
#include <string_view>

namespace {
using namespace flayer;
using namespace std::chrono_literals;

void expect(const DemandTracker& tracker, Time now, Demand expected, std::string_view reason,
            std::source_location where = std::source_location::current()) {
    const auto actual = tracker.current(now);
    if (actual != expected || tracker.reason(now) != reason) {
        std::cerr << "line " << where.line() << " expected " << demand_name(expected) << "/"
                  << reason << ", got " << demand_name(actual) << "/" << tracker.reason(now)
                  << '\n';
        std::exit(1);
    }
}

void interactive() {
    DemandTracker tracker;
    Time now{};
    expect(tracker, now, Demand::interactive, "startup");
    tracker.observe(0, now);
    expect(tracker, now, Demand::interactive, "small");
    tracker.observe(std::numeric_limits<std::size_t>::max(), now);
    expect(tracker, now, Demand::interactive, "small");
    // Fast input with occasional larger state updates.
    for (int i = 1; i <= 2000; ++i) {
        now += 8ms;
        tracker.observe(i % 50 ? 400 : 1100, now);
        expect(tracker, now, Demand::interactive, "small");
    }
    // Summing individually truncated gaps would turn this into a bulk flow.
    for (int i = 0; i < 10000; ++i) {
        now += 750us;
        tracker.observe(100, now);
        expect(tracker, now, Demand::interactive, "small");
    }
}

void duplex() {
    const Time now{};
    DemandTracker up, down;
    for (int i = 0; i < 8; ++i) {
        up.observe(72, now);
        down.observe(16384, now);
        if (i == 0)
            expect(down, now, Demand::interactive, "small");
        if (i == 1)
            expect(down, now, Demand::balanced, "mixed");
    }
    expect(up, now, Demand::interactive, "small");
    expect(down, now, Demand::bulk, "sustained");
    expect(down, now + 500ms, Demand::bulk, "sustained");
    expect(down, now + 700ms, Demand::balanced, "mixed");
    // An observation following a pause must see the same decay as a status
    // query, including when no route-selection tick ran during the pause.
    auto paused = down;
    paused.observe(16384, now + 700ms);
    expect(paused, now + 700ms, Demand::balanced, "mixed");
    for (int i = 1; i <= 100; ++i)
        down.observe(100, now + 10ms * i);
    expect(down, now + 1s, Demand::interactive, "small");
    expect(down, now + 2s, Demand::interactive, "idle");
    down.observe(16384, now + 2s);
    expect(down, now + 2s, Demand::interactive, "small");
}

void rates() {
    DemandTracker fast, fragmented, stream, sparse;
    for (int i = 0; i < 100; ++i)
        fast.observe(1024, Time{} + i * 5ms);
    expect(fast, Time{} + 500ms, Demand::bulk, "sustained");
    for (int i = 0; i < 800; ++i)
        fragmented.observe(400, Time{} + i * 375us);
    expect(fragmented, Time{} + 300ms, Demand::bulk, "sustained");
    for (int i = 0; i < 300; ++i) {
        stream.observe(1024, Time{} + i * 16ms);
        sparse.observe(1024, Time{} + i * 50ms);
    }
    expect(stream, Time{} + 4800ms, Demand::bulk, "sustained");
    expect(sparse, Time{} + 15s, Demand::interactive, "small");
    // Silence resets even a saturated history, including before the next send.
    expect(fragmented, Time{} + 1300ms, Demand::interactive, "idle");
    fragmented.observe(80, Time{} + 1300ms);
    expect(fragmented, Time{} + 1300ms, Demand::interactive, "small");
}
void require(bool ok, std::source_location where = std::source_location::current()) {
    if (!ok) {
        std::cerr << "scheduling check failed at line " << where.line() << '\n';
        std::exit(1);
    }
}

void feedback() {
    DeliveryRate delivery;
    Time now = Time{} + 1s;
    require(!delivery.confirm(32768, now + 1ms, now));
    require(!delivery.confirm(32768, now - 5s, now));
    require(!delivery.confirm(0, now, now));
    // Simulate one 16-segment flight every 100 ms. Repeated cumulative
    // acknowledgements must not charge one RTT for each pair of segments.
    for (int flight = 0; flight < 15; ++flight) {
        now += 100ms;
        for (int i = 0; i < 16; ++i)
            delivery.confirm(16384, now - 100ms, now + i * 100us);
    }
    const auto kbps = delivery.rate(now + 2ms);
    require(kbps > 19000 && kbps < 23000);
    require(delivery.rate(now + 31s) == 0);
    require(delivery.confirm(32768, now + 31s, now + 32s));
    require(delivery.rate(now + 32s) == 262);
}

void schedule() {
    std::array<Path, 3> links{Path{1, "a", 0, true, 10}, Path{2, "b", 0, true, 50},
                              Path{32, "c", 0, true, 12}};
    auto& [near, wide, spare] = links;
    near.capacity_kbps = 2000;
    wide.capacity_kbps = 80000;
    spare.capacity_kbps = 90000;
    spare.standby = true;
    const Mask all = bit(1) | bit(2) | bit(32);
    Time now{};
    RouteTable routes;
    routes.configure(links);
    Selector flow;
    auto pick = [&](Demand d, Mask allowed, Mode mode = Mode::automatic) {
        routes.rank(links);
        return flow.select(routes, {mode, allowed}, now, 0, d);
    };
    require(pick(Demand::interactive, all).mask() == bit(1));
    require(pick(Demand::bulk, all).mask() == bit(2));
    require(pick(Demand::bulk, bit(1) | bit(32)).mask() == bit(1));
    require(pick(Demand::interactive, bit(32)).mask() == bit(32));
    require(pick(Demand::interactive, 0).mask() == 0);
    now += 2s;
    wide.rtt_ms = 16;
    wide.capacity_kbps = 2000;
    require(pick(Demand::bulk, all).pool == (bit(1) | bit(2)));
    wide.cost = 100;
    require(pick(Demand::bulk, all).mask() == bit(1));
    wide.capacity_kbps = 0;
    require(pick(Demand::bulk, all).mask() == bit(1));
    wide.cost = 0;
    require(pick(Demand::bulk, all).mask() == bit(2));
    wide.cost = 100;
    require(pick(Demand::bulk, all).mask() == bit(1));
    near.loss = 0.06;
    wide.penalty_ms = 80;
    require(pick(Demand::interactive, all).backup == 2);
    wide.domain = near.domain;
    routes.configure(links);
    require(!pick(Demand::interactive, all).backup);
    require(pick(Demand::bulk, all, Mode::stable).mask() == bit(1));
    near.live = wide.live = false;
    require(pick(Demand::bulk, all).mask() == bit(32));
}

void queues() {
    OutputQueue queue;
    Bytes first(3, 1), second(3, 2);
    const auto* active = first.data();
    require(queue.try_push(first, Priority::bulk));
    require(queue.try_push(second, Priority::normal));
    for (int i = 0; i < 9; ++i) {
        Bytes urgent(3, 3);
        require(queue.try_push(urgent, Priority::interactive));
    }
    require(queue.front().data() == active && queue.complete()[0] == 1);
    for (int i = 0; i < 8; ++i)
        require(queue.complete()[0] == 3);
    require(queue.complete()[0] == 2 && queue.complete()[0] == 3);
    require(queue.empty());
    Bytes bulk(OutputQueue::capacity - OutputQueue::reserve), reserved(OutputQueue::reserve);
    Bytes pending(1, 42);
    const auto* storage = pending.data();
    require(queue.try_push(bulk, Priority::bulk));
    require(!queue.try_push(pending, Priority::bulk));
    require(pending.data() == storage && pending == Bytes(1, 42));
    require(queue.try_push(reserved, Priority::interactive));
    require(!queue.try_push(pending, Priority::interactive));
    require(pending.data() == storage && pending == Bytes(1, 42));
    require(queue.bytes() == OutputQueue::capacity);
}

void deadlines() {
    require(feedback_deadline(30, false) == 61ms);
    require(feedback_deadline(30, true) == 90ms);
    require(feedback_deadline(30, false, 80) == 61ms);
    require(feedback_deadline(30, true, 140) == 100ms);
    require(feedback_deadline(30, false, 300) == 111ms);
    require(feedback_deadline(30, true, 300) == 140ms);
    require(feedback_deadline(300, true, 30) == 495ms);
    require(feedback_deadline(590, true, 1800) == 950ms);
    require(feedback_deadline(610, true, 1800) == 960ms);
    require(feedback_deadline(610, false, 1800) == 981ms);
    require(feedback_deadline(0, false) == 60ms);
    require(feedback_deadline(3000, false, 12000) == 4000ms);
}
} // namespace

int main() {
    interactive();
    duplex();
    rates();
    feedback();
    schedule();
    deadlines();
    queues();
}
