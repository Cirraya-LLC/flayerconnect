#include "security/session_keys.hpp"
#include "security/device.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <source_location>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace {
using namespace flayer;
using namespace std::chrono_literals;
namespace fs = std::filesystem;
using Flight = std::vector<Bytes>;
constexpr Time start = Time{} + 1h;

void require(bool condition, std::source_location where = std::source_location::current()) {
    if (!condition)
        throw std::runtime_error("session keys assertion failed at line " +
                                 std::to_string(where.line()));
}

struct Devices {
    Config entry, exit;
    fs::path other;

    explicit Devices(const fs::path& dir) : other(dir / "third") {
        entry.role = Role::entry;
        exit.role = Role::exit;
        entry.protocol = exit.protocol = Protocol::udp;
        entry.device_key = dir / "entry";
        exit.device_key = dir / "exit";
        entry.peer_key = generate_device_key(exit.device_key);
        exit.peer_key = generate_device_key(entry.device_key);
        generate_device_key(other);
        entry.rekey_seconds = 9;
        exit.rekey_seconds = 5;
    }
};

std::string status(const SessionKeys& keys) {
    std::ostringstream out;
    keys.report(out);
    return out.str();
}

Flight take(SessionKeys& keys, Time now) {
    const auto batch = keys.outgoing(now);
    require(!batch.empty());
    for (const auto& part : batch)
        require(SessionKeys::control(part) && part.size() <= min_record_payload + overhead);
    return {batch.begin(), batch.end()};
}

void deliver(SessionKeys& to, const Flight& records, Time now) {
    // Reorder fragments and duplicate the first one before the rest arrive.
    require(!records.empty());
    require(to.accept(records.back(), now));
    for (auto it = records.rbegin(); it != records.rend(); ++it)
        require(to.accept(*it, now));
}

Bytes seal(const SessionKeys& keys, const Frame& f, Time now) {
    const auto* sender = keys.sender(now);
    require(sender != nullptr);
    return sender->seal(1, f);
}

Frame ping(Epoch source) {
    return {Kind::ping, source, {}, 0, 1, {}, {}};
}

struct Pair {
    Epoch a = random_epoch(), b = random_epoch();
    SessionKeys entry, exit;

    explicit Pair(const Devices& devices) : entry(devices.entry, a), exit(devices.exit, b) {
        require(entry.service_id() == exit.service_id() && !entry.service_id().empty());
    }

    Flight exchange(Time now, Millis delay = 0ms) {
        entry.poll(now);
        auto hello = take(entry, now);
        deliver(exit, hello, now);
        deliver(entry, take(exit, now), now);
        deliver(exit, take(entry, now), now);
        auto probe = ping(b);
        require(entry.open(1, seal(exit, probe, now), now + delay) == probe);
        require(entry.peer() == b && exit.peer() == a);
        return hello;
    }
};

void pending(const Devices& devices) {
    Pair p(devices);
    auto& entry = p.entry;
    auto& exit = p.exit;
    require(!entry.sender(start) && !exit.sender(start));
    require(entry.next_event() <= start && exit.next_event() <= start);
    exit.poll(start);
    auto request = take(exit, start);
    deliver(entry, request, start);
    auto hello = take(entry, start);
    deliver(exit, hello, start);
    auto server = take(exit, start);
    deliver(entry, server, start);
    auto finish = take(entry, start);
    require(finish.size() > 1);
    require(!entry.sender(start) && !exit.sender(start));

    // Lose the tail of Finished. A duplicate server flight cannot promote
    // either endpoint, and the retransmission uses the same TLS transcript.
    require(exit.accept(finish.front(), start));
    require(entry.outgoing(start + 199ms).empty());
    const Time retry = start + 200ms;
    require(entry.next_event() == retry && exit.next_event() == retry);
    deliver(entry, take(exit, retry), retry);
    const auto again = take(entry, retry);
    require(again == finish && !entry.sender(retry) && !exit.sender(retry));
    require(entry.generation() == 0 && exit.generation() == 0);
    deliver(exit, again, retry);
    require(exit.sender(retry) && !entry.sender(retry));
    require(exit.next_event() == retry + 35s && entry.next_event() == retry + 400ms);
    require(exit.peer() == p.a && entry.peer() == Epoch{});

    const auto probe = ping(p.b);
    const auto proof = seal(exit, probe, retry);
    const Frame wrong{Kind::pong, p.b, random_epoch(), 0, 1, {}, {}};
    require(!entry.open(1, seal(exit, wrong, retry), retry));
    require(!entry.open(1, seal(exit, ping(random_epoch()), retry), retry));
    require(!entry.open(2, proof, retry));
    require(!entry.sender(retry) && entry.generation() == 0);
    require(entry.open(1, proof, retry) == probe);
    require(entry.sender(retry) && entry.peer() == p.b);

    const auto later = retry + 1s;
    deliver(exit, hello, later);
    deliver(entry, server, later);
    deliver(exit, finish, later);
    deliver(entry, request, later);
    require(entry.generation() == 1 && exit.generation() == 1);
    require(entry.outgoing(later).empty() && exit.outgoing(later).empty());
    require(status(entry).contains("handshake_retries=1 "));
}

void settings(const Devices& devices) {
    Pair p(devices);
    p.entry.poll(start);
    auto hello = take(p.entry, start);
    auto mismatch = [&](auto change) {
        auto cfg = devices.exit;
        change(cfg);
        SessionKeys receiver(cfg, p.b);
        for (const auto& packet : hello)
            require(!receiver.accept(packet, start));
        require(!receiver.sender(start) && receiver.outgoing(start).empty());
    };
    mismatch([](Config& cfg) {
        cfg.protocol = Protocol::tcp;
        cfg.transport = Protocol::udp;
    });
    mismatch([](Config& cfg) { cfg.transport = Protocol::tcp; });
    mismatch([](Config& cfg) { cfg.role = Role::entry; });
    mismatch([](Config& cfg) { cfg.cipher = Cipher::xsalsa20; });
    mismatch([](Config& cfg) { cfg.services.try_emplace(9); });
    mismatch([&](Config& cfg) { cfg.device_key = devices.other; });
    mismatch([&](Config& cfg) { cfg.peer_key = device_public(devices.other); });
    auto broken = hello.front();
    broken.back() ^= 1U;
    require(!p.exit.accept(broken, start));

    auto numbered = devices;
    // The entry can also be the side that requires more frequent rotation.
    numbered.entry.rekey_seconds = 5;
    numbered.exit.rekey_seconds = 9;
    for (auto* cfg : {&numbered.entry, &numbered.exit}) {
        cfg->protocol = Protocol::tcp;
        cfg->transport = Protocol::udp;
        cfg->cipher = Cipher::xsalsa20;
        cfg->services.try_emplace(9);
    }
    Pair q(numbered);
    q.exchange(start);
    const Frame data{Kind::data, q.a, q.b, 1, 1, {Mode::best, 1, 9}, {1, 2, 3}};
    const auto packet = seal(q.entry, data, start);
    require(q.exit.open(1, packet, start) == data);
    require(!q.entry.open(1, packet, start) && !q.exit.open(2, packet, start));
    require(status(q.entry).contains("rekey_seconds=5 "));
    require(status(q.exit).contains("rekey_seconds=5 "));
    q.exchange(start + 5s);
    require(q.entry.generation() == 2 && q.exit.generation() == 2);
}

void timeout(const Devices& devices) {
    Pair p(devices);
    p.entry.poll(start);
    const auto hello = take(p.entry, start);
    deliver(p.exit, hello, start);
    deliver(p.entry, take(p.exit, start), start);
    const auto finish = take(p.entry, start);
    const auto deadline = start + 10s;
    deliver(p.exit, finish, deadline);
    for (auto* keys : {&p.entry, &p.exit}) {
        keys->poll(deadline);
        require(!keys->sender(deadline));
        require(status(*keys).contains("handshake_failures=1"));
        keys->poll(deadline + 249ms);
        require(keys->outgoing(deadline + 249ms).empty());
    }
    require(p.exchange(deadline + 250ms) != hello);
    require(p.entry.generation() == 1 && p.exit.generation() == 1);
}

void rotation(const Devices& devices) {
    Pair p(devices);
    p.exchange(start);
    const auto id = p.entry.service_id();
    const Frame up{Kind::datagram, p.a, p.b, 7, 1, {Mode::best, 1}, {1, 2}};
    const Frame down{Kind::datagram, p.b, p.a, 8, 1, {Mode::best, 1}, {3, 4}};
    const auto old_up = seal(p.entry, up, start);
    const auto old_down = seal(p.exit, down, start);
    const auto when = start + 5s;
    p.entry.poll(when - 1ms);
    require(p.entry.outgoing(when - 1ms).empty());
    p.entry.poll(when);
    deliver(p.exit, take(p.entry, when), when);
    deliver(p.entry, take(p.exit, when), when);
    require(p.exit.open(1, seal(p.entry, up, when), when) == up);
    deliver(p.exit, take(p.entry, when), when);

    // The client still transmits with the old key. Receiving an old record
    // cannot confirm delivery of its new Finished.
    require(p.exit.generation() == 2 && p.entry.generation() == 1);
    require(p.entry.open(1, old_down, when) == down && p.entry.generation() == 1);
    require(p.exit.open(1, seal(p.entry, up, when), when) == up);
    const auto confirmed = when + 400ms;
    const auto fresh_down = seal(p.exit, down, confirmed);
    require(p.entry.open(1, fresh_down, confirmed) == down);
    require(p.entry.generation() == 2);
    require(p.entry.service_id() == id && p.exit.service_id() == id);
    const auto fresh_up = seal(p.entry, up, confirmed);
    for (auto* keys : {&p.entry, &p.exit}) {
        require(status(*keys).contains("rotations=1 "));
        require(status(*keys).contains("rekey_seconds=5 "));
    }

    require(p.exit.next_event() == when + 3s);
    require(p.entry.next_event() == confirmed + 3s);
    // Retirement is measured from each local installation, independently.
    require(p.exit.open(1, old_up, when + 2999ms) == up);
    require(!p.exit.open(1, old_up, when + 3s));
    require(p.entry.open(1, old_down, confirmed + 2999ms) == down);
    require(!p.entry.open(1, old_down, confirmed + 3s));
    const auto after = confirmed + 4s;
    p.entry.poll(after);
    p.exit.poll(after);
    require(p.entry.next_event() == confirmed + 5s && p.exit.next_event() == when + 35s);
    require(!p.exit.open(1, old_up, after) && !p.entry.open(1, old_down, after));
    require(p.exit.open(1, fresh_up, after) == up && p.entry.open(1, fresh_down, after) == down);
}

void expiration(const Devices& devices) {
    Pair p(devices);
    auto hello = p.exchange(start);
    const auto until = start + 5s + 30s;
    const auto old = seal(p.entry, ping(p.a), start);
    require(p.exit.open(1, old, until - 1ms) == ping(p.a));
    require(!p.exit.open(1, old, until) && !p.exit.accept(hello.front(), until));
    for (auto* keys : {&p.entry, &p.exit}) {
        require(!keys->expired(until - 1ms) && keys->sender(until - 1ms));
        require(keys->expired(until) && !keys->sender(until));
    }
    p.a = random_epoch();
    p.b = random_epoch();
    p.entry.expire(p.a);
    p.exit.expire(p.b);
    for (auto* keys : {&p.entry, &p.exit}) {
        require(!keys->sender(until) && !keys->expired(until) && keys->peer() == Epoch{});
        require(status(*keys).contains("expirations=1 "));
    }
    // The previous Hello can still be in a relay queue after both sides
    // discard the expired traffic keys and pick a new process epoch.
    deliver(p.exit, hello, until);
    require(p.exit.outgoing(until).empty());
    require(p.exchange(until) != hello);
    require(p.entry.generation() == 2 && p.exit.generation() == 2);
    require(!p.exit.open(1, old, until));

    // When the confirmation was delayed the exit expires first. Its old
    // peer can still initiate a *new* handshake in the same process epoch.
    Pair skew(devices);
    auto first = skew.exchange(start, 500ms);
    require(skew.exit.expired(until) && !skew.entry.expired(until));
    skew.b = random_epoch();
    skew.exit.expire(skew.b);
    deliver(skew.exit, first, until);
    require(skew.exit.outgoing(until).empty());
    require(skew.exchange(until) != first);

    // A late successful rotation cannot extend the previous key's hard limit.
    Pair late(devices);
    late.exchange(start);
    const auto prior = seal(late.entry, ping(late.a), start);
    late.exchange(until - 1s);
    require(late.exit.open(1, prior, until - 1ms) == ping(late.a));
    require(!late.exit.open(1, prior, until) && late.exit.sender(until));
}

void revoke(const Devices& devices) {
    Pair p(devices);
    p.exit.poll(start);
    auto request = take(p.exit, start);
    auto hello = p.exchange(start);
    const auto up = seal(p.entry, ping(p.a), start);
    const auto down = seal(p.exit, ping(p.b), start);
    require(!p.entry.replacement(devices.entry, random_epoch()));
    auto cfg = devices.entry;
    cfg.device_key += ".missing";
    cfg.peer_key = "revoked";
    auto revoked = p.entry.replacement(cfg, random_epoch());
    require(revoked && !revoked->sender(start) && !revoked->open(1, down, start));
    require(status(*revoked).contains("state=revoked "));
    require(!revoked->accept(request.front(), start));
    revoked->poll(start);
    require(revoked->outgoing(start).empty() && revoked->next_event() == Time::max());
    require(!revoked->replacement(cfg, random_epoch()));
    cfg = devices.entry;
    cfg.device_key = devices.other;
    bool refused = false;
    try {
        revoked->replacement(cfg, random_epoch());
    } catch (const std::runtime_error&) {
        refused = true;
    }
    require(refused);
    const auto fresh = random_epoch();
    auto restored = revoked->replacement(devices.entry, fresh);
    require(restored && !restored->sender(start) && !restored->open(1, down, start));
    restored->poll(start);
    deliver(p.exit, take(*restored, start), start);
    deliver(*restored, take(p.exit, start), start);
    deliver(p.exit, take(*restored, start), start);
    require(p.exit.peer() == fresh && !p.exit.open(1, up, start));
    require(restored->open(1, seal(p.exit, ping(p.b), start), start) == ping(p.b));
    require(restored->generation() == 2 && restored->service_id() == p.entry.service_id());
    require(!restored->open(1, down, start));
    deliver(p.exit, hello, start + 1s);
    require(p.exit.outgoing(start + 1s).empty());
}

void legacy(const fs::path& key) {
    generate_key(key);
    Config cfg;
    cfg.key = key;
    cfg.protocol = Protocol::udp;
    cfg.role = Role::entry;
    const auto a = random_epoch();
    SessionKeys entry(cfg, a);
    cfg.role = Role::exit;
    SessionKeys exit(cfg, random_epoch());
    require(entry.sender() && exit.sender() && entry.service_id() == exit.service_id());
    const auto later = start + 48h;
    entry.poll(later);
    require(!entry.expired(later) && entry.outgoing(later).empty());
    require(exit.open(1, seal(entry, ping(a), later), later) == ping(a));
    require(status(entry).contains("mode=psk state=static "));
}

void delayed(const Devices& devices) {
    Pair p(devices);
    const auto first = p.exchange(start);
    p.exchange(start + 5s);
    // A delayed duplicate from the previous generation cannot occupy the
    // next handshake slot or change the active key.
    deliver(p.exit, first, start + 6s);
    require(p.exit.outgoing(start + 6s).empty());
    require(p.exit.generation() == 2 && status(p.exit).contains("state=active "));
    p.exchange(start + 10s);
    require(p.entry.generation() == 3 && p.exit.generation() == 3);
    deliver(p.exit, first, start + 11s);
    require(p.exit.outgoing(start + 11s).empty());
    p.exchange(start + 15s);
    require(p.entry.generation() == 4 && p.exit.generation() == 4);
}
} // namespace

int main() {
    if (sodium_init() < 0)
        return 1;
    char path[] = "/tmp/flayer-session-XXXXXX";
    if (!mkdtemp(path))
        return 1;
    fs::path dir;
    bool passed = false;
    try {
        dir = path;
        const Devices devices(dir);
        pending(devices);
        settings(devices);
        timeout(devices);
        rotation(devices);
        expiration(devices);
        revoke(devices);
        delayed(devices);
        legacy(dir / "psk");
        passed = true;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
    }
    std::error_code error;
    fs::remove_all(dir, error);
    return passed && !error ? 0 : 1;
}
