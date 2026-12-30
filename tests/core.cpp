#include "config/config.hpp"
#include "routing/drill.hpp"
#include "routing/rate.hpp"
#include "routing/routing.hpp"
#include "security/wire.hpp"
#include "topology/mesh.hpp"

#include <sodium.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace {
using namespace flayer;
namespace fs = std::filesystem;

#define CHECK(...)                                                                                 \
    do {                                                                                           \
        if (!(__VA_ARGS__))                                                                        \
            throw std::runtime_error(std::string("line ") + std::to_string(__LINE__) + ": " +      \
                                     #__VA_ARGS__);                                                \
    } while (false)

template <class F> void rejects(F test) {
    try {
        test();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error("invalid input was accepted");
}

void payload_rates() {
    Config entry;
    entry.role = Role::entry;
    entry.protocol = Protocol::udp;
    entry.rates[7] = {1, 0};
    entry.rates[8] = {64, 0, 1};
    const auto a = parse_ip("127.0.0.1");
    const auto b = parse_ip("::1");
    const Time t{};
    PayloadRates rates;
    rates.configure(entry, t);
    CHECK(rates.admit(7, a, max_datagram_payload, t).ready == t);
    CHECK(rates.admit(7, b, 512, t).ready == t + Millis{500});
    CHECK(rates.admit(7, a, 0, t).ready == t);
    CHECK(rates.admit(8, a, max_datagram_payload, t).ready == t);
    // A denied upload must leave the service's remaining credit for others.
    CHECK(rates.admit(8, a, max_datagram_payload, t).ready > t);
    CHECK(rates.admit(8, b, max_datagram_payload, t).ready == t);
    rates.configure(entry, t + Millis{250});
    CHECK(rates.admit(7, a, 512, t + Millis{250}).ready == t + Millis{500});
    CHECK(rates.admit(7, a, 512, t + Millis{500}).ready == t + Millis{500});
    CHECK(rates.admit(8, a, max_datagram_payload, t + Millis{500}).ready > t + Millis{500});
    entry.rates.clear();
    rates.configure(entry, t + Millis{500});
    CHECK(rates.empty());

    // Fill the source table at a fixed time. Exhaustion may not create a
    // fresh burst, and idle entries should eventually be reusable.
    entry.rates[9] = {0, 0, 1};
    rates.configure(entry, t);
    for (unsigned i = 1; i <= 4096; ++i)
        CHECK(rates.admit(9, asio::ip::address_v4(i), 1, t).ready == t);
    CHECK(rates.admit(9, a, 1, t).ready == Time::max());
    // An active bucket must not be evicted just because its original
    // replenishment deadline has arrived. The other 4095 have refilled.
    CHECK(rates.admit(9, asio::ip::address_v4(1), 1000, t).ready == t);
    const auto soon = t + Millis{2};
    CHECK(rates.admit(9, a, 1, soon).ready == soon);
    CHECK(rates.admit(9, asio::ip::address_v4(1), 1000, soon).ready > soon);
    CHECK(rates.admit(9, b, 1, soon).ready == soon);
    std::ostringstream report;
    rates.report(report);
    CHECK(report.str().contains("source_overflow=1"));
    CHECK(!report.str().contains("127.0.0.1"));

    // Even an idle connection starts with at most one burst. Service and
    // per-source credit refill together, including after a live reduction.
    Config slow;
    slow.role = Role::entry;
    slow.protocol = Protocol::tcp;
    slow.rates[4] = {1, 0, 1};
    PayloadRates changed;
    changed.configure(slow, t);
    const auto chunk = changed.chunk(4, tcp_chunk);
    CHECK(chunk == 51);
    const auto idle = t + Millis{5000};
    CHECK(changed.admit(4, a, chunk, idle).ready == idle);
    const auto due = changed.admit(4, a, chunk, idle).ready;
    CHECK(due > idle + Millis{49} && due <= idle + Millis{50});
    changed.configure(slow, idle + Millis{20});
    CHECK(changed.admit(4, a, chunk, due).ready == due);
    slow.rates[4] = {4, 0, 2};
    changed.configure(slow, due);
    CHECK(changed.chunk(4, tcp_chunk) == 102);
    CHECK(changed.chunk(4, 15) == 15);
    CHECK(changed.admit(4, a, 102, due).ready > due);
    CHECK(changed.admit(4, a, 102, due + Millis{50}).ready == due + Millis{50});
}

void replay() {
    ReplayWindow w;
    CHECK(!w.admit(0));
    CHECK(w.admit(7));
    CHECK(w.admit(5));
    CHECK(!w.admit(5));
    CHECK(w.admit(8198));
    CHECK(!w.admit(7));
    CHECK(!w.admit(6));
    CHECK(w.admit(8));
    CHECK(w.admit(std::numeric_limits<std::uint64_t>::max()));
    CHECK(!w.admit(8198));
    CHECK(!w.admit(1));
    CHECK(bit(0) == 0 && bit(32) == 0x80000000u && bit(33) == 0);
}

void routing() {
    {
        std::array<Path, 3> sparse{
            {{32, "A", 0, true, 4}, {9, "B", 0, true, 4}, {20, "A", 0, true, 1}}};
        RouteTable table;
        table.configure(sparse);
        table.rank(sparse);
        Selector stream;
        const Policy all{Mode::duplicate, UINT32_MAX};
        CHECK(stream.select(table, all, Time{}) == Choice{20, 9});
        CHECK(table.index(32) == 0 && table.index(9) == 1);
        sparse[2].live = false;
        table.rank(sparse);
        CHECK(stream.select(table, all, Time{}) == Choice{9, 32});
        sparse[0].id = 9;
        rejects([&] { table.configure(sparse); });
        sparse[0].id = 0;
        rejects([&] { table.rank(sparse); });
    }
    const Time t{};
    const Policy dup{Mode::duplicate, 7};
    Selector s;
    std::array<Path, 3> p{{{1, "a", 0, true, 10}, {2, "a", 0, true, 11}, {3, "b", 0, true, 50}}};
    CHECK(s.select(p, dup, t) == Choice{1, 3});
    p[1].rtt_ms = 1;
    CHECK(s.select(p, dup, t + Millis{900}) == Choice{1, 3});
    CHECK(s.select(p, dup, t + Millis{1100}) == Choice{2, 3});
    CHECK(s.select(p, {Mode::duplicate, 1}, t + Millis{1101}) == Choice{1, 0});
    p[0].live = false;
    CHECK(s.select(p, {Mode::duplicate, 1}, t + Millis{1102}) == Choice{});
    CHECK(s.select(p, dup, t + Millis{1103}) == Choice{2, 3});
    p[1].live = false;
    CHECK(s.select(p, dup, t + Millis{1104}) == Choice{3, 0});
    p[0].live = true;
    p[0].penalty_ms = 39;
    CHECK(s.select(p, dup, t + Millis{2200}) == Choice{3, 1});
    p[0].penalty_ms = 0;
    const Policy adaptive{Mode::adaptive, 7};
    CHECK(s.select(p, adaptive, t + Millis{2300}) == Choice{1, 3});
    CHECK(s.select(p, adaptive, t + Millis{3500}) == Choice{1, 0});
    p[0].loss = 0.06;
    CHECK(s.select(p, adaptive, t + Millis{3600}) == Choice{1, 3});
    CHECK(s.select(p, {Mode::best, 7}, t + Millis{3600}) == Choice{1, 0});
    p[0].loss = 0.9;
    CHECK(s.select(p, {Mode::best, 7}, t + Millis{4600}) == Choice{3, 0});
    p[0].loss = 0;
    p[0].standby = true;
    CHECK(s.select(p, dup, t + Millis{5700}) == Choice{3, 0});
    CHECK(s.select(p, {Mode::duplicate, 1}, t + Millis{5701}) == Choice{1, 0});
    p[2].live = false;
    CHECK(s.select(p, dup, t + Millis{5702}) == Choice{1, 0});
    p[2].live = true;
    CHECK(s.select(p, dup, t + Millis{5703}) == Choice{3, 0});
    const Policy split{Mode::stripe, 7};
    CHECK(s.select(p, split, t).pool == bit(3));
    p[0].standby = false;
    p[1].live = true;
    p[1].weight = 2;
    CHECK(s.select(p, split, t).pool == 7);
    std::array<int, 4> bytes{};
    for (int i = 1; i <= 4096; i++) {
        const auto size = i % 1000 + 1;
        bytes[s.stripe(p, 7, static_cast<std::size_t>(size))] += size;
    }
    CHECK(!bytes[0] && std::abs(bytes[1] * 2 - bytes[2]) <= 3000);
    CHECK(std::abs(bytes[1] - bytes[3]) <= 2000);
    CHECK(s.stripe(p, 4, 500) == 3);
    CHECK(s.stripe(p, 0, 500) == 0);
    CHECK(s.stripe(p, 7, 500) == 2);
    s.drop_credits();
    CHECK(s.stripe(p, 7, 500) == 2);
    auto moved = std::move(s);
    CHECK(moved.stripe(p, 7, 500) == 1);
    CHECK(moved.stripe(p, 4, 500) == 3);
    CHECK(moved.stripe(p, 7, 500) == 2);
}

void health() {
    Path path{1, "a", 0};
    Health h(Millis{100});
    const Time t{};
    h.probe(path, t, 1);
    CHECK(!h.reply(path, t + Millis{1}, 99));
    CHECK(h.reply(path, t + Millis{10}, 1));
    CHECK(path.live && path.rtt_ms == 10);
    CHECK(!h.reply(path, t + Millis{11}, 1));
    h.probe(path, t + Millis{100}, 2);
    CHECK(!h.overdue(path, t + Millis{129}));
    CHECK(h.overdue(path, t + Millis{130}) && path.live);
    for (unsigned i = 3; i <= 6; ++i)
        h.probe(path, t + Millis{100 * (i - 1)}, i);
    CHECK(!path.live && path.loss > 0);
    CHECK(!h.reply(path, t + Millis{501}, 2));
    CHECK(h.reply(path, t + Millis{510}, 6));
    CHECK(!h.overdue(path, t + Millis{520}));
    CHECK(path.live && path.rtt_ms == 10);
    CHECK(h.reply(path, t + Millis{530}, 5));
    CHECK(path.rtt_ms == 10);
    h.down(path);
    CHECK(!path.live && !h.reply(path, t + Millis{540}, 4));
    h.probe(path, t + Millis{600}, 7);
    CHECK(h.reply(path, t + Millis{610}, 7));
    for (unsigned i = 8; i <= 11; ++i) {
        h.probe(path, t + Millis{i * 10000}, i);
        CHECK(path.live);
    }
    h.probe(path, t + Millis{120000}, 12);
    CHECK(!path.live);
    Health opening(Millis{100});
    Path connecting{2, "b", 0};
    for (unsigned i = 1; i <= 6; ++i)
        opening.probe(connecting, t + Millis{100 * i}, i, false);
    CHECK(connecting.loss == 0 && !opening.reply(connecting, t + Millis{601}, 6));
    opening.probe(connecting, t + Millis{700}, 7);
    CHECK(opening.reply(connecting, t + Millis{703}, 7));
    for (unsigned i = 8; i <= 12; ++i)
        opening.probe(connecting, t + Millis{100 * i}, i, false);
    CHECK(!connecting.live && connecting.loss == 0);

    // A UDP sender can start before the remote socket exists. Some discovery
    // probes time out before pairing, others well after the first valid reply.
    Health startup(Millis{100});
    Path early{3, "early", 0};
    for (unsigned i = 1; i <= 12; ++i)
        startup.probe(early, t + Millis{100 * i}, i);
    CHECK(!early.live && early.loss == 0);
    for (unsigned i = 13; i <= 23; ++i) {
        const auto sent = t + Millis{100 * i};
        startup.probe(early, sent, i);
        CHECK(startup.reply(early, sent + Millis{3}, i));
        CHECK(early.live && early.loss == 0);
    }
    // One missed probe after pairing still triggers loss protection.
    for (unsigned i = 24; i <= 28; ++i) {
        const auto sent = t + Millis{100 * i};
        startup.probe(early, sent, i);
        if (i != 24)
            CHECK(startup.reply(early, sent + Millis{3}, i));
    }
    CHECK(early.live && early.loss >= 0.05);

    // The cheap line must still be discoverable at 300 ms RTT with a
    // 60 ms heartbeat. Skipped reserve probes are not lost probes.
    Health slow(Millis{60});
    Path backup{2, "slow", 0};
    for (unsigned i = 1; i <= 50; ++i) {
        auto start = t + Millis{i * 60};
        slow.probe(backup, start, i);
        if (i > 5) {
            CHECK(slow.reply(backup, start, i - 5));
            CHECK(backup.live && backup.rtt_ms == 300 && backup.loss == 0);
        }
    }
    for (unsigned i = 46; i <= 50; ++i)
        CHECK(slow.reply(backup, t + Millis{i * 60 + 300}, i));
    for (unsigned i = 1; i <= 12; ++i) {
        slow.probe(backup, t + Millis{4000 + i * 1000}, 50 + i * 20);
        CHECK(backup.live);
        CHECK(slow.reply(backup, t + Millis{4300 + i * 1000}, 50 + i * 20));
    }
    CHECK(backup.loss == 0);
    for (unsigned i = 1; i <= 12; ++i)
        slow.probe(backup, t + Millis{17000 + i * 60}, 290 + i);
    CHECK(!backup.live);
}

void economy() {
    const Time t{};
    std::array<Path, 3> p{Path{1, "same", 0, true, 30}, Path{2, "same", 0, true, 40},
                          Path{3, "other", 0, true, 300}};
    Selector s;
    Policy economical{Mode::economy, 7};
    auto first = s.select(p, economical, t);
    CHECK(first.primary == 1 && first.reserve == 3 && first.backup == 0 && first.mask() == 1);
    RouteTable table;
    table.configure(p);
    table.rank(p);
    Selector shared;
    CHECK(shared.select(table, economical, t, bit(2)).primary == 1);
    CHECK(shared.select(table, economical, t, bit(1)).primary == 1);
    p[0].live = false;
    table.rank(p);
    CHECK(shared.select(table, economical, t, bit(2)).primary == 3);
    CHECK(shared.select(table, {Mode::economy, 3}, t, bit(2)).primary == 2);
    CHECK(Selector{}.select(table, {Mode::best, 7}, t, bit(2)).primary == 2);
    p[0].live = true;
    Selector lost;
    lost.bypass(33, t, Millis{800});
    CHECK(lost.select(p, economical, t).primary == 1);
    lost.bypass(1, t, Millis{800});
    CHECK(lost.select(p, economical, t).primary == 3);
    CHECK(lost.cooldown(t) == Millis{800});
    lost.confirmed(3);
    lost.bypass(1, t + Millis{1000}, Millis{800});
    CHECK(lost.cooldown(t + Millis{1000}) == Millis{1600});
    lost.confirmed(1);
    CHECK(lost.cooldown(t + Millis{1000}) == Millis{0});
    Time next = t + Millis{3000};
    for (const auto ms : {1000, 2000, 4000, 8000, 16000, 30000, 30000}) {
        lost.bypass(1, next, Millis{1000});
        CHECK(lost.cooldown(next) == Millis{ms});
        next += Millis{ms};
    }
    lost.bypass(1, next + Millis{31000}, Millis{1000});
    CHECK(lost.cooldown(next + Millis{31000}) == Millis{1000});
    p[2].standby = true;
    CHECK(s.select(p, economical, t).reserve == 2);
    CHECK(!s.select(p, {Mode::economy, 5}, t).reserve);
    s.bypass(1, t, Millis{800});
    CHECK(s.select(p, economical, t).primary == 2);
    CHECK(s.select(p, {Mode::economy, 1}, t).primary == 1);
    p[0].live = p[1].live = false;
    CHECK(s.select(p, economical, t).primary == 3);
    p[0].live = true;
    CHECK(s.select(p, economical, t + Millis{3000}).primary == 1);
    // Failure of a shared first hop and failure of a shared middle
    // hop are two distinct events, even if one path crosses both.
    p[0].domains = {"same", "middle"};
    p[1].domains = {"same"};
    p[2].domains = {"other", "middle"};
    auto risks = shared_domains(p);
    std::ranges::sort(risks);
    CHECK((risks == std::vector<Mask>{3, 5}));

    // The egress is common to every regular route. The cheapest alternative
    // shares the failed ingress too, while routes 7 and 32 avoid it.
    std::array<Path, 5> layers{Path{1, "a", 0, true, 30}, Path{3, "a", 0, true, 31},
                               Path{7, "b", 0, true, 80}, Path{32, "c", 0, true, 60},
                               Path{9, "d", 0, true, 32}};
    layers[0].domains = {"a", "m", "z"};
    layers[1].domains = {"a", "n", "z"};
    layers[2].domains = {"b", "n", "z", "z"};
    layers[3].domains = {"c", "z"};
    layers[4].standby = true;
    CHECK(layers[0].shared_count(layers[1]) == 2);
    CHECK(layers[2].shared_count(layers[0]) == 1);
    const auto ids = bit(1) | bit(3) | bit(7) | bit(32) | bit(9);
    const Policy all{Mode::economy, ids};
    table.configure(layers);
    table.rank(layers);
    Selector partial;
    auto normal = partial.select(table, all, t);
    CHECK(normal.primary == 1 && normal.reserve == 32 && normal.mask() == bit(1));
    CHECK(!Selector{}.select(table, {Mode::duplicate, ids}, t).backup);
    CHECK(Selector{}.select(table, {Mode::economy, ids & ~bit(32)}, t).reserve == 7);
    CHECK(Selector{}.select(table, all, t, bit(7) | bit(32)).reserve == 3);
    partial.bypass(1, t, Millis{1000});
    auto switched = partial.select(table, all, t);
    CHECK(switched.primary == 32 && switched.reserve == 3);
    auto subset = std::span(layers).subspan(1, 1);
    table.configure(subset);
    table.rank(subset);
    CHECK(partial.select(table, all, t).primary == 3);
    layers[4].standby = false;
    CHECK(Selector{}.select(layers, all, t).reserve == 9);
    CHECK(Selector{}.select(layers, {Mode::duplicate, ids}, t).backup == 9);
}

Config parse(const std::string& content) {
    std::istringstream stream(content);
    return read_config(stream);
}
void configs() {
    const std::string base = "role entry\nprotocol udp\nservice 127.0.0.1:8100\nkey-file test.key\n"
                             "path 1 dc1 127.0.0.1:1101 127.0.0.1:1102\n"
                             "path 32 dc2 [::1]:1101 [::1]:1102 20\n";
    const std::string rules =
        "rule 127.0.0.2/32 best 32\nrule 127.0.0.0/24 duplicate 1,32 # fallback\n";
    const auto configured = base + rules;
    auto c = parse(configured);
    CHECK(c.cipher == Cipher::xchacha20);
    CHECK(c.path_mtu == 1280);
    CHECK(parse(configured + "path-mtu 576").path_mtu == 576);
    CHECK(parse(configured + "path-mtu 65535").path_mtu == 65535);
    for (const auto* line :
         {"path-mtu 575", "path-mtu 65536", "path-mtu -1", "path-mtu 1234B",
          "path-mtu 1280\npath-mtu 1280", "tcp-window 128", "transport tcp\npath-mtu 1280"})
        rejects([&] { parse(configured + line); });
    auto tcp_udp = configured + "transport udp\n";
    tcp_udp.replace(tcp_udp.find("protocol udp"), 12, "protocol tcp");
    CHECK(parse(tcp_udp).tcp_window == 1024);
    CHECK(parse(tcp_udp + "tcp-window 16").tcp_window == 16);
    CHECK(parse(tcp_udp + "tcp-window 4096\npath-mtu 1000").tcp_window == 4096);
    for (const auto* line :
         {"tcp-window 15", "tcp-window 4097", "tcp-window -1", "tcp-window 64\ntcp-window 128"})
        rejects([&] { parse(tcp_udp + line); });
    for (auto suite : {Cipher::xchacha20, Cipher::xsalsa20, Cipher::aes256gcm, Cipher::none})
        CHECK(parse(configured + "cipher " + std::string(cipher_name(suite))).cipher == suite);
    rejects([&] { parse(configured + "cipher auto"); });
    rejects([&] { parse(configured + "cipher none\ncipher none"); });
    rejects([&] { parse("role forward\nmap tcp 127.0.0.1:1 127.0.0.1:2\ncipher none"); });
    const std::string fixed = "role exit\nprotocol udp\nkey-file x\nservice 127.0.0.1:9999\npath 1 "
                              "a 127.0.0.1:5001 127.0.0.1:5002\ntarget-source ";
    CHECK(parse(fixed + "127.0.0.1").target_source == asio::ip::make_address("127.0.0.1"));
    for (const auto* ip : {"::1", "0.0.0.0", "224.0.0.1", "bad"})
        rejects([&] { parse(fixed + ip); });
    rejects([&] { parse(configured + "target-source 127.0.0.1"); });
    const std::string punch = "punch 1 registry.key 127.0.0.1/32 500\n";
    const auto with_punch = configured + punch;
    CHECK(parse(with_punch).punches.at(1).refresh == Millis{500});
    CHECK(parse(configured + "punch 32 registry.key ::1/128").punches.at(32).refresh ==
          Millis{10000});
    for (const auto* extra :
         {"punch 1 file 127.0.0.1/32", "punch 2 file 127.0.0.0/8", "punch 32 file 127.0.0.1/32",
          "punch 32 file ::1/128 249", "punch 32 file ::1/128 30001", "permit issuer grant",
          "transport tcp", "transport tcp\ntransport udp"})
        rejects([&] { parse(with_punch + extra); });
    const std::string registry =
        "role rendezvous\nprotocol udp\nkey-file registration\nlisten 127.0.0.1:8101\n";
    CHECK(parse(registry).role == Role::rendezvous);
    CHECK(parse(registry + "relay-paths 1,2\nrelay-limit 1000").relay_paths == 3);
    CHECK(parse(configured + "via 32 file 300").punches.at(32).relayed());
    for (const auto* extra : {"relay-paths 1", "relay-limit 10", "via 2 file"})
        rejects([&] { parse(registry + extra); });
    rejects([&] { parse(configured + punch + "via 1 file"); });
    for (const auto* extra : {"rule 127.0.0.1/32 best all", "transport udp", "probe-ms 80",
                              "path 1 r 127.0.0.1:8102 127.0.0.1:8103", "service 127.0.0.1:8080"})
        rejects([&] { parse(registry + extra); });
    CHECK(c.policy_for(asio::ip::make_address("127.0.0.2")) == Policy{Mode::best, bit(32)});
    CHECK(c.policy_for(asio::ip::make_address("127.0.0.1")) ==
          Policy{Mode::duplicate, bit(1) | bit(32)});
    CHECK(!c.policy_for(asio::ip::make_address("127.0.1.2")));
    CHECK(!c.policy_for(asio::ip::make_address("::1")));
    CHECK(!c.links.front().tx_limit);
    CHECK(!c.links.front().path.standby);
    CHECK(parse(configured + "weight 32 3").links.back().path.weight == 3);
    for (const auto* weight :
         {"weight 1 0", "weight 2 1", "weight 32 1001", "weight 1 1\nweight 1 2"})
        rejects([&] { parse(configured + weight); });
    CHECK(parse(configured + "standby 32").links.back().path.standby);
    rejects([&] { parse(configured + "standby 2"); });
    rejects([&] { parse(configured + "standby 1,1"); });
    CHECK(parse(configured + "idle-probe-ms 30000").idle_interval == Millis{30000});
    const auto metered = parse(configured + "path 2 a 127.0.0.1:3141 127.0.0.1:3142 33 8589934592");
    CHECK(metered.links.back().tx_limit == 8589934592ULL);
    CHECK(metered.links.back().path.penalty_ms == 33);
    CHECK(parse(base + "rule ::1/128 best 1").policy_for(asio::ip::make_address("::1")));
    rejects([&] { parse(base); });
    for (const std::string extra :
         {"path 1 dc 127.0.0.1:2 127.0.0.1:3", "rule 0.0.0.0/0 best 2", "rule ::/0 best 1,1",
          "rule ::/0 best 1,", "role exit", "protocol tfp", "probe-ms -1", "probe-ms 0",
          "idle-probe-ms 100", "idle-probe-ms 60001", "rule 127.0.0.1/32 flood 1", "foo yes",
          "path 2 b ::1:201 [::1]:20", "path 2 a 127.0.0.1:2 127.0.0.1:3 0 -1",
          "path 2 a 127.0.0.1:2 127.0.0.1:3 0 18446744073709551616",
          "path 2 a 127.0.0.1:0 127.0.0.1:3"}) {
        rejects([&] { parse(configured + extra); });
    }
    CHECK(parse("role relay\nprotocol tcp\nlisten 127.0.0.1:44\nleft 127.0.0.1:0\nright [::1]:33")
              .role == Role::relay);
    rejects(
        [] { parse("role relay\nprotocol udp\nlisten [::]:10\nleft [::]:33\nright [::1]:35"); });
    rejects(
        [] { parse("role relay\nprotocol udp\nlisten [::]:10\nleft [::1]:33\nright [::1]:10"); });
    rejects([] {
        parse(
            "role relay\nprotocol tcp\nlisten 127.0.0.1:22\nleft 127.0.0.1:0\nright 127.0.0.1:22");
    });
    const auto second_path = configured + "path 2 b ";
    for (const std::string path :
         {"127.0.0.1:1101 127.0.0.1:44", "0.0.0.0:1101 127.0.0.1:44", "127.0.0.1:43 127.0.0.1:43",
          "127.0.0.1:42 127.0.0.1:8100", "127.0.0.1:8100 127.0.0.1:44"}) {
        rejects([&] { parse(second_path + path); });
    }
    rejects([] {
        parse("role exit\nprotocol tcp\nservice 0.0.0.0:80\nkey-file k\npath 1 a [::1]:22 [::1]:0");
    });
    const std::string entry = "role entry\nprotocol tcp\nkey-file k\n"
                              "path 1 a 127.0.0.1:0 127.0.0.1:5500\n"
                              "rule 192.0.2.0/24 best 1\n";
    const auto listener = entry + "service ";
    const auto host = parse(listener + "192.0.2.10:18080");
    CHECK(host.policy_for(asio::ip::make_address("192.0.2.11")));
    CHECK(!host.policy_for(asio::ip::make_address("198.51.100.1")));
    CHECK(parse("role exit\nprotocol udp\nservice [2001:db8::2]:8080\nkey-file k\n"
                "path 1 a 127.0.0.1:5600 127.0.0.1:5700")
              .role == Role::exit);
    for (const std::string bad : {"[::]:8080", "0.0.0.0:8080", "192.0.2.2:0", "224.0.0.1:80",
                                  "[ff02::1]:80", "[::ffff:127.0.0.1]:80"})
        rejects([&] { parse(listener + bad); });
}

void service_config() {
    const std::string base = "role entry\nprotocol tcp\nkey-file k\n"
                             "path 1 a 127.0.0.1:0 127.0.0.1:5000\n"
                             "path 2 b 127.0.0.1:0 127.0.0.1:5001\n"
                             "service 1 127.0.0.1:8080\nservice 65535 127.0.0.1:8081\n"
                             "rule 1 127.0.0.1/32 duplicate 1,2\n"
                             "rule 127.0.0.1/32 best 2\n";
    const auto config = parse(base);
    const auto ip = asio::ip::make_address("127.0.0.1");
    CHECK(config.numbered() && config.services.size() == 2);
    CHECK(config.policy_for(ip, 1) == Policy{Mode::duplicate, 3, 1});
    CHECK(config.policy_for(ip, 65535) == Policy{Mode::best, 2, 65535});
    CHECK(!config.policy_for(ip, 2) && !config.policy_for(ip));
    for (const std::string extra :
         {"service 0 127.0.0.1:8082", "service 1 127.0.0.1:8082", "service 2 127.0.0.1:8080",
          "service 65536 127.0.0.1:8082", "service 2 127.0.0.1:5000", "service 127.0.0.1:8082",
          "rule 3 127.0.0.1/32 best 1", "rule 0 127.0.0.1/32 best 1"})
        rejects([&] { parse(base + extra); });
}

void direct_config() {
    const std::string head = "role forward\n";
    const std::string first = "map both 127.0.0.1:3001 127.0.0.1:3002\n";
    const auto mapped = head + first;
    const auto c = parse(mapped + "map tcp [::1]:3003 127.0.0.1:3004 ::1/128\n"
                                  "max-flows 10\nconnect-ms 1000\nudp-idle-ms 4000\n");
    CHECK(c.role == Role::forward && c.direct.mappings.size() == 3);
    CHECK(c.direct.connect_timeout == Millis{1000} && c.direct.udp_idle == Millis{4000});
    CHECK(c.direct.max_flows == 10);
    const auto& basic = c.direct.mappings.begin()->second;
    CHECK(basic.allows(asio::ip::make_address("127.0.0.1")));
    CHECK(!basic.allows(asio::ip::make_address("192.0.2.2")));
    const auto network =
        single_mapping("udp", "192.0.2.1:4000", "[::1]:5000", "192.0.2.0/25,198.51.100.3/32");
    const auto& fixed = network.direct.mappings.begin()->second;
    CHECK(fixed.allows(asio::ip::make_address("192.0.2.7")));
    CHECK(fixed.allows(asio::ip::make_address("198.51.100.3")));
    CHECK(!fixed.allows(asio::ip::make_address("192.0.2.200")));
    const auto range = single_mapping("both", "[::1]:65280-65535", "127.0.0.1:1-256", "::1/128");
    CHECK(range.direct.mappings.size() == 512);
    for (auto protocol : {Protocol::udp, Protocol::tcp}) {
        const auto& last = range.direct.mappings.at({protocol, parse_endpoint("[::1]:65535")});
        CHECK(last.target == parse_endpoint("127.0.0.1:256"));
        CHECK(last.allows(asio::ip::make_address("::1")));
        CHECK(!last.allows(asio::ip::make_address("::2")));
    }
    for (auto invalid :
         {"map both [::1]:2-1 [::1]:4-5", "map udp [::1]:2-4 [::1]:4-6",
          "map tcp [::1]:1-2 [::1]:5", "map both [::1]:1 [::1]:2-3",
          "map both [::1]:1-257 [::1]:301-557", "map tcp [::1]:1-2 [::1]:65535-65536",
          "map tcp [::1]:1-2-3 [::1]:4-5", "map udp [::1]:1- [::1]:2",
          "map tcp 192.0.2.1:1-3 [::1]:2-4", "map tcp [::1]:0-1 [::1]:2-3",
          "map both [::1]:1-2 [::1]:3-4\nmap udp [::1]:2 [::1]:5",
          "map both [::1]:1-2 [::1]:3-4\nmap tcp [::1]:4 [::1]:2"})
        rejects([&] { parse(head + invalid); });
    rejects([&] { parse(head); });
    rejects([&] { parse(first); });
    rejects([&] {
        parse(
            "role relay\nprotocol udp\nlisten 127.0.0.1:1\nleft 127.0.0.1:2\nright 127.0.0.1:3\n" +
            first);
    });
    for (const std::string extra :
         {"protocol tcp", "key-file k", "rule 0.0.0.0/0 best 1", "max-flows 0", "udp-idle-ms 1",
          "connect-ms 9999999", "map sctp 127.0.0.1:1 127.0.0.1:2",
          "map tcp 127.0.0.1:3001 127.0.0.1:3", "map tcp 127.0.0.1:1 127.0.0.1:1",
          "map udp 127.0.0.1:3002 127.0.0.1:3001", "map tcp 127.0.0.1:0 127.0.0.1:2",
          "map tcp 192.0.2.1:1 127.0.0.1:2", "map udp 127.0.0.1:1 0.0.0.0:2",
          "map tcp 0.0.0.0:1 127.0.0.1:2 127.0.0.1/32",
          "map udp 127.0.0.1:1 127.0.0.1:2 127.0.0.1/32,",
          "map tcp [::1]:1 127.0.0.1:2 127.0.0.1/32",
          "map tcp 127.0.0.1:3002 127.0.0.1:3003\nmap tcp 127.0.0.1:3003 127.0.0.1:3001"})
        rejects([&] { parse(mapped + extra); });
}

void mesh_planner(const fs::path& temp) {
    const auto file = temp / "plan.mesh";
    const auto read = [&](const std::string& source) {
        std::ofstream(file) << source;
        return read_mesh(file);
    };
    const std::string base = "entry 127.0.0.1:10000\nexit 127.0.0.1:10100\n";
    auto nodes = base + "slots 32\n";
    for (unsigned i = 0; i < 20; ++i)
        nodes += "node r" + std::to_string(i) + " 127.0.0.1:" + std::to_string(11000 + i * 100) +
                 " net" + std::to_string(i) + "\n";
    const auto mesh = read(nodes);
    CHECK(mesh.routes.size() == 32 && mesh.routes.front().nodes.size() == 2);
    CHECK(mesh.routes[20].nodes.size() == 3 && mesh.routes[21].nodes.size() == 4);
    for (const auto& route : mesh.routes) {
        std::set<std::string> names(route.nodes.begin(), route.nodes.end());
        CHECK(route.nodes.size() == names.size());
    }
    const auto simple = read(nodes + "max-relays 0\n");
    CHECK(simple.routes.size() == 1 && simple.routes[0].path.chain == "entry>exit");
    const auto constrained =
        read(nodes + "edge entry r1 2\nedge r1 r2 3\nedge r2 exit 5\nedge entry exit 20\n");
    CHECK(constrained.routes.size() == 2 && constrained.routes.front().path.penalty_ms == 10);
    const auto& multi = constrained.routes[0].path;
    Path p{1, "other", 0};
    p.domains = {"other", "net2"};
    CHECK(!p.independent(multi));
    CHECK(p.independent(constrained.routes[1].path));
    for (const auto* bad :
         {"node a 127.0.0.1:10001 a\n", "node a 127.0.0.1:65535 a\n", "edge entry missing 1\n",
          "edge entry entry 1\n", "slots 33\n", "max-relays 7\n",
          "node a 127.0.0.1:12000 a\nedge entry a 2\n", "edge entry exit 10\nedge entry exit 11\n",
          "discover n 127.0.0.1/32 d bad-key\n"})
        rejects([&] { read(base + bad); });
}

void suites(const fs::path& temp) {
    const auto key = temp / "secret.key";
    std::vector<Cipher> choices{Cipher::xchacha20, Cipher::xsalsa20, Cipher::none};
    if (crypto_aead_aes256gcm_is_available())
        choices.push_back(Cipher::aes256gcm);
    else
        rejects(
            [&] { Codec unavailable(key, Protocol::tcp, Role::exit, false, Cipher::aes256gcm); });
    Frame f{Kind::datagram, random_epoch(), random_epoch(), 123, 1, {Mode::best, bit(1) | bit(32)},
            Bytes(67, 0x6c)};
    for (const auto suite : choices) {
        Codec sender(key, Protocol::udp, Role::entry, false, suite);
        Codec receiver(key, Protocol::udp, Role::exit, false, suite);
        Codec wrong(temp / "other.key", Protocol::udp, Role::exit, false, suite);
        Codec numbered(key, Protocol::udp, Role::exit, true, suite);
        Codec tcp(key, Protocol::tcp, Role::exit, false, suite);
        auto wire = sender.seal(32, f);
        CHECK(wire.size() == overhead + f.body.size());
        CHECK(receiver.open(32, wire) == f);
        CHECK(sender.open(32, receiver.seal(32, f)) == f);
        CHECK(!sender.open(32, wire) && !wrong.open(32, wire));
        CHECK(!receiver.open(0, wire) && !receiver.open(33, wire) && !receiver.open(1, wire));
        CHECK(!tcp.open(32, wire) && !numbered.open(32, wire));
        CHECK(sender.seal(32, f) != wire);
        CHECK((std::ranges::search(wire, f.body).begin() != wire.end()) == (suite == Cipher::none));
        CHECK(!numbered.open(32, sender.seal(32, {Kind::ping, random_epoch(), {}, 0, 1, {}, {}})));
        Bytes framed;
        sender.seal_into(32, f, f.body, framed, true);
        CHECK(framed.size() == wire.size() + 2 && framed[0] == 0 && framed[1] == wire.size());
        CHECK(receiver.open(32, std::span(framed).subspan(2)) == f);
        for (const auto alternate : choices) {
            Codec other(key, Protocol::udp, Role::exit, false, alternate);
            CHECK(other.service_id() == sender.service_id());
            CHECK(other.open(32, wire).has_value() == (alternate == suite));
        }
        for (std::size_t i = 0; i < wire.size(); ++i) {
            CHECK(!receiver.open(32, std::span(wire).first(i)));
            wire[i] ^= 0x40;
            CHECK(!receiver.open(32, wire));
            wire[i] ^= 0x40;
        }
        if (suite == Cipher::xchacha20) {
            // Check directly against the original envelope and context.
            Secret<32> master;
            read_key(key, master.bytes);
            const Byte ad[] = {'F', 'L', 'Y', 1, 1, 1, 32};
            Bytes plain(wire.size());
            unsigned long long n = 0;
            CHECK(!crypto_aead_xchacha20poly1305_ietf_decrypt(
                plain.data(), &n, nullptr, wire.data() + 24, wire.size() - 24, ad, sizeof(ad),
                wire.data(), master.bytes.data()));
            CHECK(n == wire.size() - 40 &&
                  std::equal(f.body.begin(), f.body.end(), plain.begin() + 54));
        }
    }
}

void codec(const fs::path& temp) {
    const auto key = temp / "secret.key";
    generate_key(key);
    rejects([&] { generate_key(key); });
    generate_key(temp / "other.key");
    suites(temp);
    Codec entry(key, Protocol::udp, Role::entry), exit(key, Protocol::udp, Role::exit);
    Codec other(temp / "other.key", Protocol::udp, Role::exit), tcp(key, Protocol::tcp, Role::exit);
    Frame f{Kind::datagram,       random_epoch(),   random_epoch(), 42, 99,
            {Mode::duplicate, 3}, {0, 3, 0, 5, 255}};
    {
        auto control = f;
        control.policy.mode = Mode::economy;
        control.kind = Kind::receipt;
        control.body.resize(8);
        rejects([&] { entry.seal(1, control); });
        control.serial = datagram_serial(99, 1);
        CHECK(datagram_index(control.serial) == 99);
        CHECK(datagram_distance(control.serial, datagram_serial(2, 65535)) == 2);
        CHECK(datagram_distance(datagram_serial(130, 0), datagram_serial(10, 65535)) == 1);
        CHECK(datagram_index(datagram_serial(max_datagram_index, 1)) == max_datagram_index);
        control.body[0] = 1;
        CHECK(exit.open(1, entry.seal(1, control)) == control);
        control.body.resize(9);
        rejects([&] { entry.seal(1, control); });
        control.kind = Kind::datagram_receipt;
        rejects([&] { entry.seal(1, control); });
        for (auto size : {receipt_prefix, udp_payload}) {
            control.body.resize(size);
            CHECK(exit.open(1, entry.seal(1, control)) == control);
        }
        control.policy.mode = Mode::best;
        rejects([&] { entry.seal(1, control); });
        control.policy.mode = Mode::economy;
        control.kind = Kind::gap;
        control.body.clear();
        Codec sender(key, Protocol::tcp, Role::entry);
        CHECK(tcp.open(1, sender.seal(1, control)) == control);
        rejects([&] { entry.seal(1, control); });
        control.kind = Kind::handoff;
        rejects([&] { sender.seal(1, control); });
        CHECK(exit.open(1, entry.seal(1, control)) == control);
        control.body = {1, 2, 3};
        CHECK(tcp.open(1, sender.seal(1, control)) == control);
        CHECK(exit.open(1, entry.seal(1, control)) == control);
        control.policy.mode = Mode::duplicate;
        rejects([&] { entry.seal(1, control); });
        rejects([&] { sender.seal(1, control); });
        control.policy.mode = Mode::economy;
        control.kind = Kind::gap;
        control.body.clear();
        control.serial = 0;
        rejects([&] { sender.seal(1, control); });
    }
    auto wire = entry.seal(1, f);
    CHECK(wire.size() == overhead + f.body.size());
    Codec numbered_entry(key, Protocol::udp, Role::entry, true);
    Codec numbered_exit(key, Protocol::udp, Role::exit, true);
    CHECK(!numbered_exit.open(1, wire));
    rejects([&] { numbered_entry.seal(1, f); });
    auto numbered = f;
    numbered.policy.service = 65535;
    numbered.flow = (std::uint64_t{1} << 48) - 1;
    const auto record = numbered_entry.seal(1, numbered);
    CHECK(record.size() == wire.size());
    CHECK(numbered_exit.open(1, record) == numbered);
    CHECK(!exit.open(1, record));
    rejects([&] { entry.seal(1, numbered); });
    ++numbered.flow;
    rejects([&] { numbered_entry.seal(1, numbered); });
    const Frame ping{Kind::ping, random_epoch(), {}, 0, 12, {}, {}};
    Frame hold{Kind::pause, random_epoch(), random_epoch(), 0, 1, {Mode::best, bit(2)}, {}};
    CHECK(numbered_exit.open(1, numbered_entry.seal(1, hold)) == hold);
    rejects([&] { numbered_entry.seal(2, hold); });
    hold.destination = {};
    rejects([&] { numbered_entry.seal(1, hold); });
    const auto probe = numbered_entry.seal(1, ping);
    CHECK(numbered_exit.open(1, probe) == ping);
    CHECK(!exit.open(1, probe));
    CHECK(exit.open(1, wire) == f);
    CHECK(entry.seal(1, f) != wire);
    CHECK(!entry.open(1, wire) && !exit.open(2, wire) && !tcp.open(1, wire) &&
          !other.open(1, wire));
    for (std::size_t i = 0; i < wire.size(); ++i) {
        CHECK(!exit.open(1, std::span(wire).first(i)));
        wire[i] ^= 1;
        CHECK(!exit.open(1, wire));
        wire[i] ^= 1;
    }
    f.body.clear();
    CHECK(exit.open(1, entry.seal(1, f)) == f);
    f.body.resize(udp_payload, 1);
    CHECK(exit.open(1, entry.seal(1, f)) == f);
    f.body.push_back(0);
    rejects([&] { entry.seal(1, f); });
    f.body.clear();
    rejects([&] { entry.seal(3, f); });
    f.kind = Kind::fin;
    rejects([&] { entry.seal(1, f); });
    Codec peer(key, Protocol::tcp, Role::entry);
    CHECK(peer.open(2, tcp.seal(2, f)) == f);
    fs::permissions(key, fs::perms::others_read, fs::perm_options::add);
    rejects([&] { Codec invalid(key, Protocol::udp, Role::entry); });
}

void quota_checks(const fs::path& dir) {
    using namespace std::chrono;
    auto at = [](int year_value, unsigned m, unsigned d, int h = 0) {
        return duration_cast<seconds>(
                   (sys_days{year{year_value} / month{m} / day{d}} + hours{h}).time_since_epoch())
            .count();
    };
    CHECK(quota_next_reset(at(2024, 2, 1), 31, 0) == at(2024, 2, 29));
    CHECK(quota_next_reset(at(2024, 2, 29), 31, 0) == at(2024, 3, 31));
    CHECK(quota_next_reset(at(2025, 1, 31), 30, 0) == at(2025, 2, 28));
    CHECK(quota_next_reset(at(2025, 12, 31, 15), 1, 480) == at(2025, 12, 31, 16));
    CHECK(quota_next_reset(at(2025, 12, 31, 16), 1, 480) == at(2026, 1, 31, 16));
    CHECK(quota_next_reset(at(2025, 1, 1), 1, -180) == at(2025, 1, 1, 3));
    CHECK(quota_next_reset(at(2025, 1, 1), 0, 480) == 0);

    auto invoke = [&](std::vector<std::string> args) {
        std::vector<char*> ptrs;
        ptrs.reserve(args.size());
        for (auto& s : args)
            ptrs.push_back(s.data());
        CHECK(quota_command(static_cast<int>(ptrs.size()), ptrs.data()) == 0);
    };
    auto file = (dir / "pool.quota").string();
    invoke({"flayer", "quota", "create", file, "1000", "--reserve", "100", "--used", "840",
            "--direction", "tx"});
    Quota first(file), other(file);
    CHECK(first.spend(60, 9999) && !other.available());
    first.refund(60);
    CHECK(other.available() && other.spend(40, 0));
    CHECK(!first.fits(21) && !other.fits(1));
    const auto reset = quota_next_reset(std::time(nullptr), 1, 0);
    other.refresh(reset - 1);
    CHECK(!first.available());
    other.refresh(reset);
    CHECK(first.spend(900, 0) && !other.fits(1));
    other.refresh(reset);
    CHECK(!other.available());
    invoke({"flayer", "quota", "update", file, "--day", "0", "--used", "0", "--direction", "rx"});
    CHECK(first.spend(5000, 899) && other.available());
    CHECK(first.spend(0, 2) && !first.available());
    other.refresh(reset + 86400 * 90);
    CHECK(!first.available());

    // Eight independent mappings race for the last 200 complete records.
    invoke({"flayer", "quota", "update", file, "--limit", "7505", "--used", "0", "--direction",
            "both"});
    std::array<pid_t, 8> workers{};
    int gate[2]{};
    CHECK(pipe(gate) == 0);
    for (auto& pid : workers) {
        pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            close(gate[1]);
            Quota q(file);
            char b{};
            if (read(gate[0], &b, 1) != 0)
                _exit(254);
            int count = 0;
            while (count < 201 && q.spend(37, 0))
                ++count;
            _exit(count);
        }
    }
    close(gate[0]);
    close(gate[1]);
    int accepted = 0;
    for (auto pid : workers) {
        int result = 0;
        CHECK(waitpid(pid, &result, 0) == pid && WIFEXITED(result));
        accepted += WEXITSTATUS(result);
    }
    CHECK(accepted == 200 && !first.available());
    std::ostringstream report;
    Quota(file).report(report);
    CHECK(report.str().find(" used=7400 ") != std::string::npos);
}
} // namespace

int main() {
    if (sodium_init() < 0)
        return 1;
    char dir[] = "/tmp/flayer-core-XXXXXX";
    if (!mkdtemp(dir))
        return 1;
    try {
        quota_checks(dir);
        payload_rates();
        replay();
        routing();
        health();
        economy();
        configs();
        service_config();
        direct_config();
        mesh_planner(dir);
        codec(dir);
        std::cout << "Replay, route selection, probes, configuration and frame checks passed\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        fs::remove_all(dir);
        return 1;
    }
    fs::remove_all(dir);
}
