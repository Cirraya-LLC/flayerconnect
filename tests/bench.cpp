#include "routing/routing.hpp"
#include "security/wire.hpp"

#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>

using namespace flayer;

namespace {
template <class F> void measure(const char* name, unsigned count, F work) {
    const auto start = Clock::now();
    std::uint64_t check = 0;
    for (unsigned i = 0; i < count; ++i)
        check += work(i);
    const auto elapsed = std::chrono::duration<double, std::nano>(Clock::now() - start).count();
    std::cout << name << " ns_per_op=" << elapsed / count << " check=" << check << '\n';
}

void bench(const std::filesystem::path& key) {
    generate_key(key);
    ReplayWindow replay;
    measure("admit", 2'000'000, [&](unsigned i) { return replay.admit(i + 1); });
    Selector selector;
    const auto now = Clock::now();
    std::vector<Path> paths;
    for (unsigned i = 1; i <= 32; ++i)
        paths.push_back(Path{static_cast<PathId>(i), std::to_string(i), 0, true,
                             static_cast<double>((i * 11) % 32)});
    RouteTable table;
    table.configure(paths);
    table.rank(paths);
    measure("select32", 1'000'000, [&](unsigned i) {
        auto choice = selector.select(table, {Mode::duplicate, i * 2654435761u}, now);
        return static_cast<unsigned>(choice.primary) + choice.backup;
    });
    for (auto protocol : {Protocol::udp, Protocol::tcp}) {
        Codec sender(key, protocol, Role::entry), receiver(key, protocol, Role::exit);
        const bool tcp = protocol == Protocol::tcp;
        const auto length = tcp ? tcp_chunk : udp_payload;
        Frame data{tcp ? Kind::data : Kind::datagram,
                   random_epoch(),
                   random_epoch(),
                   1,
                   1,
                   {Mode::best, 1},
                   Bytes(length, 0x3c)};
        Bytes encrypted;
        measure(tcp ? "seal_open_16384" : "seal_open_1100", tcp ? 12000 : 80000, [&](unsigned i) {
            data.serial = i + 1;
            sender.seal_into(1, data, data.body, encrypted, tcp);
            auto decoded = receiver.open(1, std::span(encrypted).subspan(tcp ? 2 : 0));
            if (!decoded || decoded->body != data.body)
                throw std::runtime_error("round trip failed");
            return decoded->serial;
        });
    }
}
} // namespace

int main() {
    char dir[] = "/tmp/flayer-bench-XXXXXX";
    if (sodium_init() < 0 || !mkdtemp(dir))
        return 1;
    try {
        bench(std::filesystem::path(dir) / "key");
    } catch (...) {
        std::filesystem::remove_all(dir);
        throw;
    }
    std::filesystem::remove_all(dir);
}
