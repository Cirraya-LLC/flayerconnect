#include "transport/tcp_window.hpp"

#include <cstdlib>
#include <iostream>
#include <source_location>

namespace {
using namespace flayer;
using namespace std::chrono_literals;

void require(bool condition, std::source_location where = std::source_location::current()) {
    if (!condition) {
        std::cerr << "TCP window assertion failed at line " << where.line() << '\n';
        std::exit(1);
    }
}

void growth() {
    TcpWindow window;
    require(window.size() == 16);
    // Neither a legacy receiver nor an application-limited sender can open
    // a large window. A full flight retired at once still earns full credit.
    window.acknowledge(16, 16, 16, 38ms, 16);
    for (unsigned id = 17; id <= 32; ++id)
        window.acknowledge(id, id, 1, 38ms, TcpWindow::maximum);
    require(window.size() == 16);
    window.acknowledge(48, 48, 16, 38ms, 47);
    require(window.size() == 32);
    window.acknowledge(64, 80, 32, 38ms, 47);
    require(window.size() == 47);
    window.acknowledge(80, 80, 16, 38ms, 47);
    require(window.size() == 47);
    window.acknowledge(81, 81, 1, 500ms, 47);
    require(window.size() == 47 && !window.cuts());
    window.restart();
    require(window.size() == 16);
    std::uint64_t last = 0;
    for (unsigned i = 0; i < 12; ++i) {
        last += window.size();
        window.acknowledge(last, last, window.size(), 27ms, TcpWindow::maximum);
    }
    require(window.size() == TcpWindow::maximum);
}

void congestion() {
    TcpWindow window;
    window.acknowledge(16, 16, 16, 35ms, 128);
    window.acknowledge(48, 48, 32, 35ms, 128);
    require(window.size() == 64);
    window.loss(49, 112);
    window.loss(50, 112);
    window.acknowledge(112, 112, 64, 100ms, 128);
    require(window.size() == 32 && window.cuts() == 1);
    window.acknowledge(144, 144, 32, 35ms, 128);
    require(window.size() == 33);
    // One delayed ACK is insufficient to infer sustained queueing.
    window.acknowledge(145, 177, 33, 90ms, 128);
    window.acknowledge(177, 177, 32, 37ms, 128);
    require(window.size() == 34 && window.cuts() == 1);
    window.acknowledge(211, 211, 34, 90ms, 128);
    require(window.size() == 17 && window.cuts() == 2);
    window.loss(212, 228);
    require(window.size() == 16 && window.cuts() == 3);
}

void pacing() {
    TcpWindow window;
    const auto now = Time{} + 1s;
    window.acknowledge(16, 16, 16, 40ms, 64);
    for (unsigned i = 0; i < 15; ++i)
        window.sent(now);
    require(window.ready() <= now);
    window.sent(now);
    require(window.ready() == now + 10ms);
    window.loss(17, 32);
    require(window.ready() <= now);
    window.restart();
    require(window.ready() <= now);
}
} // namespace

int main() {
    growth();
    congestion();
    pacing();
}
