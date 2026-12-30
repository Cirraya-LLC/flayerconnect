// Bidirectional driver for overlay_bench.py. The parent owns both overlay
// processes, constructs the checksummed IP templates and samples their CPU.
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iostream>
#include <latch>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

std::int64_t cpu_ns() {
    timespec t{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) != 0)
        throw std::runtime_error("thread CPU clock unavailable");
    return t.tv_sec * 1'000'000'000LL + t.tv_nsec;
}

bool blocked() {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS;
}

// Each thread writes one socket and reads its peer. Every successful write
// consumes one slot until we verify a distinct delivery in the same direction.
struct Direction {
    int source, sink;
    unsigned window;
    std::vector<char> frame;
    std::vector<unsigned char> seen;
    unsigned sent{}, valid{}, timed{}, duplicates{}, invalid{}, stalls{}, expired{};
    std::int64_t cpu{};
    std::exception_ptr failure;

    Direction(int from, int to, unsigned size, unsigned count, unsigned limit)
        : source(from), sink(to), window(limit), frame(size), seen(count) {
        if (!std::cin.read(frame.data(), size - 8))
            throw std::runtime_error("missing packet template");
    }

    void fill() {
        const auto end = std::min(static_cast<unsigned>(seen.size()), valid + expired + window);
        while (sent < end) {
            // Sum of a sequence and its complement preserves the UDP checksum.
            const std::uint32_t serial = htonl(sent);
            const std::uint32_t stamp[] = {serial, ~serial};
            std::memcpy(frame.data() + frame.size() - 8, stamp, sizeof(stamp));
            const auto n = send(source, frame.data(), frame.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n < 0 && blocked()) {
                ++stalls;
                return;
            }
            if (n != static_cast<ssize_t>(frame.size()))
                throw std::runtime_error("failed to send IP packet");
            ++sent;
        }
    }

    void drain() {
        std::array<char, 2048> buffer;
        for (unsigned i = 0; i < window; ++i) {
            const auto n = recv(sink, buffer.data(), buffer.size(), MSG_DONTWAIT);
            if (n < 0 && blocked())
                return;
            if (n < 0)
                throw std::runtime_error("failed to receive IP packet");
            if (n != static_cast<ssize_t>(frame.size()) ||
                std::memcmp(frame.data(), buffer.data(), frame.size() - 8) != 0) {
                ++invalid;
                continue;
            }
            std::uint32_t stamp[2];
            std::memcpy(stamp, buffer.data() + frame.size() - 8, sizeof(stamp));
            const auto serial = ntohl(stamp[0]);
            if (stamp[1] != ~stamp[0] || serial >= sent)
                ++invalid;
            else if (seen[serial])
                ++duplicates;
            else {
                seen[serial] = 1;
                ++valid;
            }
        }
    }

    void transfer() noexcept {
        try {
            const auto begin = cpu_ns();
            const auto deadline = Clock::now() + 60s;
            pollfd fd{sink, POLLIN, 0};
            while (valid < seen.size()) {
                if (Clock::now() >= deadline)
                    throw std::runtime_error("transfer exceeded 60 seconds");
                fill();
                const auto ready = poll(&fd, 1, 50);
                if (ready < 0 || (ready && !(fd.revents & POLLIN)))
                    throw std::runtime_error("invalid benchmark socket");
                if (ready)
                    drain();
                else if (sent == seen.size())
                    break;
                else
                    expired = std::max(expired, sent - valid);
            }
            timed = valid;
            cpu = cpu_ns() - begin;
        } catch (...) {
            failure = std::current_exception();
        }
    }

    void report() const {
        std::cout << "sent=" << sent << " valid=" << valid << " lost=" << sent - valid
                  << " late=" << valid - timed << " duplicates=" << duplicates
                  << " invalid=" << invalid << " blocked_sends=" << stalls
                  << " expired_credits=" << expired << " driver_cpu_ns=" << cpu << '\n';
    }
};

void run(Direction& ab, Direction& ba) {
    // Prepare both workers before the parent samples CPU. Signal completion
    // before the quiet period so monitoring never enters the packet loop.
    std::latch ready(1), start(1);
    bool proceed = false;
    std::thread other([&] {
        ready.count_down();
        start.wait();
        if (proceed)
            ba.transfer();
    });
    ready.wait();
    std::cout << "ready" << std::endl;
    proceed = std::cin.get() == 'g';
    const auto begin = Clock::now();
    start.count_down();
    if (proceed)
        ab.transfer();
    other.join();
    if (!proceed)
        throw std::runtime_error("missing start token");
    for (auto* flow : {&ab, &ba})
        if (flow->failure)
            std::rethrow_exception(flow->failure);
    const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin);
    std::cout << "done " << elapsed.count() << std::endl;
    pollfd fds[] = {{ab.sink, POLLIN, 0}, {ba.sink, POLLIN, 0}};
    const auto deadline = Clock::now() + 50ms;
    for (;;) {
        const auto remaining =
            std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining <= 0ms)
            break;
        const auto ready_count = poll(fds, 2, static_cast<int>(remaining.count()));
        if (ready_count < 0)
            throw std::runtime_error("failed to drain benchmark sockets");
        if (!ready_count)
            break;
        ab.drain();
        ba.drain();
    }
    ab.report();
    ba.report();
}
} // namespace

int main(int argc, char** argv) try {
    if (argc != 6)
        throw std::runtime_error("use tests/overlay_bench.py --native PATH");
    auto arg = [&](int index, int low, int high) {
        const auto value = std::stoi(argv[index]);
        if (value < low || value > high)
            throw std::runtime_error("invalid benchmark parameter");
        return value;
    };
    const int a = arg(1, 3, 1'000'000), b = arg(2, 3, 1'000'000);
    const auto size = static_cast<unsigned>(arg(3, 40, 1500));
    const auto count = static_cast<unsigned>(arg(4, 1, 1'000'000));
    const auto window = static_cast<unsigned>(arg(5, 1, 64));
    Direction ab(a, b, size, count, window), ba(b, a, size, count, window);
    run(ab, ba);
    return 0;
} catch (const std::exception& e) {
    std::cerr << "overlay bench driver: " << e.what() << '\n';
    return 1;
}
