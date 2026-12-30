#pragma once
#include "config/config.hpp"
#include <iosfwd>
namespace flayer {
struct ConnectionSample {
    double rtt_ms{};
    unsigned retransmits{}, timeouts{};
    std::uint64_t events{}, cookie{};
};
struct KernelUsage {
    std::uint64_t tx{}, rx{}, tx_headers{}, rx_headers{};
};
// At most one service loop runs per process. Keep optional Linux types
// outside public headers, including on builds without libbpf.
class Kernel {
public:
    explicit Kernel(const Config&);
    ~Kernel();
    Kernel(const Kernel&) = delete;
    Kernel& operator=(const Kernel&) = delete;
    void report(std::ostream&) const;
    static void capabilities(std::ostream&);
    static void tag(int fd, PathId id);
    static std::optional<ConnectionSample> path_sample(PathId);
    static std::optional<ConnectionSample> sample(int fd);
    static std::optional<KernelUsage> usage(PathId);
    static bool active();

private:
    struct State;
    std::unique_ptr<State> state_;
    static State* current_;
};
} // namespace flayer
