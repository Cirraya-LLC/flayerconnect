#pragma once

#include "config/config.hpp"
#include <asio/io_context.hpp>
#include <iosfwd>

namespace flayer {
// Only used by the explicitly enabled, single-listener IPv4 UDP relay.
class XdpRelay {
public:
    struct Stats {
        std::uint64_t packets{}, bytes{}, route_miss{}, checksum_miss{}, forwarding_off{};
    };
    explicit XdpRelay(asio::io_context&, const Config&);
    ~XdpRelay();
    void configure(const Config&);
    Stats report(std::ostream&) const;

private:
    struct State;
    asio::io_context& loop_;
    std::shared_ptr<State> state_;
    Stats retired_{};
    bool requested_{};
};
} // namespace flayer
