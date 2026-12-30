#pragma once

#include "transport/transport.hpp"

namespace flayer {
struct TunSettings {
    std::string name = "auto";
    unsigned mtu = 1280;
    std::vector<Address> local;
    std::vector<Address> peers;
    // Extra routes require local opt-in. Exit routing selects only traffic
    // sourced from the requested family's virtual address.
    std::vector<Source> prefixes{};
    bool exit_v4 = false;
    bool exit_v6 = false;
};

class Tun {
public:
    virtual ~Tun() = default;
    virtual std::string_view name() const = 0;
    // A single nonblocking packet write. Backpressure drops the packet,
    // so no queued traffic can outlive a peer's authorization.
    virtual bool write(std::span<const Byte>) = 0;
    // Extend only this interface's host routes. Revocations leave the route
    // pointing at the interface so traffic cannot fall through to a default.
    virtual void add_peers(const std::vector<Address>&) = 0;
};

// A nonnegative descriptor selects the raw AF_UNIX datagram adapter. The
// caller retains its descriptor and must leave packet I/O to this event loop.
// The receive span is only valid until the callback returns.
std::unique_ptr<Tun> open_tun(Loop&, const TunSettings&, int inherited_fd,
                              std::function<void(std::span<const Byte>)> on_packet);
} // namespace flayer
