#pragma once

#include "overlay.hpp"

#include <array>
#include <cstdint>

namespace flayer {
// A table lives for exactly one immutable overlay snapshot. Index zero is
// reserved for a miss. Positive indices follow the overlay peer map order.
class NetworkLookup {
public:
    explicit NetworkLookup(const Overlay&);
    using Slot = std::uint8_t;

    // Use the reverse lookup on ingress to authenticate both IP endpoints.
    Slot select(const Address& local, const Address& remote) const;
    Slot destination(const Address& remote) const;

private:
    static constexpr Slot collision = 255;
    static_assert(max_network_nodes <= collision);
    struct Hosts {
        const std::vector<Address>* addresses{};
        bool matches(const Address&) const;
    };
    struct Range {
        Address base;
        unsigned prefix{};
        Slot slot{};
        bool matches(const Address& ip) const;
    };
    struct Resources {
        std::vector<Range> subnets;
        std::array<Slot, 2> exits{};
        Slot find(const Address&) const;
    };
    struct Gateways {
        Resources remote;
        std::array<Resources, max_network_nodes> local;
    };
    static bool exit_address(const Address&);
    Slot host(const Address&) const;
    std::array<Slot, 256> index_{};
    std::array<Hosts, max_network_nodes> hosts_{};
    std::unique_ptr<Gateways> gateways_;
};
} // namespace flayer
