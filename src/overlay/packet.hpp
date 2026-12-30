#pragma once

#include "config/config.hpp"

namespace flayer {
struct IpHosts {
    Address source, destination;
};

// Parse only the host envelope, leaving transport checksums, fragment
// reassembly and transport policy to the destination's network stack.
std::optional<IpHosts> ip_hosts(std::span<const std::uint8_t> packet, unsigned mtu);
} // namespace flayer
