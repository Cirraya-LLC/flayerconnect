#pragma once

#include "config.hpp"

namespace flayer {
struct LocalAddress {
    std::string device;
    Address address;
};
bool usable_pool_ip(const Address& ip);
std::vector<LocalAddress> local_addresses();
Mask assigned_paths(std::span<const Link> links);
} // namespace flayer
