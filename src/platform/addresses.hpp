#pragma once

#include "config/config.hpp"

namespace flayer {
struct LocalAddress {
    std::string device;
    Address address;
};
bool usable_pool_ip(const Address& ip);
std::vector<LocalAddress> local_addresses();
Mask assigned_paths(std::span<const Link> links);
std::error_code bind_device(int fd, const std::string& device, bool ipv6);
} // namespace flayer
