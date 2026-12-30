#pragma once

#include <cstdint>
#include <optional>

namespace flayer {
// Stored verbatim in existing interface quotas. Preserve layout and order.
struct InterfaceUsage {
    std::uint64_t tx = 0, rx = 0, boot = 0;
};
std::optional<InterfaceUsage> interface_usage(const char* device);
int network_command(int argc, char** argv);
} // namespace flayer
