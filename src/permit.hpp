#pragma once

#include "config.hpp"

namespace flayer {
// Signed, time-limited ceiling on the logical paths of one pinned service.
// A permit cannot introduce another peer or expand an entry's local rules.
struct Permit {
    std::uint64_t revision;
    std::uint64_t expires;
    Mask allowed;
};

std::uint64_t unix_seconds();
std::string generate_signer(const std::filesystem::path& key);
std::string sign_permit(const std::filesystem::path& key, std::string_view service,
                        std::string_view revision, std::string_view expires,
                        std::string_view paths);
enum class PermitUse : std::uint8_t { check, install };
Permit verify_permit(const PermitFile& source, std::string_view service, Mask known,
                     std::uint64_t previous, PermitUse use);
} // namespace flayer
