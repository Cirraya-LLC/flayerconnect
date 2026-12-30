#pragma once

#include "keys.hpp"

#include <memory>
#include <string_view>

namespace flayer {
struct Config;

struct DeviceIdentity {
    Secret<64> secret;
    std::array<unsigned char, 32> local{}, peer{};
};

// A validated, zeroized snapshot. A deployment must fingerprint and copy
// the same key even if the source path changes while it is being staged.
class DeviceKeyFile {
public:
    explicit DeviceKeyFile(const std::filesystem::path&, bool create = false);
    std::string public_key() const;
    std::string fingerprint() const { return key_id(device_.local); }
    void copy_to(const std::filesystem::path&) const;

private:
    DeviceIdentity device_;
};

std::string generate_device_key(const std::filesystem::path&);
std::string device_public(const std::filesystem::path&);
std::array<unsigned char, 32> parse_device_peer(std::string_view);
std::unique_ptr<DeviceIdentity> load_device(const Config&);
std::string device_pair_id(const DeviceIdentity&, bool entry);
std::string endpoint_id(const Config&);
} // namespace flayer
