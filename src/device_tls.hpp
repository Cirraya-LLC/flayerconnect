#pragma once

#include "device.hpp"

#include <memory>
#include <span>
#include <vector>

namespace flayer {
// Reuse the device certificate and pin, never a TLS session.
class DeviceTlsContext {
public:
    explicit DeviceTlsContext(const DeviceIdentity&);

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
    friend class DeviceTls;
};

class DeviceTls {
public:
    explicit DeviceTls(const DeviceTlsContext&, bool client);
    ~DeviceTls();
    DeviceTls(const DeviceTls&) = delete;
    DeviceTls& operator=(const DeviceTls&) = delete;

    // The client starts with advance({}). Deliver the entire returned flight
    // even when complete() becomes true, including the client's Finished.
    std::vector<unsigned char> advance(std::span<const unsigned char> input);
    bool complete() const;
    // Bind both endpoints to the same nonempty binary session context.
    void export_key(std::span<const unsigned char> context, Secret<32>& output) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace flayer
