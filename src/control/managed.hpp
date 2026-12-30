#pragma once

#include "config/config.hpp"

namespace flayer {
struct Enrollment {
    std::string network, node, owner, device;
    bool operator==(const Enrollment&) const = default;
};

// A gate is local to a loaded snapshot and shared with the packet handlers.
// Only the native event loop mutates it. Expiry never depends on a sync helper.
struct ManagedGate {
    Time deadline{};
    std::uint64_t expires{};
    bool blocked{};
    bool active() const;
};

struct ManagedLease {
    Enrollment identity;
    std::filesystem::path root;
    std::uint64_t revision{}, issued{}, expires{};
    std::string digest;
    bool revoked{};
    std::shared_ptr<ManagedGate> gate = std::make_shared<ManagedGate>();
    bool active() const { return !revoked && gate->active(); }
};

void check_successor(const ManagedLease& previous, const ManagedLease& candidate);
// A watch also consumes verified denials, even after their original expiry.
Config load_membership(const std::filesystem::path& root, bool active_only = true);
void make_control_certificate(const std::filesystem::path&, const std::string& host);
int control_command(int argc, char** argv);
} // namespace flayer
