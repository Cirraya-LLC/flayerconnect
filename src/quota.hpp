#pragma once

#include "routing.hpp"

#include <filesystem>
#include <iosfwd>

namespace flayer {
struct QuotaBinding {
    Mask paths;
    std::filesystem::path file;
    bool operator==(const QuotaBinding&) const = default;
};

// A monthly cycle uses a fixed UTC offset. Day zero is a non-renewing package.
std::int64_t quota_next_reset(std::int64_t now, unsigned day, int offset);
int quota_command(int argc, char** argv);

class Quota {
public:
    explicit Quota(const std::filesystem::path& file);
    ~Quota();
    Quota(const Quota&) = delete;
    Quota& operator=(const Quota&) = delete;

    // fits() is a preflight for route selection. spend() makes the final
    // atomic claim, including competing workers on this machine.
    bool fits(std::uint64_t tx);
    bool spend(std::uint64_t tx, std::uint64_t rx);
    void refund(std::uint64_t tx);
    bool available();
    void report(std::ostream&, Mask paths = 0, bool detail = false);
    void refresh(std::int64_t now);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    friend int quota_command(int, char**);
};

// All paths in a group share a single counter, regardless of service or IP.
class Quotas {
public:
    explicit Quotas(const std::vector<QuotaBinding>& bindings);
    Quota* operator[](PathId id) const { return by_path_[id - 1]; }
    Quota* server() const { return by_path_[0]; }
    bool empty() const { return groups_.empty(); }
    void report(std::ostream&) const;

private:
    std::vector<std::pair<Mask, std::unique_ptr<Quota>>> groups_;
    std::array<Quota*, max_paths> by_path_{};
};
} // namespace flayer
