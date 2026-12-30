#pragma once

#include "overlay/overlay.hpp"
#include "transport/transport.hpp"

#include <asio/steady_timer.hpp>

#include <array>

namespace flayer {
// The native side observes a local, atomically published roster only. Neither
// a slow HTTPS request nor an offline owner can stall packet processing.
class ManagedWatch {
public:
    ManagedWatch(Loop&, Service&, std::shared_ptr<const Overlay>);
    void refresh(bool force = true);
    void report() const;

private:
    void schedule();
    void suspend(bool revoked);
    void restrict_pins(const Overlay& next);
    void apply(const std::shared_ptr<const Overlay>& next);

    asio::steady_timer timer_;
    Service& service_;
    std::shared_ptr<const Overlay> current_;
    ManagedLease applied_, seen_;
    struct Stamp {
        std::uintmax_t device, inode;
        std::intmax_t seconds, nanos;
        bool operator==(const Stamp&) const = default;
    };
    static Stamp stamp(const std::filesystem::path&);
    std::optional<std::array<Stamp, 2>> stamp_;
    std::string failure_;
    bool suspended_{};
    bool restricted_{};
};
} // namespace flayer
