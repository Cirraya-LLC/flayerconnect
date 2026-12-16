#pragma once

#include "health_snapshot.hpp"
#include "transport.hpp"

#include <asio/steady_timer.hpp>

namespace flayer {
struct UdpTarget;

// A connected application socket never changes targets. A withdrawn binding
// must be closed before the next datagram can create a different association.
class UdpBinding {
public:
    bool expired() const;
    void opened();
    void closed();

private:
    friend class UdpBackends;
    std::shared_ptr<UdpTarget> target_;
};

class UdpBackends {
public:
    UdpBackends(Loop& io, std::function<void()> withdraw)
        : timer_(io), withdraw_(std::move(withdraw)) {}
    void configure(const UdpPools& pools);
    bool select(const UdpPoolKey& key, UdpBinding& binding, Endpoint& destination) const;
    bool keep(const UdpPoolKey& key, const UdpBinding& binding, bool same_primary) const;
    void report() const;

private:
    using Candidates = std::vector<std::shared_ptr<UdpTarget>>;
    struct File {
        HealthSnapshot snapshot;
        const HealthTable* states{}; // Owned by snapshot, refreshed before each use.
        std::map<std::string, Endpoint> names;
        Candidates targets;
    };
    void refresh(bool reconcile);
    asio::steady_timer timer_;
    std::function<void()> withdraw_;
    std::map<UdpPoolKey, Candidates> pools_;
    std::map<std::filesystem::path, File> files_;
};
} // namespace flayer
