#pragma once

#include "transport.hpp"

namespace flayer {
struct BackendTarget;

// One pool per TCP listener or exit service. A staged reload can share the
// observations for unchanged addresses without changing the live target order.
class BackendPool {
public:
    BackendPool(const BackendPool* previous, const Endpoint& primary,
                std::span<const Endpoint> backups, Millis timeout, Millis cooldown,
                std::optional<Address> source = {});
    void report(const std::variant<Endpoint, ServiceId>& key) const;

private:
    friend class BackendConnection;
    std::vector<std::shared_ptr<BackendTarget>> targets_;
    Millis timeout_, cooldown_;
    std::optional<Address> source_;
};

// Only the initial handshake can fail over. After success the caller keeps the
// connected socket and owns every application read, write and half-close.
class BackendConnection {
public:
    using Handler = std::function<void(Error)>;
    void start(Tcp::socket& socket, const BackendPool& pool, Handler complete);
    bool stale(const BackendPool& pool) const;
    void close();

private:
    struct Dial;
    std::weak_ptr<Dial> pending_;
    std::shared_ptr<BackendTarget> active_;
};
} // namespace flayer
