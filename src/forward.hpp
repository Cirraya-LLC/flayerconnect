#pragma once

#include "transport.hpp"

#include <asio/steady_timer.hpp>

namespace flayer {
struct Route {
    std::uint64_t id;
    Policy policy;
    Selector selector{};
    Choice choice{};
};

class Forwarder : public Service {
public:
    Forwarder(Loop& io, const Config& config);
    void report() const override;

protected:
    virtual void receive(Frame) = 0;
    virtual void tick(Time) = 0;
    bool select(Route& flow, Time now);
    void send(Route& flow, Kind kind, std::uint64_t serial, const Bytes& data = {});
    bool entry() const { return cfg_.role == Role::entry; }

    Loop& io_;
    const Config cfg_;
    std::uint64_t opened_ = 0, delivered_ = 0, duplicates_ = 0, rejected_ = 0, retries_ = 0;

private:
    void heartbeat();
    bool incoming(std::size_t index, std::span<const Byte> packet);
    void down(std::size_t index);
    bool transmit(std::size_t index, const Frame& frame);
    bool room(std::size_t index, std::size_t size);
    std::size_t wire_bytes(std::size_t size) const;
    struct Usage {
        std::uint64_t tx = 0, rx = 0;
        bool exhausted = false;
    };

    Codec codec_;
    Epoch local_ = random_epoch();
    std::optional<Epoch> remote_;
    std::vector<Path> paths_;
    std::vector<Health> health_;
    std::array<Usage, max_paths> usage_{};
    std::vector<std::unique_ptr<Transport>> links_;
    asio::steady_timer timer_;
    std::uint64_t ping_ = 0, packets_ = 0, copies_ = 0, failed_ = 0, invalid_ = 0;
};
std::unique_ptr<Service> make_udp_forwarder(Loop&, const Config&);
std::unique_ptr<Service> make_tcp_forwarder(Loop&, const Config&);
} // namespace flayer
