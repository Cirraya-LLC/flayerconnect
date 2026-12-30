#pragma once

#include "output_queue.hpp"

#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/ip/udp.hpp>

#include <functional>
#include <memory>
#include <stdexcept>
#include <system_error>

namespace flayer {
using Tcp = asio::ip::tcp;
using Udp = asio::ip::udp;
using Error = std::error_code;
// Consume only already queued packets. Match TUN reads to UDP reads, reuse
// each reader's buffer and yield to control events after a small burst.
inline constexpr unsigned overlay_receive_burst = 8;
using Loop = asio::io_context;
inline Tcp::endpoint tcp_endpoint(const Endpoint& ep) {
    return {ep.address, ep.port};
}
inline Udp::endpoint udp_endpoint(const Endpoint& ep) {
    return {ep.address, ep.port};
}

// One event-loop-local pool, shared across all paths, bounded even when a
// slow path retains an entire write queue. Only completed writes return here.
class PacketPool {
public:
    Bytes acquire(std::size_t size);
    void recycle(Bytes&& packet);
    std::uint64_t hits() const { return hits_; }
    std::uint64_t misses() const { return misses_; }

private:
    static constexpr std::size_t small = 256;
    static constexpr std::size_t medium = max_wire(Protocol::udp) + 2;
    static unsigned group(std::size_t size) {
        return size <= small ? 0u : (size <= medium ? 1u : 2u);
    }
    std::array<std::vector<Bytes>, 3> cache_;
    unsigned limit_ = fc_runtime()->buffers;
    std::uint64_t hits_ = 0, misses_ = 0;
};

enum class Reception : std::uint8_t { authenticated, before_key, rejected };

struct Receiver {
    PacketPool& buffers;
    std::function<Reception(std::span<const Byte>)> incoming;
    std::function<void()> down;
    std::function<void()> start_probes;
    std::function<bool(std::size_t)> control_room;
    std::function<bool(std::size_t, std::size_t)> control_bytes;
    std::function<void(std::size_t)> control_refund;
    std::function<bool(const Address&)> allow_candidate;
};

class Transport {
public:
    virtual ~Transport() = default;
    // Binding is synchronous. Install callbacks only after all paths have
    // been reserved, so abandoning a proposed peer leaves no pending reads.
    virtual void start() = 0;
    virtual bool send(Bytes packet, Priority priority) = 0;
    virtual std::size_t queued_bytes() const { return 0; }
    virtual std::size_t extra() const { return 0; }
    virtual void set_peer(const Endpoint&) = 0;
    // Reserve replacement sockets before changing any live service. Discarding
    // the returned closure releases them without disturbing the old binding.
    using Rebind = std::function<void()>;
    virtual Rebind prepare_local(const Endpoint&, bool active) = 0;
    virtual void maintain(Time) {}
    virtual void lost_probes() {}
    virtual void refresh_underlay() {}
    virtual void discard_queued() {}
    virtual void enable(bool) {}
};
std::unique_ptr<Transport> connect_link(Loop&, const Config&, const Link&, Receiver);

class Service {
public:
    virtual ~Service() = default;
    virtual void flush_usage() {}
    virtual void report() const = 0;
    virtual void reload() { throw std::runtime_error("no permit configured"); }
    virtual void reconfigure(Config&&) {
        throw std::runtime_error("configuration reload unsupported for this role");
    }
};

struct Leg;
class Relay : public Service {
public:
    Relay(const Config& config, std::shared_ptr<Quotas> shared)
        : quotas_(shared ? std::move(shared) : std::make_shared<Quotas>(config.quotas)),
          protocol_(config.protocol), listen_(config.listen), left_(config.left),
          right_(config.right), target_source_(config.target_source) {}
    void reconfigure(Config&& next) override {
        if (next.role != Role::relay || protocol_ != next.protocol || listen_ != next.listen ||
            left_ != next.left || right_ != next.right || target_source_ != next.target_source)
            throw std::runtime_error("relay addresses and protocol require a restart");
        Quotas checked(next.quotas);
        prepare_quotas(next);
        *quotas_ = std::move(checked);
    }
    virtual void configure(const Leg& leg) = 0;
    virtual std::uint64_t forwarded_bytes() const = 0;
    virtual bool registered(const Address&) const { return false; }

protected:
    virtual void prepare_quotas(const Config&) {}
    std::shared_ptr<Quotas> quotas_;

private:
    Protocol protocol_;
    Endpoint listen_, left_, right_;
    std::optional<Address> target_source_;
};

class Tunnel : public Service {
public:
    virtual void relocate(const std::vector<Link>& links) = 0;
    virtual bool meter_control(PathId id, std::size_t tx, std::size_t rx) = 0;
    virtual void segment_quality(PathId id, double jitter, double loss) = 0;
};

std::unique_ptr<Service> make_direct(Loop&, DirectConfig);
std::unique_ptr<Relay> make_relay(Loop&, const Config&, std::shared_ptr<Quotas> shared = {});
std::unique_ptr<Tunnel> make_forwarder(Loop&, const Config&);
std::unique_ptr<Service> make_mesh(Loop&, Config);
} // namespace flayer
