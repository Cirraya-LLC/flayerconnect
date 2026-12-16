#pragma once

#include "delivery.hpp"
#include "demand.hpp"
#include "permit.hpp"
#include "rate.hpp"
#include "transport.hpp"

#include <asio/steady_timer.hpp>

namespace flayer {
struct Route {
    std::uint64_t id;
    Policy policy;
    Selector selector{};
    Choice choice{};
    const char* reason = "initial";
    std::uint32_t switches = 0;
    PathId previous = 0;
    std::unique_ptr<DemandTracker> tracker{};
    Demand demand = Demand::interactive;
    unsigned class_changes{};
    void observe(std::size_t bytes, Time now) {
        if (policy.mode != Mode::automatic && policy.mode != Mode::bandwidth)
            return;
        if (!tracker)
            tracker = std::make_unique<DemandTracker>();
        tracker->observe(bytes, now);
    }
    // A low-rate user should not set a speed limit for the next download.
    bool measure(Time now) const { return tracker && tracker->current(now) == Demand::bulk; }
};

class Forwarder : public Tunnel {
public:
    Forwarder(Loop& io, const Config& config);
    void report() const override;
    void reload() override;
    void reconfigure(Config&&) override;
    void relocate(const std::vector<Link>&) override;
    bool meter_control(PathId, std::size_t tx, std::size_t rx) override;
    void segment_quality(PathId, double jitter, double loss) override;

protected:
    virtual void receive(Frame, PathId) = 0;
    virtual void tick(Time) = 0;
    virtual bool has_flows() const = 0;
    virtual bool can_idle() const = 0;
    virtual void remap(const Config&) = 0;
    virtual void forget_peer() = 0;
    virtual void report_flows() const = 0;
    void report_route(const Route&, const Address&) const;
    std::uint64_t opened(ServiceId);
    void closed(ServiceId);
    void delivered(ServiceId, std::size_t bytes);
    void sent(ServiceId, std::size_t bytes);
    enum class Trigger : std::uint8_t { automatic, timeout, peer };
    bool select(Route& flow, Time now, Trigger trigger = Trigger::automatic);
    bool allowed(const Policy& policy) {
        check_expiry();
        return (policy.allowed & enabled_) != 0;
    }
    bool eligible(PathId id) const {
        return (bit(id) & enabled_ & ~paused_ & ~peer_paused_) && paths_[table_.index(id)].live &&
               !usage_[table_.index(id)].exhausted;
    }
    void credited(PathId path, std::size_t bytes, Time sent, Time now);
    // A single, unambiguous send can be credited when its receipt arrives.
    PathId send(Route& flow, Kind kind, std::uint64_t serial, std::span<const Byte> data = {},
                PathId reply_on = 0, bool repair = false);
    Millis recovery_wait(const Route& route, PathId id) const;
    void received_feedback(Route& route, PathId path) {
        confirmed_ |= bit(path);
        if (path == route.choice.primary)
            route.selector.confirmed(path);
    }
    bool recover(Route& route, PathId delayed, Time now, Trigger trigger = Trigger::timeout);
    void follow_handoff(Route& route, PathId path);
    void repair(Route& route, Kind kind, std::uint64_t serial, std::span<const Byte> data) {
        send(route, kind, serial, data, 0, true);
        ++retries_;
    }
    bool entry() const { return cfg_.role == Role::entry; }
    bool paired() const { return remote_.has_value(); }
    bool has_budget(const Policy& policy) const {
        return (policy.allowed & enabled_ & ~paused_ & ~peer_paused_) != 0;
    }
    // A brief race between the two directions of the initial handshake must
    // not create an unbounded queue or deliver very late real-time traffic.
    static constexpr std::size_t startup_limit = 64;
    static constexpr Millis startup_wait{1000};

    Loop& io_;
    Config cfg_;
    PayloadRates rates_;
    std::uint64_t duplicates_ = 0, rejected_ = 0, retries_ = 0;
    std::uint64_t cache_evictions_ = 0, early_switches_ = 0, peer_handoffs_ = 0;

private:
    void change_link(std::size_t i, const Link&, Mask active);
    void apply(Mask);
    Permit read_permit() const;
    void apply_permit(Permit next);
    void refresh_addresses(Time now);
    void check_expiry();
    void refresh_quotas();
    void flush_usage() override;
    void observe_transport(std::size_t, Time);
    void pause_group(Quota*);
    void notify_peer(Time now);
    void peer_pause(Mask paused, Time now);
    bool claim(std::size_t i, std::size_t tx, std::size_t rx);
    void heartbeat();
    void probe(Time now);
    void drain_early(Time now);
    void clear_early();
    bool any_live() const;
    void wake_probes();
    bool incoming(std::size_t index, std::span<const Byte> packet);
    void down(std::size_t index);
    bool transmit(std::size_t index, const Frame& frame, std::span<const Byte> data = {},
                  bool repair = false, Priority priority = Priority::normal);
    bool room(std::size_t index, std::size_t size);
    std::size_t wire_bytes(std::size_t size) const;
    struct Usage {
        std::uint64_t tx = 0, rx = 0, probes = 0, payload = 0, controls = 0, control_rx = 0;
        std::uint64_t header_tx{}, header_rx{}, cookie{};
        unsigned retransmits{}, timeouts{};
        std::uint64_t feedback_bytes{}, piggybacks{}, repair_bytes{}, repairs{}, quiet_skips{};
        std::uint64_t verify_after{};
        Time protect_until{}, probed{};
        bool exhausted = false;
        DeliveryRate delivery;
        Time reset{};
    };
    struct PortUsage {
        std::uint64_t opened = 0, active = 0, sent = 0, delivered = 0;
    };

    Quotas quotas_;
    Mask paused_ = 0, peer_paused_ = 0;
    Time peer_resume_{}, next_notice_{};
    // Pings have opaque sequence numbers. Advertise support there so
    // older peers never receive an unfamiliar frame on the surviving leg.
    static constexpr std::uint64_t pause_support = std::uint64_t{1} << 63;
    Epoch pause_peer_{};
    std::uint64_t notice_sent_ = 0, notice_seen_ = 0;
    unsigned notices_ = 0;
    Codec codec_;
    std::optional<Permit> permit_;
    Mask enabled_ = 0;
    Epoch local_ = random_epoch();
    std::optional<Epoch> remote_;
    struct Early {
        Time deadline;
        Frame frame;
        PathId path;
    };
    std::vector<Early> early_;
    std::uint64_t pinned_through_ = 0;
    Time next_wake_{};
    Time next_interfaces_{};
    bool interface_error_ = false;
    Mask unavailable_devices_ = 0;
    std::vector<Path> paths_;
    std::vector<Mask> domains_;
    RouteTable table_;
    bool rank_dirty_ = true;
    PacketPool buffers_;
    std::vector<Health> health_;
    std::array<Usage, max_paths> usage_{};
    std::map<ServiceId, PortUsage> ports_;
    std::uint64_t opened_ = 0, delivered_ = 0;
    std::vector<std::unique_ptr<Transport>> links_;
    asio::steady_timer timer_;
    unsigned warmup_probes_ = 4;
    Time next_probe_{};
    Millis idle_delay_{};
    bool idle_ = false;
    bool active_since_tick_ = false;
    Time quiet_after_{};
    std::uint64_t idle_ticks_{};
    Mask economical_ = 0, busy_ = 0, confirmed_ = 0, standard_ = 0, suspect_ = 0, overdue_ = 0;
    std::uint64_t ping_ = pause_support, packets_ = 0, copies_ = 0, failed_ = 0, invalid_ = 0;
};
std::unique_ptr<Tunnel> make_udp_forwarder(Loop&, const Config&);
std::unique_ptr<Tunnel> make_tcp_forwarder(Loop&, const Config&);
} // namespace flayer
