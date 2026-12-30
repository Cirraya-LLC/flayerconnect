#pragma once
#include "mesh.hpp"
#include "transport/transport.hpp"
namespace flayer {
// Authenticated link-local RTT samples. Each reply carries only the recent
// downstream observations along the same fixed circuit in that direction.
class Segments {
public:
    using Transmit = std::function<bool(PathId, const Endpoint&, std::span<const Byte>)>;
    using Registered = std::function<bool(PathId, const Address&)>;
    Segments(const Config&, Tunnel*, Transmit, Registered);
    void reset();
    void tick(Time now, const Locations&);
    bool receive(std::span<const Byte>, const Endpoint& from, const Locations&);
    void report(std::ostream&) const;
    static constexpr std::size_t wire_size = 114;

private:
    using Field = std::array<Byte, 2>;
    struct Hop {
        Field latency{}, jitter{}, loss{};
        Byte age{};
    };
    using Trail = std::array<Hop, 7>;
    struct Packet {
        std::array<Byte, 4> magic{'F', 'S', 'G', 1};
        Epoch network{}, nonce{};
        Byte protocol{}, id{}, sender{}, receiver{}, reply{};
        Trail trail{};
        std::array<Byte, 24> tag{};
    };
    static_assert(sizeof(Packet) == wire_size);
    struct Direction {
        Epoch nonce{};
        Time sent{}, last{};
        unsigned samples{};
        double latency{}, jitter{}, loss{};
        Trail next{};
    };
    struct Observation {
        std::array<Direction, 2> sides{};
        const Circuit* circuit{};
        Byte pos{};
        Endpoint client{};
        Time valid_until{};
    };
    static Field encode(double value, double unit);
    static double decode(Field value, double unit);
    void authenticate(Packet&) const;
    Endpoint endpoint(const Circuit&, Byte pos, const Locations&) const;
    void publish(const Observation&, Time now) const;
    Trail trail(const Observation&, unsigned direction, Time now) const;
    const Config& cfg_;
    Tunnel* tunnel_;
    Transmit send_;
    Registered registered_;
    Secret<32> key_;
    std::array<Observation, max_paths> observations_{};
    Time next_{};
};
} // namespace flayer
