#pragma once

#include "config.hpp"
#include "keys.hpp"

#include <array>
#include <span>
#include <vector>

namespace flayer {
using Byte = unsigned char;
using Bytes = std::vector<Byte>;
using Epoch = std::array<Byte, 16>;
enum class Kind : Byte {
    ping = 1,
    pong,
    datagram,
    open,
    data,
    fin,
    ack,
    reset,
    pause,
    gap,
    receipt,
    datagram_receipt,
    handoff
};

struct Frame {
    Kind kind{};
    Epoch source{}, destination{};
    std::uint64_t flow = 0;
    std::uint64_t serial = 0;
    Policy policy{};
    Bytes body;
    bool operator==(const Frame&) const = default;
};

inline constexpr std::size_t udp_payload = 1100;
inline constexpr std::size_t receipt_prefix = 16;

// Economy UDP reuses the wire serial. The high bits remain unique across
// all services for replay protection. The low bits count only this flow,
// so interleaving other customers cannot create gaps or displace its ACKs.
inline constexpr std::uint64_t max_datagram_index = (std::uint64_t{1} << 48) - 1;
constexpr std::uint64_t datagram_serial(std::uint64_t index, std::uint16_t sequence) {
    return (index << 16) | sequence;
}
constexpr std::uint64_t datagram_index(std::uint64_t serial) {
    return serial >> 16;
}
constexpr unsigned datagram_distance(std::uint64_t high, std::uint64_t low) {
    return static_cast<std::uint16_t>(high - low);
}
inline constexpr std::size_t tcp_chunk = 16384;
inline constexpr std::size_t overhead = 24 + 16 + 1 + 16 + 16 + 8 + 8 + 1 + 4;
constexpr std::size_t max_wire(Protocol p) {
    return overhead + (p == Protocol::udp ? udp_payload : tcp_chunk);
}

void generate_key(const std::filesystem::path& path);
Epoch random_epoch();

class Codec {
public:
    Codec(const std::filesystem::path& file, Protocol protocol, Role role, bool numbered = false,
          Cipher cipher = Cipher::xchacha20);
    std::string service_id() const;
    Codec(const Codec&) = delete;
    Codec& operator=(const Codec&) = delete;

    Bytes seal(PathId path, const Frame& frame) const;
    // Payload must not alias out. A stream prefix is outside the encrypted record.
    void seal_into(PathId path, const Frame& header, std::span<const Byte> payload, Bytes& out,
                   bool stream) const;
    std::optional<Frame> open(PathId path, std::span<const Byte> packet) const;

private:
    struct DirectionKeys {
        std::array<Secret<32>, max_paths> transmit, receive;
    };
    std::unique_ptr<DirectionKeys> keys_;
    Secret<32> key_;
    Protocol protocol_;
    Role role_;
    bool numbered_;
    Cipher cipher_;
};
} // namespace flayer
