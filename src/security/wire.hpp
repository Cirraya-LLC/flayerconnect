#pragma once

#include "config/config.hpp"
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
    handoff,
    fragment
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
inline constexpr std::size_t min_record_payload = 408;
inline constexpr std::size_t max_datagram_payload = 1500;
inline constexpr std::size_t fragment_prefix = 4;
inline constexpr std::size_t max_fragments = 4;
static_assert((min_record_payload - fragment_prefix) * max_fragments >= max_datagram_payload);
inline constexpr std::size_t receipt_prefix = 16;

// One datagram serial covers all its independently authenticated records.
// Equal-width pieces (apart from the tail) give every byte a unique offset.
struct DatagramFragment {
    std::size_t total, count, index;
    bool handoff;

    std::size_t width() const { return (total + count - 1) / count; }
    std::size_t offset() const { return index * width(); }
    std::size_t size() const { return index + 1 == count ? total - offset() : width(); }
    void write(std::span<Byte> out) const {
        out[0] = static_cast<Byte>(total >> 8);
        out[1] = static_cast<Byte>(total);
        out[2] = static_cast<Byte>(count | (handoff ? 0x80u : 0u));
        out[3] = static_cast<Byte>(index);
    }
    static DatagramFragment read(std::span<const Byte> in) {
        return {(std::size_t{in[0]} << 8) | in[1], in[2] & 0x7fu, in[3], (in[2] & 0x80u) != 0};
    }
};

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
    Codec(const Secret<32>& key, Protocol protocol, Role role, bool numbered, Cipher cipher);
    std::string service_id() const;
    Codec(const Codec&) = delete;
    Codec& operator=(const Codec&) = delete;

    Bytes seal(PathId path, const Frame& frame) const;
    // Payload must not alias out. A stream prefix is outside the encrypted record.
    void seal_into(PathId path, const Frame& header, std::span<const Byte> payload, Bytes& out,
                   bool stream) const;
    std::optional<Frame> open(PathId path, std::span<const Byte> packet) const;

private:
    void initialize();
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
