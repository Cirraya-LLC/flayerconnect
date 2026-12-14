#include "wire.hpp"

#include <algorithm>
#include <stdexcept>

namespace flayer {
namespace {
using Error = std::runtime_error;
constexpr auto nonce_size = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
constexpr auto tag_size = crypto_aead_xchacha20poly1305_ietf_ABYTES;
static_assert(nonce_size == 24 && tag_size == 16 &&
              crypto_aead_xchacha20poly1305_ietf_KEYBYTES == 32);

// Numbered services keep the same envelope size. Use a separate authenticated
// version so an older exit cannot mistake a numbered flow for its only service.
constexpr std::uint64_t flow_mask = (std::uint64_t{1} << 48) - 1;
std::array<Byte, 7> context(Protocol protocol, Role sender, PathId id, bool numbered) {
    return {'F',
            'L',
            'Y',
            static_cast<Byte>(numbered ? 2 : 1),
            static_cast<Byte>(protocol),
            static_cast<Byte>(sender == Role::entry ? 1 : 2),
            id};
}
template <class T> void put(std::span<Byte>& out, T x) {
    for (std::size_t i = 0; i < sizeof(x); ++i)
        out[i] = static_cast<Byte>(x >> ((sizeof(x) - i - 1) * 8));
    out = out.subspan(sizeof(T));
}
template <class T> T get(std::span<const Byte>& in) {
    T value = 0;
    for (auto b : in.first(sizeof(T)))
        value = static_cast<T>((value << 8) | b);
    in = in.subspan(sizeof(T));
    return value;
}

bool valid(const Frame& f, Protocol p, PathId path, bool numbered) {
    if (!bit(path) || f.source == Epoch{})
        return false;
    if (f.kind == Kind::ping || f.kind == Kind::pong)
        return !f.flow && f.serial && f.policy == Policy{} && f.body.empty() &&
               (f.kind == Kind::ping) == (f.destination == Epoch{});
    if (numbered != (f.policy.service != 0) || (numbered && f.flow > flow_mask))
        return false;
    if (!f.flow || f.destination == Epoch{} || !(f.policy.allowed & bit(path)) ||
        f.policy.mode < Mode::best || f.policy.mode > Mode::adaptive)
        return false;
    if (p == Protocol::udp)
        return f.kind == Kind::datagram && f.serial && f.body.size() <= udp_payload;
    if (f.kind == Kind::data)
        return f.serial && !f.body.empty() && f.body.size() <= tcp_chunk;
    if (!f.body.empty())
        return false;
    switch (f.kind) {
    case Kind::open:
        return f.serial == 1;
    case Kind::fin:
    case Kind::ack:
        return f.serial != 0;
    case Kind::reset:
        return f.serial == 0;
    default:
        return false;
    }
}
} // namespace

void generate_key(const std::filesystem::path& path) {
    Secret<32> key;
    crypto_aead_xchacha20poly1305_ietf_keygen(key.bytes.data());
    create_private_file(path, key.bytes);
}

Epoch random_epoch() {
    Epoch epoch;
    do {
        randombytes_buf(epoch.data(), epoch.size());
    } while (epoch == Epoch{});
    return epoch;
}

Codec::Codec(const std::filesystem::path& path, Protocol protocol, Role role, bool numbered)
    : protocol_(protocol), role_(role), numbered_(numbered) {
    if (role != Role::entry && role != Role::exit)
        throw Error("only tunnel endpoints can open a service key");
    read_key(path, key_.bytes);
}

std::string Codec::service_id() const {
    std::array<Byte, 16> fingerprint{};
    crypto_generichash(fingerprint.data(), fingerprint.size(), key_.bytes.data(), key_.bytes.size(),
                       nullptr, 0);
    std::array<char, 33> hex{};
    sodium_bin2hex(hex.data(), hex.size(), fingerprint.data(), fingerprint.size());
    return hex.data();
}

Bytes Codec::seal(PathId id, const Frame& frame) const {
    if (!valid(frame, protocol_, id, numbered_))
        throw Error("invalid outgoing frame");
    Bytes plain(overhead - nonce_size - tag_size + frame.body.size());
    std::span<Byte> cursor(plain);
    put(cursor, static_cast<Byte>(frame.kind));
    for (const auto* epoch : {&frame.source, &frame.destination}) {
        std::copy(epoch->begin(), epoch->end(), cursor.begin());
        cursor = cursor.subspan(epoch->size());
    }
    put(cursor, frame.flow | (std::uint64_t{frame.policy.service} << 48));
    put(cursor, frame.serial);
    put(cursor, static_cast<Byte>(frame.policy.mode));
    put(cursor, frame.policy.allowed);
    std::copy(frame.body.begin(), frame.body.end(), cursor.begin());
    const auto ad = context(protocol_, role_, id, numbered_);
    Bytes out(nonce_size + plain.size() + tag_size);
    randombytes_buf(out.data(), nonce_size);
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + nonce_size, nullptr, plain.data(),
                                                   plain.size(), ad.data(), ad.size(), nullptr,
                                                   out.data(), key_.bytes.data()) != 0)
        throw Error("encryption failed");
    return out;
}

std::optional<Frame> Codec::open(PathId id, std::span<const Byte> packet) const {
    if (packet.size() < overhead || packet.size() > max_wire(protocol_))
        return {};
    const auto sender = role_ == Role::entry ? Role::exit : Role::entry;
    const auto ad = context(protocol_, sender, id, numbered_);
    Bytes plain(packet.size() - nonce_size - tag_size);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            plain.data(), nullptr, nullptr, packet.data() + nonce_size, packet.size() - nonce_size,
            ad.data(), ad.size(), packet.data(), key_.bytes.data()) != 0)
        return {};
    std::span<const Byte> bytes(plain);
    Frame f;
    f.kind = static_cast<Kind>(get<Byte>(bytes));
    for (auto* epoch : {&f.source, &f.destination}) {
        std::copy_n(bytes.begin(), epoch->size(), epoch->begin());
        bytes = bytes.subspan(epoch->size());
    }
    f.flow = get<std::uint64_t>(bytes);
    if (numbered_) {
        f.policy.service = static_cast<ServiceId>(f.flow >> 48);
        f.flow &= flow_mask;
    }
    f.serial = get<std::uint64_t>(bytes);
    f.policy.mode = static_cast<Mode>(get<Byte>(bytes));
    f.policy.allowed = get<Mask>(bytes);
    f.body.assign(bytes.begin(), bytes.end());
    if (!valid(f, protocol_, id, numbered_))
        return {};
    return f;
}
} // namespace flayer
