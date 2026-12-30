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
static_assert(crypto_secretbox_NONCEBYTES == nonce_size && crypto_secretbox_MACBYTES == tag_size &&
              crypto_secretbox_KEYBYTES == 32 && crypto_aead_aes256gcm_KEYBYTES == 32 &&
              crypto_aead_aes256gcm_ABYTES == tag_size && crypto_aead_aes256gcm_NPUBBYTES == 12);

// Extend the AES nonce using libsodium's PRF construction. A fresh random
// 128-bit prefix selects a per-record subkey. The remaining 64 bits are
// left-padded to a GCM nonce. Never truncate a random nonce to 96 bits.
struct AesRecord {
    Secret<32> key;
    std::array<Byte, 12> iv{};
    AesRecord(const Secret<32>& base, const Byte* nonce) {
        if (crypto_core_hchacha20(key.bytes.data(), nonce, base.bytes.data(), nullptr) != 0)
            throw Error("record key derivation failed");
        std::copy_n(nonce + 16, 8, iv.begin() + 4);
    }
};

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

bool valid(const Frame& f, Protocol p, PathId path, bool numbered, std::span<const Byte> payload) {
    const auto size = payload.size();
    if (!bit(path) || f.source == Epoch{})
        return false;
    if (f.kind == Kind::ping || f.kind == Kind::pong)
        return !f.flow && f.serial && f.policy == Policy{} && size == 0 &&
               (f.kind == Kind::ping) == (f.destination == Epoch{});
    if (f.kind == Kind::pause)
        return !f.flow && f.serial && f.destination != Epoch{} && size == 0 && !f.policy.service &&
               f.policy.mode == Mode::best && !(f.policy.allowed & bit(path));
    if (numbered != (f.policy.service != 0) || (numbered && f.flow > flow_mask))
        return false;
    if (!f.flow || f.destination == Epoch{} || !(f.policy.allowed & bit(path)) ||
        f.policy.mode < Mode::best || f.policy.mode > Mode::cost)
        return false;
    if (uses_feedback(f.policy.mode) && p == Protocol::udp && !datagram_index(f.serial))
        return false;
    if (f.kind == Kind::handoff)
        return uses_feedback(f.policy.mode) && f.serial &&
               (p == Protocol::udp ? size <= udp_payload : size && size <= tcp_chunk);
    if (f.kind == Kind::gap)
        return p == Protocol::tcp && f.serial && !size;
    if (f.kind == Kind::receipt)
        return p == Protocol::udp && uses_feedback(f.policy.mode) && f.serial && size == 8;
    if (f.kind == Kind::fragment) {
        if (p != Protocol::udp || !f.serial || size <= fragment_prefix || size > udp_payload)
            return false;
        const auto part = DatagramFragment::read(payload);
        return part.total > min_record_payload && part.total <= max_datagram_payload &&
               part.count >= 2 && part.count <= max_fragments && part.index < part.count &&
               (!part.handoff || uses_feedback(f.policy.mode)) &&
               size == fragment_prefix + part.size();
    }
    if (p == Protocol::udp)
        return f.serial && size <= udp_payload &&
               (f.kind == Kind::datagram ||
                (f.kind == Kind::datagram_receipt && uses_feedback(f.policy.mode) &&
                 size >= receipt_prefix));
    if (f.kind == Kind::data)
        return f.serial && size != 0 && size <= tcp_chunk;
    if (size != 0)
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

Codec::Codec(const std::filesystem::path& path, Protocol protocol, Role role, bool numbered,
             Cipher cipher)
    : protocol_(protocol), role_(role), numbered_(numbered), cipher_(cipher) {
    read_key(path, key_.bytes);
    initialize();
}

Codec::Codec(const Secret<32>& key, Protocol protocol, Role role, bool numbered, Cipher cipher)
    : protocol_(protocol), role_(role), numbered_(numbered), cipher_(cipher) {
    key_.bytes = key.bytes;
    initialize();
}

void Codec::initialize() {
    const auto role = role_;
    const auto cipher = cipher_;
    if (role != Role::entry && role != Role::exit)
        throw Error("only tunnel endpoints can open a service key");
    if (cipher == Cipher::aes256gcm && !crypto_aead_aes256gcm_is_available())
        throw Error(
            "aes-256-gcm is unavailable on this host; select xchacha20-poly1305 on both endpoints");
    // The original XChaCha20 format remains byte-compatible. Opt-in modes
    // use different keys for each suite, service version, protocol, direction
    // and path. This also binds context for secretbox, which has no AD input.
    if (cipher == Cipher::xchacha20)
        return;
    keys_ = std::make_unique<DirectionKeys>();
    const auto derive = [&](Secret<32>& output, Role sender, PathId id) {
        std::uint64_t index = static_cast<Byte>(cipher);
        for (const auto b : context(protocol_, sender, id, numbered_))
            index = (index << 8) | b;
        if (crypto_kdf_derive_from_key(output.bytes.data(), output.bytes.size(), index, "FLCIPH01",
                                       key_.bytes.data()) != 0)
            throw Error("tunnel key derivation failed");
    };
    for (PathId id = 1; id <= max_paths; ++id) {
        derive(keys_->transmit[id - 1], role, id);
        derive(keys_->receive[id - 1], role == Role::entry ? Role::exit : Role::entry, id);
    }
}

std::string Codec::service_id() const {
    return key_id(key_.bytes);
}

Bytes Codec::seal(PathId id, const Frame& frame) const {
    Bytes out;
    seal_into(id, frame, frame.body, out, false);
    return out;
}

void Codec::seal_into(PathId id, const Frame& frame, std::span<const Byte> payload, Bytes& out,
                      bool stream) const {
    if (!valid(frame, protocol_, id, numbered_, payload))
        throw Error("invalid outgoing frame");
    const auto size = overhead + payload.size();
    out.resize(size + (stream ? 2u : 0u));
    if (stream) {
        out[0] = static_cast<Byte>(size >> 8);
        out[1] = static_cast<Byte>(size);
    }
    auto* nonce = out.data() + (stream ? 2 : 0);
    const std::span<Byte> plain(nonce + nonce_size, size - nonce_size - tag_size);
    auto cursor = plain;
    put(cursor, static_cast<Byte>(frame.kind));
    for (const auto* epoch : {&frame.source, &frame.destination}) {
        std::copy(epoch->begin(), epoch->end(), cursor.begin());
        cursor = cursor.subspan(epoch->size());
    }
    put(cursor, frame.flow | (std::uint64_t{frame.policy.service} << 48));
    put(cursor, frame.serial);
    put(cursor, static_cast<Byte>(frame.policy.mode));
    put(cursor, frame.policy.allowed);
    std::copy(payload.begin(), payload.end(), cursor.begin());
    const auto ad = context(protocol_, role_, id, numbered_);
    randombytes_buf(nonce, nonce_size);
    auto* tag = plain.data() + plain.size();
    int rc = -1;
    switch (cipher_) {
    case Cipher::xchacha20:
        rc = crypto_aead_xchacha20poly1305_ietf_encrypt(plain.data(), nullptr, plain.data(),
                                                        plain.size(), ad.data(), ad.size(), nullptr,
                                                        nonce, key_.bytes.data());
        break;
    case Cipher::xsalsa20:
        rc = crypto_secretbox_detached(plain.data(), tag, plain.data(), plain.size(), nonce,
                                       keys_->transmit[id - 1].bytes.data());
        break;
    case Cipher::aes256gcm: {
        const AesRecord record(keys_->transmit[id - 1], nonce);
        rc = crypto_aead_aes256gcm_encrypt(plain.data(), nullptr, plain.data(), plain.size(),
                                           ad.data(), ad.size(), nullptr, record.iv.data(),
                                           record.key.bytes.data());
        break;
    }
    case Cipher::none:
        rc = crypto_generichash(tag, tag_size, nonce, size - tag_size,
                                keys_->transmit[id - 1].bytes.data(), key_.bytes.size());
        break;
    }
    if (rc != 0)
        throw Error("record protection failed");
}

std::optional<Frame> Codec::open(PathId id, std::span<const Byte> packet) const {
    if (!bit(id) || packet.size() < overhead || packet.size() > max_wire(protocol_))
        return {};
    const auto sender = role_ == Role::entry ? Role::exit : Role::entry;
    const auto ad = context(protocol_, sender, id, numbered_);
    alignas(64) std::array<Byte, max_wire(Protocol::tcp) - nonce_size - tag_size> plain;
    const auto body = packet.subspan(nonce_size, packet.size() - nonce_size - tag_size);
    const auto* tag = packet.last(tag_size).data();
    int rc = -1;
    switch (cipher_) {
    case Cipher::xchacha20:
        rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
            plain.data(), nullptr, nullptr, body.data(), body.size() + tag_size, ad.data(),
            ad.size(), packet.data(), key_.bytes.data());
        break;
    case Cipher::xsalsa20:
        rc = crypto_secretbox_open_detached(plain.data(), body.data(), tag, body.size(),
                                            packet.data(), keys_->receive[id - 1].bytes.data());
        break;
    case Cipher::aes256gcm: {
        const AesRecord record(keys_->receive[id - 1], packet.data());
        rc = crypto_aead_aes256gcm_decrypt(plain.data(), nullptr, nullptr, body.data(),
                                           body.size() + tag_size, ad.data(), ad.size(),
                                           record.iv.data(), record.key.bytes.data());
        break;
    }
    case Cipher::none: {
        std::array<Byte, tag_size> mac{};
        if (crypto_generichash(mac.data(), tag_size, packet.data(), packet.size() - tag_size,
                               keys_->receive[id - 1].bytes.data(), key_.bytes.size()) != 0)
            return {};
        rc = sodium_memcmp(tag, mac.data(), tag_size);
        break;
    }
    }
    if (rc != 0)
        return {};
    std::span<const Byte> bytes =
        cipher_ == Cipher::none ? body : std::span<const Byte>(plain.data(), body.size());
    Frame f;
    const auto kind = get<Byte>(bytes);
    if (kind < static_cast<Byte>(Kind::ping) || kind > static_cast<Byte>(Kind::fragment))
        return {};
    f.kind = static_cast<Kind>(kind);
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
    const auto mode = get<Byte>(bytes);
    if (mode < static_cast<Byte>(Mode::best) || mode > static_cast<Byte>(Mode::cost))
        return {};
    f.policy.mode = static_cast<Mode>(mode);
    f.policy.allowed = get<Mask>(bytes);
    if (!valid(f, protocol_, id, numbered_, bytes))
        return {};
    f.body.assign(bytes.begin(), bytes.end());
    return f;
}
} // namespace flayer
