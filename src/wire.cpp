#include "wire.hpp"

#include <fcntl.h>
#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <stdexcept>
#include <system_error>

namespace flayer {
namespace {
using Error = std::runtime_error;
constexpr auto nonce_size = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
constexpr auto tag_size = crypto_aead_xchacha20poly1305_ietf_ABYTES;
static_assert(nonce_size == 24 && tag_size == 16 &&
              crypto_aead_xchacha20poly1305_ietf_KEYBYTES == 32);

struct File {
    int fd;
    ~File() {
        if (fd >= 0)
            ::close(fd);
    }
};
struct Secret {
    std::array<Byte, 32> bytes;
    ~Secret() { sodium_memzero(bytes.data(), bytes.size()); }
};

std::array<Byte, 7> context(Protocol protocol, Role sender, PathId id) {
    return {'F',
            'L',
            'Y',
            1,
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

bool valid(const Frame& f, Protocol p, PathId path) {
    if (!bit(path) || f.source == Epoch{})
        return false;
    if (f.kind == Kind::ping || f.kind == Kind::pong)
        return !f.flow && f.serial && f.policy == Policy{} && f.body.empty() &&
               (f.kind == Kind::ping) == (f.destination == Epoch{});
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
    File file{::open(path.c_str(), O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, 0600)};
    if (file.fd < 0)
        throw std::system_error(errno, std::generic_category(), "create key");
    Secret key;
    crypto_aead_xchacha20poly1305_ietf_keygen(key.bytes.data());
    if (::write(file.fd, key.bytes.data(), key.bytes.size()) !=
            static_cast<ssize_t>(key.bytes.size()) ||
        ::fsync(file.fd) != 0) {
        ::unlink(path.c_str());
        throw Error("could not write the entire key");
    }
}

Epoch random_epoch() {
    Epoch epoch;
    do {
        randombytes_buf(epoch.data(), epoch.size());
    } while (epoch == Epoch{});
    return epoch;
}

Codec::Codec(const std::filesystem::path& path, Protocol protocol, Role role)
    : protocol_(protocol), role_(role) {
    File file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat st{};
    if (file.fd < 0 || ::fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0077) ||
        st.st_size != static_cast<off_t>(key_.size()) || role == Role::relay)
        throw Error("expected a private 32-byte key file (mode 0600)");
    Secret key;
    if (::read(file.fd, key.bytes.data(), key.bytes.size()) !=
        static_cast<ssize_t>(key.bytes.size()))
        throw Error("cannot read key");
    key_ = key.bytes;
}
Codec::~Codec() {
    sodium_memzero(key_.data(), key_.size());
}

Bytes Codec::seal(PathId id, const Frame& frame) const {
    if (!valid(frame, protocol_, id))
        throw Error("invalid outgoing frame");
    Bytes plain(overhead - nonce_size - tag_size + frame.body.size());
    std::span<Byte> cursor(plain);
    put(cursor, static_cast<Byte>(frame.kind));
    for (const auto* epoch : {&frame.source, &frame.destination}) {
        std::copy(epoch->begin(), epoch->end(), cursor.begin());
        cursor = cursor.subspan(epoch->size());
    }
    put(cursor, frame.flow);
    put(cursor, frame.serial);
    put(cursor, static_cast<Byte>(frame.policy.mode));
    put(cursor, frame.policy.allowed);
    std::copy(frame.body.begin(), frame.body.end(), cursor.begin());
    const auto ad = context(protocol_, role_, id);
    Bytes out(nonce_size + plain.size() + tag_size);
    randombytes_buf(out.data(), nonce_size);
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + nonce_size, nullptr, plain.data(),
                                                   plain.size(), ad.data(), ad.size(), nullptr,
                                                   out.data(), key_.data()) != 0)
        throw Error("encryption failed");
    return out;
}

std::optional<Frame> Codec::open(PathId id, std::span<const Byte> packet) const {
    if (packet.size() < overhead || packet.size() > max_wire(protocol_))
        return {};
    const auto sender = role_ == Role::entry ? Role::exit : Role::entry;
    const auto ad = context(protocol_, sender, id);
    Bytes plain(packet.size() - nonce_size - tag_size);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            plain.data(), nullptr, nullptr, packet.data() + nonce_size, packet.size() - nonce_size,
            ad.data(), ad.size(), packet.data(), key_.data()) != 0)
        return {};
    std::span<const Byte> bytes(plain);
    Frame f;
    f.kind = static_cast<Kind>(get<Byte>(bytes));
    for (auto* epoch : {&f.source, &f.destination}) {
        std::copy_n(bytes.begin(), epoch->size(), epoch->begin());
        bytes = bytes.subspan(epoch->size());
    }
    f.flow = get<std::uint64_t>(bytes);
    f.serial = get<std::uint64_t>(bytes);
    f.policy.mode = static_cast<Mode>(get<Byte>(bytes));
    f.policy.allowed = get<Mask>(bytes);
    f.body.assign(bytes.begin(), bytes.end());
    if (!valid(f, protocol_, id))
        return {};
    return f;
}
} // namespace flayer
