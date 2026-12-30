#include "permit.hpp"
#include "keys.hpp"

#include <cerrno>
#include <charconv>
#include <chrono>
#include <fcntl.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace flayer {
namespace {
using Error = std::runtime_error;
using PublicKey = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>;
using Signature = std::array<unsigned char, crypto_sign_BYTES>;
constexpr std::string_view prefix = "flayer-paths-v1";

template <std::size_t N> std::string to_hex(const std::array<unsigned char, N>& binary) {
    std::array<char, 2 * N + 1> text{};
    sodium_bin2hex(text.data(), text.size(), binary.data(), binary.size());
    return text.data();
}

template <std::size_t N> std::array<unsigned char, N> from_hex(std::string_view text) {
    std::array<unsigned char, N> result{};
    if (text.size() != 2 * N ||
        sodium_hex2bin(result.data(), N, text.data(), text.size(), nullptr, nullptr, nullptr) !=
            0 ||
        to_hex(result) != text)
        throw Error("invalid hexadecimal value in permit");
    return result;
}

std::uint64_t decimal(std::string_view text) {
    std::uint64_t value = 0;
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{} || end != text.data() + text.size() || std::to_string(value) != text)
        throw Error("invalid unsigned number in permit");
    return value;
}

std::string message(std::string_view id, const Permit& p) {
    return std::string(prefix) + " " + std::string(id) + " " + std::to_string(p.revision) + " " +
           std::to_string(p.expires) + " " + std::to_string(p.allowed);
}

std::string read_line(const std::filesystem::path& file) {
    const int fd = ::open(file.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0)
        throw Error("cannot open permit file");
    struct stat st{};
    std::array<char, 320> buf{};
    const bool regular = ::fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    const auto size = regular ? ::read(fd, buf.data(), buf.size()) : -1;
    ::close(fd);
    if (size < 1 || size != st.st_size || static_cast<std::size_t>(size) >= buf.size())
        throw Error("bad permit file size");
    std::string line(buf.data(), static_cast<std::size_t>(size));
    if (line.ends_with('\n'))
        line.pop_back();
    return line;
}

const unsigned char* bytes(const std::string& text) {
    return reinterpret_cast<const unsigned char*>(text.data());
}
} // namespace

std::uint64_t unix_seconds() {
    using namespace std::chrono;
    return static_cast<std::uint64_t>(
        duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
}

std::string generate_signer(const std::filesystem::path& key) {
    PublicKey pub{};
    Secret<crypto_sign_SECRETKEYBYTES> secret;
    if (crypto_sign_keypair(pub.data(), secret.bytes.data()) != 0)
        throw Error("key generation failed");
    create_private_file(key, secret.bytes);
    return to_hex(pub);
}

std::string sign_permit(const std::filesystem::path& key, std::string_view service,
                        std::string_view revision, std::string_view expires,
                        std::string_view paths) {
    from_hex<16>(service);
    const Permit p{decimal(revision), decimal(expires), paths == "none" ? 0 : parse_paths(paths)};
    if (!p.revision || p.expires <= unix_seconds())
        throw Error("need a positive revision and a future expiry");
    Secret<crypto_sign_SECRETKEYBYTES> secret, derived;
    read_key(key, secret.bytes);
    Secret<crypto_sign_SEEDBYTES> seed;
    PublicKey pub{};
    crypto_sign_ed25519_sk_to_seed(seed.bytes.data(), secret.bytes.data());
    if (crypto_sign_seed_keypair(pub.data(), derived.bytes.data(), seed.bytes.data()) != 0 ||
        sodium_memcmp(derived.bytes.data(), secret.bytes.data(), secret.bytes.size()) != 0)
        throw Error("invalid signing key");
    const auto text = message(service, p);
    Signature sig{};
    if (crypto_sign_detached(sig.data(), nullptr, bytes(text), text.size(), derived.bytes.data()) !=
        0)
        throw Error("permit signing failed");
    return text + " " + to_hex(sig);
}

namespace {
Permit decode(const std::string& line, const PublicKey& key, std::string_view service, Mask known) {
    std::string_view rest(line);
    auto field = [&] {
        const auto space = rest.find(' ');
        if (space == std::string_view::npos || !space)
            throw Error("malformed permit");
        auto result = rest.substr(0, space);
        rest.remove_prefix(space + 1);
        return result;
    };
    if (field() != prefix || field() != service)
        throw Error("permit for another service or version");
    const auto revision = decimal(field());
    const auto expires = decimal(field());
    const auto mask = decimal(field());
    if (mask > UINT32_MAX || (mask & ~known) != 0)
        throw Error("permit contains unknown paths");
    const Permit p{revision, expires, static_cast<Mask>(mask)};
    const auto text = message(service, p);
    const auto signature = from_hex<crypto_sign_BYTES>(rest);
    if (crypto_sign_verify_detached(signature.data(), bytes(text), text.size(), key.data()) != 0)
        throw Error("invalid permit signature");
    if (!p.revision)
        throw Error("zero permit revision");
    return p;
}

// The local state is a copy of the last accepted signed statement. Even after
// expiry its revision remains a floor. No private key is written here.
struct Lock {
    int fd = -1;
    ~Lock() {
        if (fd >= 0)
            ::close(fd);
    }
};

void remember(const std::filesystem::path& state, const std::string& line) {
    const auto tmp = state.string() + "." + std::to_string(randombytes_random());
    create_private_file(tmp, {bytes(line), line.size()});
    if (::rename(tmp.c_str(), state.c_str()) != 0) {
        ::unlink(tmp.c_str());
        throw Error("cannot replace permit state");
    }
    const auto dir = state.has_parent_path() ? state.parent_path() : std::filesystem::path(".");
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        throw Error("cannot open permit state directory");
    const int result = ::fsync(fd);
    ::close(fd);
    if (result != 0)
        throw Error("cannot sync permit state directory");
}

PermitInstall prepare(const Config& config, std::string_view service, std::uint64_t previous,
                      PermitUse use) {
    if (!config.permit)
        throw Error("no permit configured");
    auto source = *config.permit;
    // Keep a separate high-water mark per pinned pair. A pin change may
    // introduce a different revision sequence, but returning to a former
    // pair must not allow replaying that pair's old grants. PSK is unchanged.
    if (config.device_mode())
        source.state += "." + std::string(service);
    const auto key = from_hex<crypto_sign_PUBLICKEYBYTES>(source.issuer);
    const auto line = read_line(source.file);
    const auto p = decode(line, key, service, config.mask());
    if (p.revision <= previous)
        throw Error("stale permit revision");
    if (p.expires <= unix_seconds())
        throw Error("permit expired");
    std::shared_ptr<Lock> lock;
    if (use == PermitUse::install) {
        lock = std::make_shared<Lock>();
        const auto file = source.state.string() + ".lock";
        lock->fd =
            ::open(file.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
        if (lock->fd < 0 || ::flock(lock->fd, LOCK_EX | LOCK_NB) != 0)
            throw Error("cannot lock permit state");
    }
    bool save = use == PermitUse::install;
    struct stat st{};
    if (::lstat(source.state.c_str(), &st) == 0) {
        if (std::filesystem::equivalent(source.file, source.state))
            throw Error("permit and local state must use separate files");
        const auto saved = read_line(source.state);
        const auto prior = decode(saved, key, service, UINT32_MAX);
        if (p.revision < prior.revision)
            throw Error("stale permit revision on disk");
        if (p.revision == prior.revision) {
            if (saved != line)
                throw Error("conflicting permit at same revision");
            save = false;
        }
    } else if (errno != ENOENT)
        throw Error("cannot inspect permit state");
    return [lock = std::move(lock), state = std::move(source.state), line, p, save] {
        if (save)
            remember(state, line);
        return p;
    };
}
} // namespace

PermitInstall reserve_permit(const Config& config, std::string_view service,
                             std::uint64_t previous) {
    return prepare(config, service, previous, PermitUse::install);
}

Permit verify_permit(const Config& config, std::string_view service, std::uint64_t previous,
                     PermitUse use) {
    return prepare(config, service, previous, use)();
}
} // namespace flayer
