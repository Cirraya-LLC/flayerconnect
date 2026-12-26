#include "device.hpp"
#include "wire.hpp"

#include <algorithm>
#include <stdexcept>

namespace flayer {
namespace {
using Public = std::array<unsigned char, crypto_sign_ed25519_PUBLICKEYBYTES>;
// A raw signing key, mesh identity or PSK must never double as a device key.
constexpr std::string_view magic = "FLDEV001";
using PrivateFile = Secret<magic.size() + crypto_sign_ed25519_SECRETKEYBYTES>;

std::string hex(const Public& key) {
    std::array<char, 2 * crypto_sign_ed25519_PUBLICKEYBYTES + 1> text{};
    sodium_bin2hex(text.data(), text.size(), key.data(), key.size());
    return text.data();
}

void read_device_key(const std::filesystem::path& path, DeviceIdentity& device) {
    PrivateFile file;
    read_key(path, file.bytes);
    const auto* stored = file.bytes.data() + magic.size();
    // The Ed25519 secret begins with the seed. Recompute its public half
    // before using either the key or its pinned public identity.
    if (!std::equal(magic.begin(), magic.end(), file.bytes.begin()) ||
        crypto_sign_ed25519_seed_keypair(device.local.data(), device.secret.bytes.data(), stored) !=
            0 ||
        sodium_memcmp(stored, device.secret.bytes.data(), device.secret.bytes.size()) != 0)
        throw std::runtime_error("invalid device key");
}
} // namespace

DeviceKeyFile::DeviceKeyFile(const std::filesystem::path& path, bool create) {
    if (!create) {
        read_device_key(path, device_);
        return;
    }
    if (crypto_sign_ed25519_keypair(device_.local.data(), device_.secret.bytes.data()) != 0)
        throw std::runtime_error("device key generation failed");
    copy_to(path);
}

std::string DeviceKeyFile::public_key() const {
    return hex(device_.local);
}

void DeviceKeyFile::copy_to(const std::filesystem::path& path) const {
    PrivateFile file;
    const auto secret = std::ranges::copy(magic, file.bytes.begin()).out;
    std::ranges::copy(device_.secret.bytes, secret);
    create_private_file(path, file.bytes);
}

std::string generate_device_key(const std::filesystem::path& path) {
    return DeviceKeyFile(path, true).public_key();
}

std::string device_public(const std::filesystem::path& path) {
    return DeviceKeyFile(path).public_key();
}

Public parse_device_peer(std::string_view text) {
    Public key{};
    if (text.size() != 2 * key.size() ||
        sodium_hex2bin(key.data(), key.size(), text.data(), text.size(), nullptr, nullptr,
                       nullptr) != 0 ||
        hex(key) != text || crypto_core_ed25519_is_valid_point(key.data()) != 1)
        throw std::runtime_error("peer-key requires a lowercase Ed25519 public key or revoked");
    return key;
}

std::unique_ptr<DeviceIdentity> load_device(const Config& cfg) {
    if (!cfg.device_mode() || cfg.device_revoked())
        return nullptr;
    if (cfg.cipher == Cipher::aes256gcm && !crypto_aead_aes256gcm_is_available())
        throw std::runtime_error("aes-256-gcm is unavailable on this host");
    auto device = std::make_unique<DeviceIdentity>();
    read_device_key(cfg.device_key, *device);
    device->peer = parse_device_peer(cfg.peer_key);
    if (device->local == device->peer)
        throw std::runtime_error("peer-key cannot be the local device key");
    return device;
}

std::string device_pair_id(const DeviceIdentity& device, bool entry) {
    constexpr std::string_view domain = "FLPAIR01";
    std::array<unsigned char, domain.size() + 2 * Public{}.size()> pair{};
    auto cursor = std::ranges::copy(domain, pair.begin()).out;
    cursor = std::ranges::copy(entry ? device.local : device.peer, cursor).out;
    std::ranges::copy(entry ? device.peer : device.local, cursor);
    return key_id(pair);
}

std::string endpoint_id(const Config& cfg) {
    if (!cfg.device_mode())
        return Codec(cfg.key, cfg.protocol, cfg.role, cfg.numbered(), cfg.cipher).service_id();
    const auto device = load_device(cfg);
    if (!device)
        throw std::runtime_error("peer-key revoked: no active device pair");
    return device_pair_id(*device, cfg.role == Role::entry);
}
} // namespace flayer
