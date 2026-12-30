#include "security/wire.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <numeric>
#include <stdexcept>
#include <string_view>

namespace {
using namespace flayer;
namespace fs = std::filesystem;

// Only this standalone test process installs a deterministic nonce source.
// All bytes, including the 00..1f test key, are public.
Byte nonce_start;
randombytes_implementation fixture_rng{[] { return "wire-vector"; },
                                       [] { return std::uint32_t{0}; },
                                       nullptr,
                                       nullptr,
                                       [](void* out, std::size_t size) {
                                           auto* bytes = static_cast<Byte*>(out);
                                           std::iota(bytes, bytes + size, nonce_start);
                                       },
                                       nullptr};

Bytes hex(std::string_view text) {
    Bytes bytes(text.size() / 2);
    if (sodium_hex2bin(bytes.data(), bytes.size(), text.data(), text.size(), nullptr, nullptr,
                       nullptr) != 0)
        throw std::runtime_error("invalid fixture");
    return bytes;
}

void check(const fs::path& key, Protocol protocol, Role sender, PathId path, Cipher suite,
           const Frame& frame, std::string_view record) {
    const bool numbered = frame.policy.service != 0;
    const Role receiver = sender == Role::entry ? Role::exit : Role::entry;
    const Codec tx(key, protocol, sender, numbered, suite);
    const Codec rx(key, protocol, receiver, numbered, suite);
    std::cout << "Suite " << static_cast<unsigned>(suite) << " v" << (numbered ? 2 : 1) << '\n';
    auto expected = hex(record);
    nonce_start = expected.at(0);
    if (rx.open(path, expected) != frame)
        throw std::runtime_error("cannot decode reference record");
    if (tx.seal(path, frame) != expected)
        throw std::runtime_error("encoded record changed");
    Bytes stream;
    tx.seal_into(path, frame, frame.body, stream, true);
    Bytes framed{static_cast<Byte>(expected.size() >> 8), static_cast<Byte>(expected.size())};
    framed.insert(framed.end(), expected.begin(), expected.end());
    if (stream != framed)
        throw std::runtime_error("stream framing changed");
    const Codec other_version(key, protocol, receiver, !numbered, suite);
    const auto alternate = protocol == Protocol::tcp ? Protocol::udp : Protocol::tcp;
    const Codec other_protocol(key, alternate, receiver, numbered, suite);
    if (other_version.open(path, expected) || tx.open(path, expected) ||
        other_protocol.open(path, expected) || rx.open(path == 1 ? 32 : 1, expected))
        throw std::runtime_error("accepted the record under a different context");
    expected.back() ^= 1;
    if (rx.open(path, expected))
        throw std::runtime_error("accepted a modified tag");
}

void extensions(const fs::path& key, Epoch src, Epoch dst) {
    const Codec udp_tx(key, Protocol::udp, Role::entry), udp_rx(key, Protocol::udp, Role::exit);
    const Codec tcp_tx(key, Protocol::tcp, Role::entry), tcp_rx(key, Protocol::tcp, Role::exit);
    auto reject = [](const Codec& tx, const Frame& frame) {
        try {
            tx.seal(1, frame);
        } catch (const std::runtime_error&) {
            return;
        }
        throw std::runtime_error("unexpected extension frame");
    };
    Frame frame{Kind::gap, src, dst, 1, 2, {Mode::best, 1}, {}};
    if (tcp_rx.open(1, tcp_tx.seal(1, frame)) != frame)
        throw std::runtime_error("TCP gap without feedback");
    reject(udp_tx, frame);
    frame.serial = 0;
    reject(tcp_tx, frame);
    frame.serial = 2;
    frame.body = {1};
    reject(tcp_tx, frame);
    frame.kind = Kind::fragment;
    reject(udp_tx, frame);
    frame.body = {0x05, 0xdb, 4, 3}; // 1499 = 375 + 375 + 375 + 374.
    frame.body.resize(fragment_prefix + 374, 0x5a);
    if (udp_rx.open(1, udp_tx.seal(1, frame)) != frame)
        throw std::runtime_error("last UDP fragment");
    reject(tcp_tx, frame);
    frame.body[3] = 2; // Truncated non-final piece.
    reject(udp_tx, frame);
    frame.body.push_back(0x5a);
    if (udp_rx.open(1, udp_tx.seal(1, frame)) != frame)
        throw std::runtime_error("middle UDP fragment");
    frame.body[2] |= 0x80;
    reject(udp_tx, frame);
    frame.policy.mode = Mode::economy;
    frame.serial = datagram_serial(2, 1);
    const auto repaired = DatagramFragment::read(frame.body);
    if (!repaired.handoff || repaired.count != 4 || repaired.total != 1499 || repaired.index != 2 ||
        repaired.offset() != 750 || repaired.size() != 375)
        throw std::runtime_error("UDP fragment layout");
    if (udp_rx.open(1, udp_tx.seal(1, frame)) != frame)
        throw std::runtime_error("repaired UDP fragment");
    for (const auto header : {DatagramFragment{0, 2, 0, false},
                              {1501, 4, 0, false},
                              {1500, 0, 0, false},
                              {1500, 1, 0, false},
                              {1500, 5, 0, false},
                              {1500, 4, 4, false}}) {
        header.write(frame.body);
        reject(udp_tx, frame);
    }
}

void vectors(const fs::path& key) {
    std::array<Byte, 32> test_key{};
    std::iota(test_key.begin(), test_key.end(), 0);
    create_private_file(key, test_key);
    Epoch src{}, dst{};
    std::iota(src.begin(), src.end(), 0x10);
    std::iota(dst.begin(), dst.end(), 0x20);

    // Generated independently of Codec with Python struct.pack(">B16s16sQQBI", ...),
    // hashlib.blake2b, PyCryptodome XChaCha20-Poly1305 / HChaCha20, cryptography AESGCM
    // and libsodium crypto_secretbox_easy (MAC moved to the end).
    const Frame tcp{Kind::data,         src, dst,
                    0x123456789abcdef0, 2,   {Mode::duplicate, 0x80000001},
                    {0x00, 0xff, 0x41}};
    check(key, Protocol::tcp, Role::entry, 1, Cipher::xchacha20, tcp,
          "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"
          "40fc1b0fa449b1ba767734936a2cbede248abe0e8922efff3a68a2cdcc8fd318"
          "fe959e793edcc01255eb6e569b34af2ea724a6f9da69d058bb77806371f1e427"
          "8c87e98fa91e2a5d28");

    // Service 0x1234, flow 0x010203040506, receipt high 0x0102030405060002, bits 0 and 2.
    const Frame udp{Kind::datagram_receipt,
                    src,
                    dst,
                    0x010203040506,
                    0x0405060708090001,
                    {Mode::automatic, 0x80000001, 0x1234},
                    hex("02000605040302010500000000000000002aff")};
    check(key, Protocol::udp, Role::exit, 32, Cipher::xchacha20, udp,
          "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7"
          "fc8e9bc18f028085f2dbc3ed4f7430aebd2d6a71af9c9f457f38b086454bd095"
          "e264a21cc0031b9cbaa081261b4b15fc744094ce2254ced4189a4ba29ed7f175"
          "58143bb33db92f7be2f13c2de8901bb21df47ee5888de577e5");
    check(key, Protocol::udp, Role::exit, 32, Cipher::xsalsa20, udp,
          "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7"
          "7ead37d10bce8caaf30da9b3871de21dcbdb0a815af5cf888ed21e01869dda3d"
          "6e2b53c6df17e5f8088076dd7ff0724d1d34ef380490d1932d3efa60faa5407b"
          "e8db19be0fd512417d2ec59fc138eaec0b729d939214a86137");
    if (crypto_aead_aes256gcm_is_available())
        check(key, Protocol::udp, Role::exit, 32, Cipher::aes256gcm, udp,
              "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7"
              "d702ce38447929f1406354467e044974405e25d1ef1f2a769680de1a6a9ae901"
              "e7b2ba82fb7c533e5cb45190a49861a3630678805b3f15abd85a64afcbf0e1cc"
              "6ae59d95bafdbada9a7b183c450fccd85c3f3ed1aab2a262ac");
    else
        std::cout << "AES-256-GCM unavailable, skipping its vector\n";
    check(key, Protocol::udp, Role::exit, 32, Cipher::none, udp,
          "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7"
          "0c101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e"
          "2f12340102030405060405060708090001068000000102000605040302010500"
          "000000000000002aff45016e89e1d54f9af0cf79e15d0f40a5");
    extensions(key, src, dst);
}
} // namespace

int main() {
    if (randombytes_set_implementation(&fixture_rng) != 0 || sodium_init() < 0)
        return 1;
    char dir[] = "/tmp/flayer-wire-XXXXXX";
    if (!mkdtemp(dir))
        return 1;
    try {
        vectors(fs::path(dir) / "test-key");
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        fs::remove_all(dir);
        return 1;
    }
    fs::remove_all(dir);
}
