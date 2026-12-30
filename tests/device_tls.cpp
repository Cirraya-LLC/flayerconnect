#include "security/device_tls.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <cstdlib>
#include <iostream>
#include <source_location>
#include <stdexcept>

namespace {
using namespace flayer;
using Bytes = std::vector<unsigned char>;
constexpr std::array<unsigned char, 5> binding{3, 42, 0, 7, 9};

void require(bool condition, std::source_location where = std::source_location::current()) {
    if (!condition) {
        std::cerr << "device TLS assertion failed at line " << where.line() << '\n';
        std::exit(1);
    }
}

void rejects(auto call, std::source_location where = std::source_location::current()) {
    try {
        call();
    } catch (const std::runtime_error&) {
        return;
    }
    require(false, where);
}

struct Devices {
    DeviceIdentity a, b;
    Devices() {
        require(crypto_sign_ed25519_keypair(a.local.data(), a.secret.bytes.data()) == 0);
        require(crypto_sign_ed25519_keypair(b.local.data(), b.secret.bytes.data()) == 0);
        a.peer = b.local;
        b.peer = a.local;
    }
};

void unavailable(DeviceTls& tls) {
    require(!tls.complete());
    Secret<32> key;
    key.bytes.fill(1);
    rejects([&] { tls.export_key(binding, key); });
    require(sodium_is_zero(key.bytes.data(), key.bytes.size()) == 1);
}

Bytes deliver(DeviceTls& tls, const Bytes& input, bool split) {
    require(!input.empty());
    if (!split)
        return tls.advance(input);
    Bytes result;
    for (auto byte : input) {
        auto next = tls.advance({&byte, 1});
        result.insert(result.end(), next.begin(), next.end());
    }
    return result;
}

void exchange(DeviceTls& client, DeviceTls& server, Secret<32>& key, bool split = false) {
    unavailable(client);
    unavailable(server);
    auto hello = client.advance({});
    auto reply = deliver(server, hello, split);
    unavailable(server);
    auto finish = deliver(client, reply, split);
    require(client.complete());
    unavailable(server);
    require(deliver(server, finish, split).empty()); // No session tickets.
    require(server.complete());
    Secret<32> other;
    server.export_key(binding, key);
    client.export_key(binding, other);
    require(key.bytes == other.bytes && !sodium_is_zero(key.bytes.data(), key.bytes.size()));
    auto changed = binding;
    changed.back() ^= 1U;
    client.export_key(changed, other);
    require(key.bytes != other.bytes);
    rejects([&] { client.export_key({}, other); });
    require(sodium_is_zero(other.bytes.data(), other.bytes.size()) == 1);
    rejects([&] { client.export_key(Bytes(8193), other); });
    rejects([&] { server.advance(finish); });
}

void successful() {
    Devices devices;
    DeviceTlsContext a(devices.a), b(devices.b);
    DeviceTls c1(a, true), s1(b, false), c2(a, true), s2(b, false);
    Secret<32> first, second;
    exchange(c1, s1, first);
    exchange(c2, s2, second, true);
    require(first.bytes != second.bytes);
    // An in-progress connection keeps its pin even when its owner is replaced.
    DeviceTls c3(DeviceTlsContext(devices.b), true), s3(DeviceTlsContext(devices.a), false);
    exchange(c3, s3, second);
    require(first.bytes != second.bytes);
}

void wrong_peer() {
    Devices devices, other;
    devices.a.peer = other.b.local;
    DeviceTls client(DeviceTlsContext(devices.a), true), server(DeviceTlsContext(devices.b), false);
    auto response = server.advance(client.advance({}));
    rejects([&] { client.advance(response); });
    unavailable(client);
    rejects([&] { client.advance({}); });

    devices.a.peer = devices.b.local;
    devices.b.peer = other.a.local;
    DeviceTls c(DeviceTlsContext(devices.a), true), s(DeviceTlsContext(devices.b), false);
    auto finish = c.advance(s.advance(c.advance({})));
    require(c.complete());
    rejects([&] { s.advance(finish); });
    unavailable(s);
}

void invalid_identity() {
    Devices devices;
    auto& a = devices.a;
    a.secret.bytes[0] ^= 1U;
    rejects([&] { (void)DeviceTlsContext(a); });
    a.secret.bytes[0] ^= 1U;
    a.secret.bytes.back() ^= 1U;
    rejects([&] { (void)DeviceTlsContext(a); });
    a.secret.bytes.back() ^= 1U;
    a.peer = a.local;
    rejects([&] { (void)DeviceTlsContext(a); });
    a.peer.fill(0);
    rejects([&] { (void)DeviceTlsContext(a); });
}

void invalid_flights() {
    Devices devices;
    DeviceTlsContext a(devices.a), b(devices.b);
    DeviceTls oversized(b, false);
    rejects([&] { oversized.advance(Bytes(8193)); });
    unavailable(oversized);
    for (bool trailing : {false, true}) {
        DeviceTls client(a, true), server(b, false);
        auto finish = client.advance(server.advance(client.advance({})));
        require(!finish.empty());
        if (trailing)
            finish.push_back(0);
        else
            finish.back() ^= 1U;
        rejects([&] { server.advance(finish); });
        unavailable(server);
    }
}

// An ordinary OpenSSL client without a device key exercises both protocol
// version enforcement and the mandatory client certificate request.
void anonymous(int version) {
    Devices devices;
    DeviceTls server(DeviceTlsContext(devices.b), false);
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()),
                                                          SSL_CTX_free);
    require(ctx && SSL_CTX_set_max_proto_version(ctx.get(), version) == 1 &&
            SSL_CTX_set1_groups_list(ctx.get(), "X25519") == 1);
    std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(ctx.get()), SSL_free);
    auto* c = client.get();
    require(c != nullptr);
    auto* in = BIO_new(BIO_s_mem());
    auto* out = BIO_new(BIO_s_mem());
    require(in && out);
    SSL_set0_rbio(c, in);
    SSL_set0_wbio(c, out);
    SSL_set_connect_state(c);
    auto drain = [&] {
        Bytes result(BIO_ctrl_pending(out));
        std::size_t n = 0;
        require(!result.empty() && BIO_read_ex(out, result.data(), result.size(), &n) == 1 &&
                n == result.size());
        return result;
    };
    ERR_clear_error();
    const int ret = SSL_do_handshake(c);
    require(ret < 0 && SSL_get_error(c, ret) == SSL_ERROR_WANT_READ);
    auto hello = drain();
    if (version == TLS1_2_VERSION) {
        rejects([&] { server.advance(hello); });
    } else {
        auto reply = server.advance(hello);
        std::size_t n = 0;
        require(BIO_write_ex(in, reply.data(), reply.size(), &n) == 1 && n == reply.size());
        require(SSL_do_handshake(c) == 1 && SSL_get_certificate(c) == nullptr);
        auto finish = drain();
        rejects([&] { server.advance(finish); });
    }
    unavailable(server);
}
} // namespace

int main() {
    try {
        require(sodium_init() >= 0);
        successful();
        wrong_peer();
        invalid_identity();
        invalid_flights();
        anonymous(TLS1_2_VERSION);
        anonymous(TLS1_3_VERSION);
    } catch (const std::exception& e) {
        std::cerr << "device TLS test failed: " << e.what() << '\n';
        return 1;
    }
}
