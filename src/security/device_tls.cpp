#include "device_tls.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdexcept>

namespace flayer {
namespace {
using PublicKey = std::array<unsigned char, crypto_sign_ed25519_PUBLICKEYBYTES>;
constexpr std::size_t max_bytes = 8192; // Cumulative per direction for one handshake.
constexpr char label[] = "EXPERIMENTAL-FlayerConnect-v3";

void check(bool ok, const char* message) {
    if (!ok) {
        ERR_clear_error();
        throw std::runtime_error(message);
    }
}

bool matches(const EVP_PKEY* key, const PublicKey& pin) {
    PublicKey raw{};
    auto size = raw.size();
    return key && EVP_PKEY_is_a(key, "ED25519") == 1 &&
           EVP_PKEY_get_raw_public_key(key, raw.data(), &size) == 1 && size == raw.size() &&
           sodium_memcmp(raw.data(), pin.data(), size) == 0;
}

// The configured Ed25519 key is the trust anchor. TLS still verifies the
// peer's CertificateVerify signature over this particular handshake.
int verify_device(X509_STORE_CTX* store, void* arg) {
    auto* cert = X509_STORE_CTX_get0_cert(store);
    const auto& pin = *static_cast<const PublicKey*>(arg);
    const bool valid =
        cert && matches(X509_get0_pubkey(cert), pin) && X509_self_signed(cert, 1) == 1;
    X509_STORE_CTX_set_error(store, valid ? X509_V_OK : X509_V_ERR_APPLICATION_VERIFICATION);
    return valid ? 1 : 0;
}

void install_device(SSL_CTX* ctx, const DeviceIdentity& device) {
    const auto* seed = device.secret.bytes.data();
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_private_key_ex(nullptr, "ED25519", nullptr, seed,
                                        crypto_sign_ed25519_SEEDBYTES),
        EVP_PKEY_free);
    check(matches(key.get(), device.local) &&
              sodium_memcmp(seed + crypto_sign_ed25519_SEEDBYTES, device.local.data(),
                            device.local.size()) == 0,
          "invalid TLS device key pair");
    check(device.local != device.peer &&
              crypto_core_ed25519_is_valid_point(device.peer.data()) == 1,
          "invalid TLS peer device key");

    // The certificate only transports the pinned key. Its lifetime is
    // controlled by the device configuration, independent of clock skew.
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    check(cert != nullptr, "cannot allocate TLS device certificate");
    std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
    constexpr unsigned char cn[] = "FlayerConnect";
    check(name && X509_set_version(cert.get(), 2) == 1 &&
              ASN1_INTEGER_set(X509_get_serialNumber(cert.get()),
                               1L + randombytes_uniform(0x7fffffff)) == 1 &&
              ASN1_TIME_set_string_X509(X509_getm_notBefore(cert.get()), "700101000000Z") == 1 &&
              ASN1_TIME_set_string_X509(X509_getm_notAfter(cert.get()), "99991231235959Z") == 1 &&
              X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, cn, -1, -1, 0) == 1 &&
              X509_set_subject_name(cert.get(), name.get()) == 1 &&
              X509_set_issuer_name(cert.get(), name.get()) == 1 &&
              X509_set_pubkey(cert.get(), key.get()) == 1 &&
              X509_sign(cert.get(), key.get(), nullptr) > 0 &&
              SSL_CTX_use_cert_and_key(ctx, cert.get(), key.get(), nullptr, 1) == 1 &&
              SSL_CTX_check_private_key(ctx) == 1,
          "cannot install TLS device certificate");
}
} // namespace

struct DeviceTlsContext::Impl {
    PublicKey pin;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx{SSL_CTX_new(TLS_method()), SSL_CTX_free};

    explicit Impl(const DeviceIdentity& device) : pin(device.peer) {
        auto* c = ctx.get();
        check(c && SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION) == 1 &&
                  SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION) == 1 &&
                  SSL_CTX_set1_groups_list(c, "X25519") == 1 &&
                  SSL_CTX_set1_sigalgs_list(c, "ed25519") == 1 &&
                  SSL_CTX_set_num_tickets(c, 0) == 1 && SSL_CTX_set_max_early_data(c, 0) == 1 &&
                  SSL_CTX_set_recv_max_early_data(c, 0) == 1,
              "cannot configure device TLS 1.3");
        SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_max_cert_list(c, 4096);
#ifdef SSL_OP_NO_RX_CERTIFICATE_COMPRESSION
        SSL_CTX_set_options(c, SSL_OP_NO_RX_CERTIFICATE_COMPRESSION |
                                   SSL_OP_NO_TX_CERTIFICATE_COMPRESSION);
#endif
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        SSL_CTX_set_cert_verify_callback(c, verify_device, &pin);
        install_device(c, device);
    }
};

DeviceTlsContext::DeviceTlsContext(const DeviceIdentity& device)
    : impl_(std::make_shared<Impl>(device)) {}

struct DeviceTls::Impl {
    // The callback's pin must outlive the SSL, including during context replacement.
    std::shared_ptr<DeviceTlsContext::Impl> owner;
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl;
    std::size_t sent{}, received{};
    bool done{};

    Impl(const DeviceTlsContext& context, bool client)
        : owner(context.impl_), ssl(owner ? SSL_new(owner->ctx.get()) : nullptr, SSL_free) {
        check(ssl != nullptr, "cannot create device TLS handshake");
        SSL_set0_rbio(ssl.get(), BIO_new(BIO_s_mem()));
        SSL_set0_wbio(ssl.get(), BIO_new(BIO_s_mem()));
        check(SSL_get_rbio(ssl.get()) && SSL_get_wbio(ssl.get()),
              "cannot allocate device TLS buffers");
        if (client)
            SSL_set_connect_state(ssl.get());
        else
            SSL_set_accept_state(ssl.get());
    }

    std::vector<unsigned char> advance(std::span<const unsigned char> input) {
        auto* s = ssl.get();
        auto* in = SSL_get_rbio(s);
        auto* out = SSL_get_wbio(s);
        check(input.size() <= max_bytes - received, "device TLS input too large");
        received += input.size();
        std::size_t size = 0;
        if (!input.empty())
            check(BIO_write_ex(in, input.data(), input.size(), &size) == 1 && size == input.size(),
                  "cannot buffer device TLS input");

        ERR_clear_error();
        const int result = SSL_do_handshake(s);
        if (result == 1) {
            check(SSL_is_init_finished(s) && SSL_version(s) == TLS1_3_VERSION &&
                      !SSL_session_reused(s) && SSL_get0_peer_certificate(s) &&
                      SSL_get_verify_result(s) == X509_V_OK,
                  "device TLS peer authentication failed");
            check(BIO_ctrl_pending(in) == 0 && !SSL_has_pending(s), "trailing device TLS input");
            done = true;
        } else {
            check(SSL_get_error(s, result) == SSL_ERROR_WANT_READ, "device TLS handshake failed");
        }
        const auto pending = BIO_ctrl_pending(out);
        check(pending <= max_bytes - sent, "device TLS output too large");
        sent += pending;
        std::vector<unsigned char> flight(pending);
        if (pending)
            check(BIO_read_ex(out, flight.data(), flight.size(), &size) == 1 &&
                      size == flight.size(),
                  "cannot read device TLS output");
        return flight;
    }
};

DeviceTls::DeviceTls(const DeviceTlsContext& context, bool client)
    : impl_(std::make_unique<Impl>(context, client)) {}

DeviceTls::~DeviceTls() = default;

std::vector<unsigned char> DeviceTls::advance(std::span<const unsigned char> input) {
    check(impl_ && !impl_->done, "device TLS handshake is closed");
    try {
        return impl_->advance(input);
    } catch (...) {
        impl_.reset();
        throw;
    }
}

bool DeviceTls::complete() const {
    return impl_ && impl_->done;
}

void DeviceTls::export_key(std::span<const unsigned char> context, Secret<32>& output) const {
    sodium_memzero(output.bytes.data(), output.bytes.size());
    check(complete(), "device TLS handshake incomplete");
    check(!context.empty() && context.size() <= max_bytes, "invalid device TLS exporter context");
    Secret<32> key;
    check(SSL_export_keying_material(impl_->ssl.get(), key.bytes.data(), key.bytes.size(), label,
                                     sizeof(label) - 1, context.data(), context.size(), 1) == 1,
          "device TLS key export failed");
    output.bytes = key.bytes;
}
} // namespace flayer
