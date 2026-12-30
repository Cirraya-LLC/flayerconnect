#include "managed.hpp"
#include "security/keys.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <stdexcept>

namespace flayer {
namespace {
void require(bool ok) {
    if (!ok)
        throw std::runtime_error("cannot create owner HTTPS certificate");
}

void extension(X509* cert, int nid, const std::string& value) {
    X509V3_CTX ctx{};
    X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str()), X509_EXTENSION_free);
    require(ext && X509_add_ext(cert, ext.get(), -1) == 1);
}

void save(const std::filesystem::path& file, BIO* buffer) {
    char* raw = nullptr;
    const auto size = BIO_get_mem_data(buffer, &raw);
    require(size > 0 && raw);
    create_private_file(
        file, {reinterpret_cast<const unsigned char*>(raw), static_cast<std::size_t>(size)});
}
} // namespace

// A dedicated, pinned HTTPS leaf. It is neither the membership signer nor a
// device identity. The client checks the subject name and the exact certificate.
void make_control_certificate(const std::filesystem::path& dir, const std::string& host) {
    if (host.empty() || host.size() > 253 ||
        host.find_first_not_of(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.:") !=
            std::string::npos)
        throw std::runtime_error("invalid HTTPS host");
    std::error_code ec;
    asio::ip::make_address(host, ec);
    if (ec && host.contains(':'))
        throw std::runtime_error("invalid IPv6 address");
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
    constexpr unsigned char cn[] = "FlayerConnect control";
    require(key && cert && name && X509_set_version(cert.get(), 2) == 1 &&
            ASN1_INTEGER_set(X509_get_serialNumber(cert.get()),
                             1L + randombytes_uniform(0x7fffffff)) == 1 &&
            X509_gmtime_adj(X509_getm_notBefore(cert.get()), -300) &&
            X509_gmtime_adj(X509_getm_notAfter(cert.get()), 2L * 365 * 86400) &&
            X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, cn, -1, -1, 0) == 1 &&
            X509_set_subject_name(cert.get(), name.get()) == 1 &&
            X509_set_issuer_name(cert.get(), name.get()) == 1 &&
            X509_set_pubkey(cert.get(), key.get()) == 1);
    extension(cert.get(), NID_basic_constraints, "critical,CA:FALSE");
    extension(cert.get(), NID_key_usage, "critical,digitalSignature");
    extension(cert.get(), NID_ext_key_usage, "serverAuth");
    extension(cert.get(), NID_subject_alt_name, (ec ? "DNS:" : "IP:") + host);
    extension(cert.get(), NID_subject_key_identifier, "hash");
    extension(cert.get(), NID_authority_key_identifier, "keyid:always");
    require(X509_sign(cert.get(), key.get(), EVP_sha256()) > 0);
    std::unique_ptr<BIO, decltype(&BIO_free)> pem(BIO_new(BIO_s_mem()), BIO_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> secret(BIO_new(BIO_s_secmem()), BIO_free);
    require(pem && secret && PEM_write_bio_X509(pem.get(), cert.get()) == 1 &&
            PEM_write_bio_PrivateKey(secret.get(), key.get(), nullptr, nullptr, 0, nullptr,
                                     nullptr) == 1);
    save(dir / "server.key", secret.get());
    save(dir / "server.pem", pem.get());
}
} // namespace flayer
