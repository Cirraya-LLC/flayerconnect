#include "pool.hpp"
#include "keys.hpp"
#include "mesh.hpp"
#include "permit.hpp"
#include "pool_files.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef FLAYER_HTTPS
#include <curl/curl.h>
#endif
#include <charconv>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace flayer {
namespace pool_files {
using Error = std::runtime_error;
namespace fs = std::filesystem;
using Key = std::array<unsigned char, crypto_sign_PUBLICKEYBYTES>;
using Signature = std::array<unsigned char, crypto_sign_BYTES>;
constexpr auto magic = "flayer-pool-v1";
constexpr std::size_t max_size = 256 * 1024;
struct File {
    int fd;
    ~File() {
        if (fd >= 0)
            ::close(fd);
    }
};
const unsigned char* bytes(std::string_view s) {
    return reinterpret_cast<const unsigned char*>(s.data());
}

std::string hex(std::span<const unsigned char> b) {
    std::string s(2 * b.size() + 1, '\0');
    sodium_bin2hex(s.data(), s.size(), b.data(), b.size());
    s.pop_back();
    return s;
}
template <class T> T decode(const std::string& s) {
    T b{};
    if (s.size() != 2 * b.size() ||
        sodium_hex2bin(b.data(), b.size(), s.data(), s.size(), nullptr, nullptr, nullptr) ||
        hex(b) != s)
        throw Error("invalid pool public key or signature");
    return b;
}
std::uint64_t integer(std::string_view s) {
    std::uint64_t v{};
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || p != s.data() + s.size() || !v || std::to_string(v) != s)
        throw Error("invalid pool revision or expiry");
    return v;
}
std::string read_file(const fs::path& file) {
    File f{open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat st{};
    if (f.fd < 0 || fstat(f.fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 1 ||
        st.st_size > static_cast<off_t>(max_size))
        throw Error("invalid or missing pool file");
    std::string result(static_cast<std::size_t>(st.st_size), 0);
    if (read(f.fd, result.data(), result.size()) != st.st_size || result.contains('\0'))
        throw Error("invalid pool content");
    return result;
}
PoolUpdate verify(std::string body, const PoolTrust& trust) {
    const auto pos = body.find('\n');
    if (body.size() > max_size || pos > 240 || body.contains('\0'))
        throw Error("invalid pool size");
    const auto first = body.substr(0, pos);
    std::istringstream in(first);
    std::string version, group, revision, expires, sig;
    if (!(in >> version >> group >> revision >> expires >> sig) || version != magic ||
        group != trust.group || !valid_label(group) ||
        first != version + " " + group + " " + revision + " " + expires + " " + sig)
        throw Error("invalid pool header or group");
    auto key = decode<Key>(trust.issuer);
    auto signature = decode<Signature>(sig);
    const std::string message = first.substr(0, first.size() - sig.size() - 1) + body.substr(pos);
    if (!crypto_core_ed25519_is_valid_point(key.data()) ||
        crypto_sign_verify_detached(signature.data(), bytes(message), message.size(), key.data()))
        throw Error("pool signature rejected");
    std::istringstream payload(body.substr(pos + 1));
    auto m = std::make_shared<Mesh>(parse_mesh(payload));
    m->revision = integer(revision);
    m->expires = integer(expires);
    m->signature = sig;
    return {std::move(m), std::move(body)};
}
void check_next(const Mesh& old, const Mesh& next) {
    if (next.revision < old.revision ||
        (next.revision == old.revision && old.signature != next.signature))
        throw Error("pool rollback or conflicting revision");
    if (next.roaming != old.roaming || next.slots != old.slots || next.layers != old.layers ||
        next.nodes.at("entry").base != old.nodes.at("entry").base ||
        next.nodes.at("exit").base != old.nodes.at("exit").base)
        throw Error("pool identity or reserved slot count changed");
}
fs::path state(const Config& cfg) {
    return cfg.mesh_file.string() + ".pool-state";
}
void install(const fs::path& path, const PoolTrust& trust, const PoolUpdate& next) {
    const auto lock = path.string() + ".lock";
    File f{open(lock.c_str(), O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600)};
    struct stat st{};
    if (f.fd < 0 || fstat(f.fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        st.st_uid != geteuid() || flock(f.fd, LOCK_EX | LOCK_NB))
        throw Error("pool state is busy or unsafe");
    if (next.mesh->expires <= unix_seconds())
        throw Error("pool expired");
    if (fs::exists(fs::symlink_status(path))) {
        auto prev = verify(read_file(path), trust);
        check_next(*prev.mesh, *next.mesh);
        if (prev.mesh->signature == next.mesh->signature)
            return;
    }
    const auto temp = path.string() + ".tmp." + std::to_string(randombytes_random());
    create_private_file(temp, {bytes(next.envelope), next.envelope.size()});
    if (rename(temp.c_str(), path.c_str())) {
        unlink(temp.c_str());
        throw Error("cannot replace pool snapshot");
    }
    const auto dir = path.has_parent_path() ? path.parent_path() : fs::path(".");
    File parent{open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
    if (parent.fd >= 0)
        (void)fsync(parent.fd);
}

#ifdef FLAYER_HTTPS
struct Curl {
    CURL* ctx;
    ~Curl() { curl_easy_cleanup(ctx); }
};
std::size_t append(char* data, std::size_t size, std::size_t n, void* context) noexcept {
    auto& out = *static_cast<std::string*>(context);
    if (!size || n > (max_size - out.size()) / size)
        return 0;
    try {
        out.append(data, n * size);
    } catch (...) {
        return 0;
    }
    return n * size;
}
int interrupt(void* state, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return static_cast<const std::atomic<bool>*>(state)->load() ? 1 : 0;
}
#endif
std::string fetch(const std::string& source, const fs::path& ca, const std::atomic<bool>& stop) {
    if (!source.starts_with("https://"))
        return read_file(source);
#ifdef FLAYER_HTTPS
    static const auto initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
    if (initialized != CURLE_OK)
        throw Error("cannot initialize HTTPS");
    Curl curl{curl_easy_init()};
    if (!curl.ctx)
        throw Error("cannot create HTTPS session");
    std::string body;
    auto setting = [h = curl.ctx](CURLoption option, auto value) {
        if (curl_easy_setopt(h, option, value) != CURLE_OK)
            throw Error("cannot set HTTPS option");
    };
    setting(CURLOPT_URL, source.c_str());
    setting(CURLOPT_SSL_VERIFYPEER, 1L);
    setting(CURLOPT_SSL_VERIFYHOST, 2L);
    if (!ca.empty())
        setting(CURLOPT_CAINFO, ca.c_str());
    setting(CURLOPT_FOLLOWLOCATION, 0L);
    setting(CURLOPT_NOSIGNAL, 1L);
    setting(CURLOPT_CONNECTTIMEOUT_MS, 3000L);
    setting(CURLOPT_TIMEOUT_MS, 7000L);
    setting(CURLOPT_MAXFILESIZE_LARGE, static_cast<curl_off_t>(max_size));
    setting(CURLOPT_WRITEFUNCTION, &append);
    setting(CURLOPT_WRITEDATA, &body);
    setting(CURLOPT_XFERINFOFUNCTION, &interrupt);
    setting(CURLOPT_XFERINFODATA, &stop);
    setting(CURLOPT_NOPROGRESS, 0L);
    long code = 0;
    if (curl_easy_perform(curl.ctx) != CURLE_OK ||
        curl_easy_getinfo(curl.ctx, CURLINFO_RESPONSE_CODE, &code) != CURLE_OK || code != 200L)
        throw Error("pool HTTPS request failed");
    return body;
#else
    (void)stop;
    (void)ca;
    throw Error("this build lacks HTTPS support");
#endif
}

void describe(const Mesh& mesh) {
    std::cout << "revision=" << mesh.revision << " expires=" << mesh.expires
              << " expired=" << (unix_seconds() >= mesh.expires) << " routes=" << mesh.routes.size()
              << " slots=" << mesh.slots << '\n';
    for (const auto& r : mesh.routes)
        std::cout << "path id=" << +r.path.id << " chain=" << r.path.chain
                  << " penalty_ms=" << r.path.penalty_ms << " standby=" << r.path.standby << '\n';
}
std::pair<PoolTrust, PoolUpdate> sign(const fs::path& file, const std::string& group,
                                      std::uint64_t revision, std::uint64_t expiry,
                                      const std::string& data) {
    if (!valid_label(group))
        throw Error("invalid pool group");
    Secret<crypto_sign_SECRETKEYBYTES> secret, derived;
    read_key(file, secret.bytes);
    Key pub{};
    if (crypto_sign_seed_keypair(pub.data(), derived.bytes.data(), secret.bytes.data()) ||
        sodium_memcmp(derived.bytes.data(), secret.bytes.data(), derived.bytes.size()))
        throw Error("invalid signing key");
    const PoolTrust trust{group, hex(pub), {}};
    const auto header = std::string(magic) + " " + group + " " + std::to_string(revision) + " " +
                        std::to_string(expiry);
    const auto message = header + "\n" + data;
    Signature sig{};
    crypto_sign_detached(sig.data(), nullptr, bytes(message), message.size(), secret.bytes.data());
    return {trust, verify(header + " " + hex(sig) + "\n" + data, trust)};
}
} // namespace pool_files
using namespace pool_files;

static const PoolTrust& require_trust(const Config& cfg) {
    if (!cfg.pool)
        throw Error("missing pool trust");
    return *cfg.pool;
}

std::shared_ptr<const Mesh> load_pool(const Config& cfg) {
    const auto& trust = require_trust(cfg);
    const auto seed = verify(read_file(cfg.mesh_file), trust);
    if (!fs::exists(fs::symlink_status(state(cfg))))
        return seed.mesh;
    auto cached = verify(read_file(state(cfg)), trust);
    check_next(*seed.mesh, *cached.mesh);
    if (cfg.role == Role::transit) {
        const auto before = seed.mesh->nodes.find(cfg.self);
        const auto after = cached.mesh->nodes.find(cfg.self);
        if (before == seed.mesh->nodes.end() || after == cached.mesh->nodes.end() ||
            before->second.base != after->second.base)
            throw Error("transit bundle retired; install the staged replacement");
    }
    return cached.mesh;
}
void store_pool(const Config& cfg, const PoolUpdate& next) {
    install(state(cfg), require_trust(cfg), next);
}
PoolDownload::~PoolDownload() {
    stop_ = true;
}
bool PoolDownload::ready() const {
    return pending() && fetch_.wait_for(Millis{0}) == std::future_status::ready;
}
void PoolDownload::start(const Config& cfg) {
    if (!cfg.mesh)
        throw Error("missing current pool");
    fetch_ = std::async(
        std::launch::async, [this, old = cfg.mesh, trust = require_trust(cfg), cache = state(cfg)] {
            PoolUpdate chosen;
            bool received = false, conflict = false;
            std::string reason;
            auto sources = trust.sources;
            if (fs::exists(fs::symlink_status(cache)))
                sources.push_back(cache.string());
            for (const auto& source : sources) {
                if (stop_)
                    return PoolUpdate{};
                try {
                    auto next = verify(fetch(source, trust.ca, stop_), trust);
                    if (next.mesh->expires <= unix_seconds())
                        throw Error("pool expired");
                    check_next(*old, *next.mesh);
                    if (chosen.mesh && chosen.mesh->revision == next.mesh->revision &&
                        chosen.mesh->signature != next.mesh->signature)
                        conflict = true;
                    if (next.mesh->revision > old->revision &&
                        (!chosen.mesh || chosen.mesh->revision < next.mesh->revision))
                        chosen = std::move(next);
                    if (source != cache.string())
                        received = true;
                } catch (const std::exception& e) {
                    reason = e.what();
                }
            }
            if (conflict)
                throw Error("conflicting pool mirrors");
            if (!received && !chosen.mesh && !reason.empty())
                throw Error(reason);
            return chosen;
        });
}

bool pool_https_supported() {
#ifdef FLAYER_HTTPS
    return true;
#else
    return false;
#endif
}

int pool_command(int argc, char** argv) {
    const std::string action = argc > 2 ? argv[2] : "";
    if (action == "install")
        return pool_files::install_client(argc, argv);
    if (action == "init" || action == "stage" || action == "publish" || action == "renew")
        return pool_files::deploy(argc, argv);
    if (action == "ingress-key" && argc == 6) {
        Secret<32> master, derived;
        read_key(argv[3], master.bytes);
        const auto base = parse_endpoint(argv[4]);
        if (!base.port || base.address.is_unspecified())
            throw Error("expected a specific first-hop base");
        ingress_key(master.bytes, base, derived.bytes);
        create_private_file(argv[5], derived.bytes);
        return 0;
    }
    if (action == "status" && argc == 4) {
        auto cfg = load_config(argv[3]);
        if (!cfg.pool)
            throw Error("not a subscribed mesh");
        std::cout << "group=" << cfg.pool->group << " sources=" << cfg.pool->sources.size()
                  << " interval=" << cfg.pool->interval << '\n';
        describe(*cfg.mesh);
        return 0;
    }
    if (action == "inspect" && argc == 6) {
        describe(*verify(read_file(argv[5]), PoolTrust{argv[3], argv[4], {}}).mesh);
        return 0;
    }
    if (action == "fetch" && (argc == 7 || argc == 8)) {
        const PoolTrust trust{argv[3], argv[4], {}};
        const std::string source = argv[5];
        if (!source.starts_with("https://") || source.find('@') != std::string::npos)
            throw Error("pool fetch expects an HTTPS URL");
        const auto doc = verify(
            fetch(source, argc == 8 ? fs::path(argv[7]) : fs::path{}, std::atomic<bool>{false}),
            trust);
        install(argv[6], trust, doc);
        describe(*doc.mesh);
        return 0;
    }
    if (action != "sign" || argc != 9)
        throw Error("expected pool sign KEY GROUP REVISION EXPIRY_UNIX MESH OUTPUT, inspect GROUP "
                    "PUBLIC_KEY FILE or status CONFIG");
    const auto [trust, doc] =
        pool_files::sign(argv[3], argv[4], integer(argv[5]), integer(argv[6]), read_file(argv[7]));
    install(argv[8], trust, doc);
    std::cout << "group=" << trust.group << " public_key=" << trust.issuer << '\n';
    describe(*doc.mesh);
    return 0;
}
} // namespace flayer
