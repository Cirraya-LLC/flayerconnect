#include "managed.hpp"
#include "overlay/local.hpp"
#include "overlay/overlay.hpp"
#include "overlay/plan.hpp"
#include "security/device.hpp"
#include "security/permit.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace flayer {
namespace {
namespace fs = std::filesystem;
using Error = std::runtime_error;
#ifdef FLAYER_HAVE_DEVICE_TLS
constexpr std::size_t max_record = 128 * 1024;
constexpr std::string_view domain = "FLAYER-MEMBERS-1";
constexpr std::string_view record_name = "membership.signed";
constexpr std::string_view state_name = ".membership-state";
constexpr std::string_view signature_tag = "signature ";
using Signature = std::array<unsigned char, crypto_sign_BYTES>;

std::span<const unsigned char> bytes(std::string_view text) {
    return {reinterpret_cast<const unsigned char*>(text.data()), text.size()};
}

bool hex(std::string_view text, std::size_t size) {
    return text.size() == size && text.find_first_not_of("0123456789abcdef") == text.npos;
}

std::uint64_t decimal(std::string_view value) {
    std::uint64_t n{};
    const auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
    if (ec != std::errc{} || end != value.data() + value.size() || !n || n > INT64_MAX ||
        std::to_string(n) != value)
        throw Error("invalid membership number");
    return n;
}

struct File {
    int fd;
    ~File() {
        if (fd >= 0)
            ::close(fd);
    }
};

std::string read_file(const fs::path& path, bool optional = false) {
    File file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.fd < 0 && optional && errno == ENOENT)
        return {};
    struct stat st{};
    if (file.fd < 0 || ::fstat(file.fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        (st.st_mode & 0077) || st.st_size <= 0 || st.st_size > static_cast<off_t>(max_record))
        throw Error("expected a private, bounded membership file");
    std::string data(static_cast<std::size_t>(st.st_size), '\0');
    if (::read(file.fd, data.data(), data.size()) != st.st_size)
        throw Error("cannot read membership");
    return data;
}

// Acquire a directory lock across both atomic renames. A reader in the packet
// loop never waits for a writer. On the next tick it retries a busy snapshot.
struct Directory {
    fs::path root;
    File dir;
    Enrollment identity;
    Directory(const fs::path& path, bool update)
        : root(path), dir{::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)} {
        struct stat st{};
        if (dir.fd < 0 || ::fstat(dir.fd, &st) || (st.st_mode & 0077) ||
            (st.st_uid != ::geteuid() && ::geteuid() != 0))
            throw Error("expected a private managed node directory");
        if (::flock(dir.fd, (update ? LOCK_EX : LOCK_SH) | LOCK_NB))
            throw Error("membership update in progress");
        if (read_file(root / "flayer.local.conf") != "role managed\n")
            throw Error("invalid managed node marker");
        std::istringstream input(read_file(root / "trust.local.conf"));
        std::string version, extra;
        if (!(input >> version >> identity.network >> identity.node >> identity.owner >>
              identity.device) ||
            version != "FLAYER-TRUST-1" || (input >> extra) || !hex(identity.network, 32) ||
            identity.network.find_first_not_of('0') == std::string::npos ||
            !overlay_node_name(identity.node) || identity.owner == identity.device ||
            device_public(root / "device.key") != identity.device)
            throw Error("invalid local enrollment identity");
        parse_device_peer(identity.owner);
    }

    void replace(std::string_view name, std::string_view record) const {
        const auto path = root / name;
        const auto tmp = root / (".membership-new." + std::to_string(randombytes_random()));
        create_private_file(tmp, bytes(record));
        if (::rename(tmp.c_str(), path.c_str()) != 0) {
            ::unlink(tmp.c_str());
            throw Error("cannot publish membership");
        }
        if (::fsync(dir.fd))
            throw Error("cannot sync membership directory");
    }
};

std::string input_record() {
    std::string record(max_record + 1, '\0');
    std::cin.read(record.data(), static_cast<std::streamsize>(record.size()));
    if (std::cin.bad() || !std::cin.eof() || std::cin.gcount() <= 0)
        throw Error("expected a bounded membership statement on stdin");
    record.resize(static_cast<std::size_t>(std::cin.gcount()));
    return record;
}

void check_format(std::string_view body) {
    if (!body.starts_with("FLAYER-MEMBERS-1 ") || !body.ends_with('\n') ||
        !std::ranges::all_of(body, [](char c) { return c == '\n' || (c >= ' ' && c <= '~'); }))
        throw Error("invalid membership record");
}

std::string sign(const fs::path& path, const std::string& body) {
    check_format(body);
    if (body.size() + signature_tag.size() + 2 * crypto_sign_BYTES + 1 > max_record)
        throw Error("membership too large");
    Secret<crypto_sign_SECRETKEYBYTES> key, derived;
    read_key(path, key.bytes);
    std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> pub{};
    if (crypto_sign_seed_keypair(pub.data(), derived.bytes.data(), key.bytes.data()) ||
        sodium_memcmp(key.bytes.data(), derived.bytes.data(), key.bytes.size()))
        throw Error("invalid membership signing key");
    Signature sig{};
    if (crypto_sign_detached(sig.data(), nullptr, bytes(body).data(), body.size(),
                             derived.bytes.data()))
        throw Error("membership signing failed");
    std::array<char, 2 * crypto_sign_BYTES + 1> encoded{};
    sodium_bin2hex(encoded.data(), encoded.size(), sig.data(), sig.size());
    return body + std::string(signature_tag) + encoded.data() + "\n";
}

Config decode(const Directory& local, std::string_view record) {
    constexpr auto tail = signature_tag.size() + 2 * crypto_sign_BYTES + 1;
    if (record.size() <= tail || record.back() != '\n' ||
        !record.substr(record.size() - tail).starts_with(signature_tag))
        throw Error("missing membership signature");
    const auto body = record.substr(0, record.size() - tail);
    const auto encoded = record.substr(body.size() + signature_tag.size(), 2 * crypto_sign_BYTES);
    Signature sig{};
    const auto pub = parse_device_peer(local.identity.owner);
    if (!hex(encoded, 2 * sig.size()) ||
        sodium_hex2bin(sig.data(), sig.size(), encoded.data(), encoded.size(), nullptr, nullptr,
                       nullptr) ||
        crypto_sign_verify_detached(sig.data(), bytes(body).data(), body.size(), pub.data()))
        throw Error("invalid membership signature");
    check_format(body);
    const auto split = body.find('\n');
    std::istringstream header{std::string(body.substr(0, split))};
    std::string tag, revision, issued, expires, extra;
    ManagedLease lease;
    auto& id = lease.identity;
    id.owner = local.identity.owner;
    if (!(header >> tag >> id.network >> revision >> issued >> expires >> id.node >> id.device) ||
        tag != domain || (header >> extra) || id != local.identity)
        throw Error("membership for another network or device");
    lease.root = local.root;
    lease.revision = decimal(revision);
    lease.issued = decimal(issued);
    lease.expires = decimal(expires);
    const auto payload = body.substr(split + 1);
    lease.revoked = payload == "revoked\n";
    lease.digest = key_id(bytes(payload));
    if (lease.expires <= lease.issued || lease.expires - lease.issued < 5 ||
        lease.expires - lease.issued > 86400 || lease.expires > 4102444800ULL)
        throw Error("invalid membership lease duration");
    using namespace std::chrono;
    // Do not let a backwards wall-clock adjustment extend an in-flight lease.
    const auto remaining = sys_seconds{seconds(lease.expires)} - system_clock::now();
    const auto ttl = seconds(lease.expires - lease.issued);
    lease.gate->deadline =
        Clock::now() + duration_cast<Clock::duration>(
                           std::min(remaining, duration_cast<system_clock::duration>(ttl)));
    lease.gate->expires = lease.expires;
    lease.gate->blocked = lease.revoked || lease.issued > unix_seconds() + 30;
    return managed_overlay(std::move(lease), payload);
}

Config cached(const Directory& local) {
    const auto record = read_file(local.root / record_name, true);
    const auto state = read_file(local.root / state_name, true);
    if (record != state)
        throw Error("inconsistent local membership, sync to recover");
    if (record.empty())
        return {};
    return decode(local, record);
}

void report(const Directory& local, const Config& cfg) {
    const auto* lease = cfg.overlay ? &cfg.overlay->membership() : nullptr;
    const auto status = !lease            ? "pending"
                        : lease->revoked  ? "revoked"
                        : lease->active() ? "active"
                                          : "expired";
    std::cout << "{\"schema\":1,\"name\":\"" << local.identity.node << "\",\"status\":\"" << status
              << "\",\"revision\":" << (lease ? lease->revision : 0)
              << ",\"issued\":" << (lease ? lease->issued : 0)
              << ",\"expires\":" << (lease ? lease->expires : 0) << ",\"public\":\""
              << local.identity.device << "\",\"addresses\":[";
    bool first = true;
    if (cfg.overlay)
        for (const auto& ip : cfg.overlay->local) {
            std::cout << (first ? "" : ",") << '"' << ip.to_string() << '"';
            first = false;
        }
    std::cout << "]}\n";
}

void install(const Directory& local, const std::string& record) {
    const auto candidate = decode(local, record);
    const auto& lease = candidate.overlay->membership();
    if (!lease.revoked && !lease.active())
        throw Error("membership expired or issued in the future");
    validate_config(candidate);
    // The authenticated high-water copy is written first. A crash in between
    // leaves the pair inconsistent, so an old cache cannot start a new node.
    const auto state = read_file(local.root / state_name, true);
    if (!state.empty()) {
        const auto previous = decode(local, state);
        check_successor(previous.overlay->membership(), lease);
    } else if (fs::exists(local.root / record_name)) {
        throw Error("membership high-water state missing");
    }
    if (record != state)
        local.replace(state_name, record);
    if (record != state || read_file(local.root / record_name, true) != record)
        local.replace(record_name, record);
    report(local, candidate);
}
#endif
} // namespace

const ManagedLease& Overlay::membership() const {
    if (!managed)
        throw Error("expected a managed network");
    return *managed;
}

bool ManagedGate::active() const {
    return !blocked && Clock::now() < deadline && unix_seconds() < expires;
}

void check_successor(const ManagedLease& previous, const ManagedLease& candidate) {
    if (candidate.identity != previous.identity || candidate.revision < previous.revision ||
        (previous.revoked && !candidate.revoked))
        throw Error("stale membership or changed local identity");
    if (candidate.revision == previous.revision &&
        (candidate.digest != previous.digest || candidate.issued < previous.issued ||
         candidate.expires < previous.expires))
        throw Error("conflicting membership or older lease");
}

Config load_membership(const fs::path& root, bool active_only) {
#ifndef FLAYER_HAVE_DEVICE_TLS
    (void)root;
    (void)active_only;
    throw Error("managed networks require device TLS support");
#else
    const Directory local(root, false);
    auto cfg = cached(local);
    if (!cfg.overlay)
        throw Error("no approved membership, run flayer sync");
    if (active_only && !cfg.overlay->membership().active())
        throw Error("membership expired or revoked");
    if (active_only) {
        auto plan = read_network_local(root);
        if (plan) {
            auto network = std::make_shared<Overlay>(*cfg.overlay);
            apply_network_local(*network, root, std::move(plan));
            cfg.overlay = std::move(network);
        }
    }
    return cfg;
#endif
}

int control_command(int argc, char** argv) {
#ifdef FLAYER_HAVE_DEVICE_TLS
    if (argc >= 4) {
        const std::string_view action(argv[2]);
        if (action == "certificate" && argc == 5)
            make_control_certificate(argv[3], argv[4]);
        else if (action == "public" && argc == 4)
            parse_device_peer(argv[3]);
        else if (action == "sign" && argc == 4)
            std::cout << sign(argv[3], input_record());
        else if (action == "cache" && argc == 4) {
            const Directory local(argv[3], false);
            report(local, cached(local));
        } else if (action == "apply" && argc == 4) {
            const auto record = input_record();
            const Directory local(argv[3], true);
            install(local, record);
        } else
            throw Error("invalid control operation");
        return 0;
    }
#else
    (void)argc;
    (void)argv;
#endif
    throw Error("control requires a build with device TLS support");
}
} // namespace flayer
