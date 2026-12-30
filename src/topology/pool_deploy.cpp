#include "mesh.hpp"
#include "pool_files.hpp"
#include "protect.hpp"
#include "security/device.hpp"
#include "security/keys.hpp"
#include "security/permit.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace flayer::pool_files {
namespace {
namespace fs = std::filesystem;
using Error = std::runtime_error;
constexpr auto latest = "public/latest.pool";
constexpr auto profile_name = "profile.local.conf";
constexpr auto authority = "authority.local.conf";

void folder(const fs::path& dir) {
    if (mkdir(dir.c_str(), 0700))
        throw std::system_error(errno, std::generic_category(), "create private pool directory");
}
void private_dir(const fs::path& dir) {
    struct stat st{};
    if (lstat(dir.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077))
        throw Error("expected a private owner directory (0700)");
}
struct Lock {
    int fd;
    explicit Lock(const fs::path& dir)
        : fd(open((dir / authority).c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)) {
        struct stat st{};
        if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
            st.st_nlink != 1 || flock(fd, LOCK_EX | LOCK_NB)) {
            if (fd >= 0)
                close(fd);
            throw Error("owner directory is unsafe or busy");
        }
    }
    ~Lock() { close(fd); }
};
std::span<const unsigned char> view(std::string_view s) {
    return {reinterpret_cast<const unsigned char*>(s.data()), s.size()};
}
void write_text(const fs::path& path, std::string_view text) {
    create_private_file(path, view(text));
}
// The graph is distributed. Keep private operator notes and local service
// directives out of the signed document.
std::string graph(const fs::path& file) {
    std::istringstream in(read_file(file));
    std::string out;
    for (std::string line; std::getline(in, line);) {
        auto data = line.substr(0, line.find('#'));
        if (data.find_first_not_of(" \t\r") != std::string::npos)
            out += data + "\n";
    }
    return out;
}

struct Profile {
    std::string group, common, endpoints;
    DeploymentServices services;
    std::uint64_t days = 30;
    fs::path ca;
    bool device{};
};

Profile parse_profile(const std::string& raw) {
    Profile p;
    std::set<std::string> seen;
    std::istringstream in(raw);
    for (std::string line; std::getline(in, line);) {
        line = line.substr(0, line.find('#'));
        std::istringstream words(line);
        std::string k;
        if (!(words >> k))
            continue;
        std::vector<std::string> args;
        for (std::string v; words >> v;)
            args.push_back(v);
        if (p.services.add(k, args, line)) {
            if (p.services.entry.size() > max_size || p.services.exit.size() > max_size)
                throw Error("expanded services exceed the pool file limit");
            seen.insert(k);
            continue;
        }
        if (k != "pool-source" && k != "uplink" && k != "limit" && k != "weight" &&
            k != "capacity" && k != "cost" && k != "standby" && seen.contains(k))
            throw Error("duplicate profile option");
        seen.insert(k);
        if (k == "group" && args.size() == 1 && valid_label(args[0]))
            p.group = args[0];
        else if (k == "lifetime-days" && args.size() == 1) {
            p.days = integer(args[0]);
            if (p.days > 3650)
                throw Error("lifetime-days must be in 1..3650");
        } else if (k == "pool-source" && args.size() == 1) {
            if (args[0] == "local")
                p.common += "pool-source ../../public/latest.pool\n";
            else if (args[0].starts_with("https://"))
                p.common += line + "\n";
            else
                throw Error("expected HTTPS pool-source or local for a one-machine lab");
        } else if (k == "pool-ca" && args.size() == 1) {
            p.ca = args[0];
            p.common += "pool-ca pool-ca.pem\n";
        } else if (k == "auth" && args.size() == 1 && args[0] == "device") {
#ifdef FLAYER_HAVE_DEVICE_TLS
            p.device = true;
#else
            throw Error("auth device requires a build with device TLS support");
#endif
        } else if (k == "protocol" || k == "pool-interval" || k == "measure-ms")
            p.common += line + "\n";
        else if (k == "cipher" || k == "probe-ms" || k == "idle-probe-ms" || k == "tcp-window" ||
                 k == "path-mtu" || k == "standby" || k == "limit" || k == "weight" ||
                 k == "capacity" || k == "cost" || k == "rekey-seconds")
            p.endpoints += line + "\n";
        else if (k == "access-bind" || k == "uplink")
            p.services.entry += line + "\n";
        else
            throw Error("invalid pool profile directive");
    }
    for (auto k : {"group", "protocol", "service", "pool-source", "rule"})
        if (!seen.contains(k))
            throw Error(std::string("pool profile requires ") + k);
    if (seen.contains("rekey-seconds") && !p.device)
        throw Error("rekey-seconds requires auth device");
    return p;
}

struct DevicePair {
    DeviceKeyFile entry, exit;

    DevicePair(const fs::path& root, bool create)
        : entry(root / "entry.device.key", create), exit(root / "exit.device.key", create) {
        if (entry.public_key() == exit.public_key())
            throw Error("pool endpoints require distinct device keys");
    }
};

struct Owner {
    fs::path root;
    std::string profile_text;
    Profile profile;
    PoolTrust trust;
    Secret<32> tunnel, measurement, access;
    std::optional<DevicePair> devices;
    std::string pem;
    Owner(fs::path dir, const fs::path& file, bool create)
        : root(std::move(dir)), profile_text(read_file(file)),
          profile(parse_profile(profile_text)) {
        trust.group = profile.group;
        if (!profile.ca.empty()) {
            pem = read_file(create ? file.parent_path() / profile.ca : root / "pool-ca.pem");
            if (!pem.contains("-----BEGIN CERTIFICATE-----") || pem.contains("PRIVATE KEY"))
                throw Error("pool-ca expects a public CA certificate");
        }
        if (profile.device)
            devices.emplace(root, create);
        if (create) {
            trust.issuer = generate_signer(root / "owner.key");
            if (!devices) {
                randombytes_buf(tunnel.bytes.data(), tunnel.bytes.size());
                create_private_file(root / "tunnel.key", tunnel.bytes);
            }
            for (auto* k : {&measurement, &access})
                randombytes_buf(k->bytes.data(), k->bytes.size());
            create_private_file(root / "measure.key", measurement.bytes);
            create_private_file(root / "access.key", access.bytes);
            write_text(root / profile_name, profile_text);
            if (!pem.empty())
                write_text(root / "pool-ca.pem", pem);
            write_text(root / authority, fingerprints());
        } else {
            if (!devices)
                read_key(root / "tunnel.key", tunnel.bytes);
            read_key(root / "measure.key", measurement.bytes);
            read_key(root / "access.key", access.bytes);
            const auto recorded = read_file(root / authority);
            trust.issuer = recorded.substr(0, 64);
            if (fingerprints() != recorded)
                throw Error("owner profile or deployment keys changed");
        }
    }
    std::string fingerprints() const {
        // Retain the exact authority format for pre-existing PSK owners.
        const auto auth =
            devices ? "device " + devices->entry.fingerprint() + " " + devices->exit.fingerprint()
                    : key_id(tunnel.bytes);
        return trust.issuer + "\n" + auth + "\n" + key_id(measurement.bytes) + "\n" +
               key_id(access.bytes) + "\n" + key_id(view(profile_text)) + "\n" + key_id(view(pem)) +
               "\n";
    }
    void provision(const fs::path& version, const PoolUpdate& doc) const {
        const auto& m = *doc.mesh;
        if (m.layers.empty())
            throw Error("pool init requires a layered mesh");
        // A fixed entry and exit on the same address share a host. A roaming
        // client has a wildcard address and may live on another machine.
        const bool local = m.nodes.at("entry").base.address == m.nodes.at("exit").base.address;
        std::map<Endpoint, Role> services;
        std::string pair_id;
        for (const auto& [name, node] : m.nodes) {
            const bool client = name == "entry";
            const bool endpoint = client || name == "exit";
            const auto dest = version / (endpoint ? name : "node-" + name);
            folder(dest);
            auto cfg = std::string("role ") + (endpoint ? name : "transit") + "\n" +
                       profile.common + "mesh-file initial.pool\npool-trust " + trust.group + " " +
                       trust.issuer + "\nmeasure-key measure.key\n";
            if (endpoint) {
                if (devices) {
                    const auto& own = client ? devices->entry : devices->exit;
                    const auto& peer = client ? devices->exit : devices->entry;
                    own.copy_to(dest / "device.key");
                    cfg += "device-key device.key\npeer-key " + peer.public_key() + "\n";
                } else {
                    create_private_file(dest / "tunnel.key", tunnel.bytes);
                    cfg += "key-file tunnel.key\n";
                }
                cfg +=
                    profile.endpoints + (client ? profile.services.entry : profile.services.exit);
            } else
                cfg += "self " + name + "\n";
            if (m.roaming && (client || m.ingress.contains(name))) {
                cfg += "access-key access.key\n";
                if (client)
                    create_private_file(dest / "access.key", access.bytes);
                else {
                    Secret<32> ingress;
                    ingress_key(access.bytes, node.base, ingress.bytes);
                    create_private_file(dest / "access.key", ingress.bytes);
                }
            }
            if (!pem.empty())
                write_text(dest / "pool-ca.pem", pem);
            create_private_file(dest / "measure.key", measurement.bytes);
            write_text(dest / "initial.pool", doc.envelope);
            if (cfg.size() > max_size)
                throw Error("expanded node configuration exceeds the pool file limit");
            write_text(dest / "flayer.local.conf", cfg);
            const auto checked = load_config(dest / "flayer.local.conf");
            if (devices && endpoint) {
                const auto id = endpoint_id(checked);
                if (!pair_id.empty() && id != pair_id)
                    throw Error("generated pool device pair does not match");
                pair_id = id;
            }
            if (local && endpoint)
                checked.visit_services([&](ServiceId, const Endpoint& address) {
                    const auto [it, inserted] = services.try_emplace(address, checked.role);
                    if (!inserted && it->second != checked.role)
                        throw Error("target points back to a local listener");
                });
        }
    }
};

unsigned unchanged(const Mesh& before, const Mesh& next) {
    unsigned count = 0;
    for (const auto& path : next.routes) {
        const auto old = std::ranges::find_if(
            before.routes, [&](const Circuit& c) { return c.path.id == path.path.id; });
        if (old == before.routes.end() || old->nodes != path.nodes)
            continue;
        auto source = [&](const Mesh& m) {
            return m.sources.contains(path.path.id) ? m.sources.at(path.path.id)
                                                    : m.nodes.at("entry").base.address;
        };
        if (source(before) == source(next) &&
            std::ranges::all_of(path.nodes, [&](const std::string& name) {
                return before.nodes.at(name).base == next.nodes.at(name).base;
            }))
            ++count;
    }
    return count;
}

fs::path version_dir(const Owner& owner, std::uint64_t revision) {
    return owner.root / ("v" + std::to_string(revision));
}
void show(const char* event, const PoolUpdate& doc, const PoolUpdate& previous) {
    std::cout << event << " revision=" << doc.mesh->revision << " expires=" << doc.mesh->expires
              << " routes=" << doc.mesh->routes.size() << " slots=" << doc.mesh->slots;
    if (previous.mesh)
        std::cout << " unchanged_routes=" << unchanged(*previous.mesh, *doc.mesh);
    std::cout << '\n';
}

PoolUpdate stage(const Owner& owner, const std::string& topology, const PoolUpdate& previous,
                 std::uint64_t revision) {
    const auto dir = version_dir(owner, revision);
    if (previous.mesh && revision <= previous.mesh->revision)
        throw Error("stage needs a higher revision");
    const auto [trust, doc] = sign(owner.root / "owner.key", owner.trust.group, revision,
                                   unix_seconds() + owner.profile.days * 86400, topology);
    if (trust.issuer != owner.trust.issuer)
        throw Error("owner signing key changed");
    if (previous.mesh)
        check_next(*previous.mesh, *doc.mesh);
    folder(dir);
    try {
        owner.provision(dir, doc);
        write_text(dir / "latest.pool", doc.envelope);
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(dir, ignored);
        throw;
    }
    show("staged", doc, previous);
    return doc;
}

void publish(const Owner& owner, const PoolUpdate& doc, const PoolUpdate& previous) {
    if (previous.mesh && doc.mesh->revision <= previous.mesh->revision)
        throw Error("publish needs a higher revision");
    install(owner.root / latest, owner.trust, doc);
    show("published", doc, previous);
}
} // namespace

int deploy(int argc, char** argv) {
    const std::string action = argv[2];
    if (action == "init" && argc == 6) {
        const fs::path root = argv[5];
        folder(root);
        try {
            folder(root / "public");
            const Owner owner(root, argv[3], true);
            const Lock lock(root);
            const auto doc = stage(owner, graph(argv[4]), {}, 1);
            publish(owner, doc, {});
        } catch (...) {
            std::error_code ignored;
            fs::remove_all(root, ignored);
            throw;
        }
        return 0;
    }
    if ((action == "stage" && (argc == 5 || argc == 6)) || (action == "publish" && argc == 5) ||
        (action == "renew" && argc == 4)) {
        const fs::path root = argv[3];
        private_dir(root);
        private_dir(root / "public");
        const Lock lock(root);
        const Owner owner(root, root / profile_name, false);
        const auto prev = verify(read_file(root / latest), owner.trust);
        if (action == "publish") {
            const auto revision = integer(argv[4]);
            const auto dir = version_dir(owner, revision);
            private_dir(dir);
            auto doc = verify(read_file(dir / "latest.pool"), owner.trust);
            if (doc.mesh->revision != revision)
                throw Error("wrong staged revision");
            publish(owner, doc, prev);
        } else {
            auto revision = argc == 6 ? integer(argv[5]) : prev.mesh->revision + 1;
            if (!revision)
                throw Error("exhausted revision space");
            if (action == "stage") {
                stage(owner, graph(argv[4]), prev, revision);
            } else {
                const auto data = prev.envelope.substr(prev.envelope.find('\n') + 1);
                const auto doc = stage(owner, data, prev, revision);
                publish(owner, doc, prev);
            }
        }
        return 0;
    }
    throw Error("expected pool init PROFILE MESH DIRECTORY, stage DIRECTORY MESH [REVISION], "
                "publish DIRECTORY REVISION or renew DIRECTORY");
}
} // namespace flayer::pool_files
