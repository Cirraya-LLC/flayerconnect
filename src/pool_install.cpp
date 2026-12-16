#include "keys.hpp"
#include "mesh.hpp"
#include "pool_files.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace flayer::pool_files {
namespace {
namespace fs = std::filesystem;
using Error = std::runtime_error;
fs::path default_root() {
    fs::path parent;
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg)
        parent = xdg;
    else if (const char* home = std::getenv("HOME"); home && *home)
        parent = fs::path(home) / ".config";
    else
        throw Error("no user configuration directory");
    if (!parent.is_absolute())
        throw Error("expected an absolute user configuration directory");
    fs::create_directories(parent);
    return parent / "flayerconnect";
}
void ensure_private(const fs::path& path) {
    if (mkdir(path.c_str(), 0700) && errno != EEXIST)
        throw std::system_error(errno, std::generic_category(), "create subscription directory");
    struct stat st{};
    if (lstat(path.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077))
        throw Error("subscription directory must be private (0700)");
}
void copy_text(const fs::path& to, const std::string& data) {
    create_private_file(to, {reinterpret_cast<const unsigned char*>(data.data()), data.size()});
}
// Only the standard client package is imported into the saved-session
// catalog. Never follow a key path, URL file reference or privileged mode
// supplied by a package. Custom local configurations can use run directly.
std::set<std::string> client_files(const std::string& config) {
    const std::map<std::string, std::string> files = {{"mesh-file", "initial.pool"},
                                                      {"access-key", "access.key"},
                                                      {"measure-key", "measure.key"},
                                                      {"key-file", "tunnel.key"},
                                                      {"pool-ca", "pool-ca.pem"}};
    const std::set<std::string> options = {
        "protocol",      "pool-trust",  "pool-interval", "measure-ms", "probe-ms", "idle-probe-ms",
        "client-rtt-ms", "rule",        "cipher",        "weight",     "limit",    "standby",
        "uplink",        "access-bind", "capacity",      "cost",       "rate",     "source-rate"};
    std::istringstream input(config);
    std::set<std::string> needed;
    unsigned mirrors = 0;
    for (std::string line; std::getline(input, line);) {
        std::istringstream words(line.substr(0, line.find('#')));
        std::string k, v, extra;
        if (!(words >> k))
            continue;
        if (!(words >> v))
            throw Error("incomplete subscription profile");
        if (auto it = files.find(k); it != files.end()) {
            if (it->second != v || words >> extra)
                throw Error("unexpected client package path");
            needed.insert(v);
        } else if (k == "service") {
            if (words >> extra)
                v = extra;
            if (!parse_endpoint(v).address.is_loopback())
                throw Error(
                    "saved client expects a loopback service; use run for a custom listener");
        } else if (k == "pool-source" && v.starts_with("https://"))
            ++mirrors;
        else if ((k != "role" || v != "entry") && !options.contains(k))
            throw Error("expected the entry directory of an HTTPS subscription");
    }
    if (!mirrors || !needed.contains("initial.pool") || !needed.contains("tunnel.key"))
        throw Error("client needs an HTTPS subscription, a signed seed and a tunnel key");
    return needed;
}
} // namespace

int install_client(int argc, char** argv) {
    if (argc != 5 && argc != 6)
        throw Error("expected pool install CLIENT_DIRECTORY NAME [SESSIONS_DIRECTORY]");
    if (!pool_https_supported())
        throw Error("install requires a build with HTTPS support (libcurl)");
    const fs::path src = argv[3];
    const std::string name = argv[4];
    if (!valid_label(name) || name.contains('.') || name.size() > 40)
        throw Error("use 1 to 40 letters, digits, - or _ for the subscription name");
    if (!fs::is_directory(fs::symlink_status(src)))
        throw Error("expected a client directory");
    const auto conf = read_file(src / "flayer.local.conf");
    auto files = client_files(conf);
    const auto root = argc == 6 ? fs::path(argv[5]) : default_root();
    ensure_private(root);
    ensure_private(root / "pools");
    const auto dest = root / "pools" / name;
    if (mkdir(dest.c_str(), 0700))
        throw std::system_error(errno, std::generic_category(), "create new subscription");
    try {
        // When copying a running installation, preserve its anti-rollback record.
        if (fs::exists(fs::symlink_status(src / "initial.pool.pool-state")))
            files.insert("initial.pool.pool-state");
        for (const auto& file : files) {
            if (file.ends_with(".key")) {
                Secret<32> key;
                read_key(src / file, key.bytes);
                create_private_file(dest / file, key.bytes);
            } else
                copy_text(dest / file, read_file(src / file));
        }
        copy_text(dest / "pending.local.conf", conf);
        const auto cfg = load_config(dest / "pending.local.conf");
        if (!cfg.pool || cfg.role != Role::entry || cfg.cipher == Cipher::none)
            throw Error("saved client requires a signed encrypted endpoint");
        fs::rename(dest / "pending.local.conf", dest / "flayer.local.conf");
        std::cout << "installed name=" << name << " group=" << cfg.pool->group
                  << " revision=" << cfg.mesh->revision << '\n';
    } catch (...) {
        std::error_code ignored;
        fs::remove_all(dest, ignored);
        throw;
    }
    return 0;
}
} // namespace flayer::pool_files
